package daemon

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

var ErrTaskNotFound = errors.New("task not found")

// TaskRequest runs the built-in minimal Pi-style agent inside isolated MicroVMs
// with automatic clean-room verification and memory-preserving rollback retries.
type TaskRequest struct {
	RepoDir     string `json:"repoDir"`
	Goal        string `json:"goal"`
	ProbeCmd    string `json:"probeCmd"`
	APIBase     string `json:"apiBase,omitempty"`
	APIKey      string `json:"apiKey,omitempty"` // Phantom placeholder key inside VM
	Model       string `json:"model,omitempty"`
	MaxAttempts int    `json:"maxAttempts,omitempty"`
}

// AttemptSummary records the outcome of one isolated exploration attempt.
type AttemptSummary struct {
	Attempt     int    `json:"attempt"`
	SandboxID   string `json:"sandboxID"`
	AgentOutput string `json:"agentOutput"`
	Passed      bool   `json:"passed"`
	FailureNote string `json:"failureNote,omitempty"`
}

// TaskEvent is emitted over SSE as an autonomous task progresses across attempts.
type TaskEvent struct {
	Timestamp time.Time `json:"timestamp"`
	Kind      string    `json:"kind"` // "started" | "attempt_booted" | "agent_done" | "verified" | "rewound" | "ready" | "failed"
	Message   string    `json:"message"`
}

// TaskRecord tracks both live and persisted state of an autonomous task.
type TaskRecord struct {
	TaskID      string           `json:"taskID"`
	Status      string           `json:"status"` // "running" | "ready_to_apply" | "exhausted" | "failed"
	Request     TaskRequest      `json:"request"`
	Sandbox     *SandboxInfo     `json:"sandbox,omitempty"`
	Verify      *VerifyResponse  `json:"verify,omitempty"`
	Attempts    []AttemptSummary `json:"attempts"`
	Events      []TaskEvent      `json:"events"`
	Error       string           `json:"error,omitempty"`
	CreatedAt   time.Time        `json:"createdAt"`
	UpdatedAt   time.Time        `json:"updatedAt"`
}

// TaskResult is returned for synchronous callers (backward-compatible shape).
type TaskResult struct {
	TaskID   string           `json:"taskID"`
	Status   string           `json:"status"`
	Sandbox  *SandboxInfo     `json:"sandbox,omitempty"`
	Verify   *VerifyResponse  `json:"verify,omitempty"`
	Attempts []AttemptSummary `json:"attempts"`
}

// TaskStore persists task history as JSON on host and fans out live SSE events.
type TaskStore struct {
	Path string

	mu      sync.Mutex
	records map[string]*TaskRecord
	subs    map[string]map[chan TaskEvent]struct{}
}

func NewTaskStore(path string) *TaskStore {
	if path == "" {
		path = filepath.Join(os.TempDir(), "agentvmd-tasks.json")
	}
	ts := &TaskStore{
		Path:    path,
		records: make(map[string]*TaskRecord),
		subs:    make(map[string]map[chan TaskEvent]struct{}),
	}
	ts.loadBestEffort()
	return ts
}

func (ts *TaskStore) loadBestEffort() {
	data, err := os.ReadFile(ts.Path)
	if err != nil {
		return
	}
	var list []*TaskRecord
	if err := json.Unmarshal(data, &list); err != nil {
		return
	}
	for _, r := range list {
		if r.Status == "running" {
			r.Status = "failed"
			r.Error = "daemon restarted while task was running"
		}
		ts.records[r.TaskID] = r
	}
}

func (ts *TaskStore) saveLocked() {
	list := make([]*TaskRecord, 0, len(ts.records))
	for _, r := range ts.records {
		list = append(list, r)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].CreatedAt.After(list[j].CreatedAt) })
	_ = os.MkdirAll(filepath.Dir(ts.Path), 0o755)
	if data, err := json.MarshalIndent(list, "", "  "); err == nil {
		_ = os.WriteFile(ts.Path, data, 0o644)
	}
}

func (ts *TaskStore) create(req TaskRequest) *TaskRecord {
	now := time.Now().UTC()
	rec := &TaskRecord{
		TaskID:    "tsk-" + randomHex(5),
		Status:    "running",
		Request:   req,
		CreatedAt: now,
		UpdatedAt: now,
	}
	ts.mu.Lock()
	ts.records[rec.TaskID] = rec
	ts.saveLocked()
	ts.mu.Unlock()
	return rec
}

func (ts *TaskStore) emit(taskID, kind, msg string) {
	ev := TaskEvent{Timestamp: time.Now().UTC(), Kind: kind, Message: msg}
	ts.mu.Lock()
	if rec, ok := ts.records[taskID]; ok {
		rec.Events = append(rec.Events, ev)
		rec.UpdatedAt = ev.Timestamp
		ts.saveLocked()
	}
	for ch := range ts.subs[taskID] {
		select {
		case ch <- ev:
		default:
		}
	}
	ts.mu.Unlock()
}

func (ts *TaskStore) update(taskID string, fn func(rec *TaskRecord)) {
	ts.mu.Lock()
	if rec, ok := ts.records[taskID]; ok {
		fn(rec)
		rec.UpdatedAt = time.Now().UTC()
		ts.saveLocked()
	}
	ts.mu.Unlock()
}

func (ts *TaskStore) List() []TaskRecord {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	out := make([]TaskRecord, 0, len(ts.records))
	for _, r := range ts.records {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func (ts *TaskStore) Get(taskID string) (TaskRecord, error) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	r, ok := ts.records[taskID]
	if !ok {
		return TaskRecord{}, ErrTaskNotFound
	}
	return *r, nil
}

func (ts *TaskStore) Subscribe(taskID string) (history []TaskEvent, ch chan TaskEvent, unsubscribe func(), err error) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	r, ok := ts.records[taskID]
	if !ok {
		return nil, nil, nil, ErrTaskNotFound
	}
	history = append([]TaskEvent(nil), r.Events...)
	ch = make(chan TaskEvent, 32)
	if ts.subs[taskID] == nil {
		ts.subs[taskID] = make(map[chan TaskEvent]struct{})
	}
	ts.subs[taskID][ch] = struct{}{}
	unsubscribe = func() {
		ts.mu.Lock()
		delete(ts.subs[taskID], ch)
		ts.mu.Unlock()
	}
	return history, ch, unsubscribe, nil
}

// StartTaskAsync launches an autonomous task in the background and returns immediately.
func (m *Manager) StartTaskAsync(req TaskRequest) (TaskRecord, error) {
	if strings.TrimSpace(req.Goal) == "" {
		return TaskRecord{}, fmt.Errorf("missing goal")
	}
	rec := m.Tasks.create(req)
	go func() {
		_, _ = m.executeTask(context.Background(), rec.TaskID, req)
	}()
	return m.Tasks.Get(rec.TaskID)
}

// RunTask executes an autonomous task synchronously and returns the final result.
func (m *Manager) RunTask(ctx context.Context, req TaskRequest) (TaskResult, error) {
	if strings.TrimSpace(req.Goal) == "" {
		return TaskResult{}, fmt.Errorf("missing goal")
	}
	rec := m.Tasks.create(req)
	return m.executeTask(ctx, rec.TaskID, req)
}

func (m *Manager) executeTask(ctx context.Context, taskID string, req TaskRequest) (TaskResult, error) {
	maxAttempts := req.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = 3
	}
	if req.APIBase == "" {
		req.APIBase = "http://127.0.0.1:8080/https/api.deepseek.com"
	}
	if req.APIKey == "" {
		req.APIKey = "PHANTOM_LLM_KEY"
	}
	if req.Model == "" {
		req.Model = "deepseek-chat"
	}

	m.Tasks.emit(taskID, "started", fmt.Sprintf("Starting task (model=%s, maxAttempts=%d)", req.Model, maxAttempts))

	var deadEnds []string
	var history []AttemptSummary

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		sbx, err := m.Create(ctx, CreateRequest{
			TemplateID: "dev-alpine",
			RepoDir:    req.RepoDir,
			Metadata: map[string]string{
				"task_id":      taskID,
				"task_attempt": fmt.Sprintf("%d", attempt),
			},
		})
		if err != nil {
			m.Tasks.emit(taskID, "failed", fmt.Sprintf("Attempt %d MicroVM boot failed: %v", attempt, err))
			m.Tasks.update(taskID, func(r *TaskRecord) {
				r.Status = "failed"
				r.Error = err.Error()
				r.Attempts = history
			})
			return TaskResult{TaskID: taskID, Status: "failed", Attempts: history}, err
		}
		m.Tasks.emit(taskID, "attempt_booted", fmt.Sprintf("Attempt %d booted %s (CID=%d, %dms)", attempt, sbx.SandboxID, sbx.VsockCID, sbx.BootMS))

		goalB64 := base64.StdEncoding.EncodeToString([]byte(req.Goal))
		deadB64 := base64.StdEncoding.EncodeToString([]byte(strings.Join(deadEnds, "\n")))

		agentCmd := fmt.Sprintf(
			"AGENT_API_BASE=%q AGENT_API_KEY=%q AGENT_MODEL=%q AGENT_DEAD_ENDS=\"$(printf '%%s' %q | base64 -d)\" node /usr/local/bin/mini-agent.mjs \"$(printf '%%s' %q | base64 -d)\"",
			req.APIBase, req.APIKey, req.Model, deadB64, goalB64,
		)

		cmdRes, execErr := m.Exec(ctx, sbx.SandboxID, agentCmd, "/workspace")
		m.Tasks.emit(taskID, "agent_done", fmt.Sprintf("Attempt %d agent finished (%dms)", attempt, cmdRes.DurationMS))

		if execErr != nil {
			note := fmt.Sprintf("Attempt %d exec error: %v", attempt, execErr)
			deadEnds = append(deadEnds, note)
			history = append(history, AttemptSummary{
				Attempt:     attempt,
				SandboxID:   sbx.SandboxID,
				AgentOutput: cmdRes.Stdout,
				Passed:      false,
				FailureNote: note,
			})
			m.Tasks.update(taskID, func(r *TaskRecord) { r.Attempts = append([]AttemptSummary(nil), history...) })
			m.Tasks.emit(taskID, "rewound", note)
			_ = m.Delete(ctx, sbx.SandboxID)
			continue
		}

		ver, verErr := m.Verify(ctx, sbx.SandboxID, req.ProbeCmd)
		if verErr != nil {
			note := fmt.Sprintf("Attempt %d clean-room verify error: %v", attempt, verErr)
			deadEnds = append(deadEnds, note)
			history = append(history, AttemptSummary{
				Attempt:     attempt,
				SandboxID:   sbx.SandboxID,
				AgentOutput: cmdRes.Stdout,
				Passed:      false,
				FailureNote: note,
			})
			m.Tasks.update(taskID, func(r *TaskRecord) { r.Attempts = append([]AttemptSummary(nil), history...) })
			m.Tasks.emit(taskID, "rewound", note)
			_ = m.Delete(ctx, sbx.SandboxID)
			continue
		}

		if ver.Contract.ReadyToApply() {
			history = append(history, AttemptSummary{
				Attempt:     attempt,
				SandboxID:   sbx.SandboxID,
				AgentOutput: cmdRes.Stdout,
				Passed:      true,
			})
			m.Tasks.update(taskID, func(r *TaskRecord) {
				r.Status = "ready_to_apply"
				r.Sandbox = &sbx
				r.Verify = &ver
				r.Attempts = append([]AttemptSummary(nil), history...)
			})
			m.Tasks.emit(taskID, "ready", fmt.Sprintf("Attempt %d PASSED clean-room verification (%d files, residual=0)", attempt, ver.Contract.FilesMutated))
			return TaskResult{
				TaskID:   taskID,
				Status:   "ready_to_apply",
				Sandbox:  &sbx,
				Verify:   &ver,
				Attempts: history,
			}, nil
		}

		var failedChecks []string
		for _, chk := range ver.Contract.Checks {
			if !chk.Passed {
				failedChecks = append(failedChecks, fmt.Sprintf("%s: %s", chk.Name, chk.Summary))
			}
		}
		if ver.Contract.ResidualCount > 0 {
			failedChecks = append(failedChecks, fmt.Sprintf("residual_count=%d (touched protected path)", ver.Contract.ResidualCount))
		}
		note := fmt.Sprintf("Attempt %d clean-room verification failed -> %s", attempt, strings.Join(failedChecks, "; "))
		deadEnds = append(deadEnds, note)
		history = append(history, AttemptSummary{
			Attempt:     attempt,
			SandboxID:   sbx.SandboxID,
			AgentOutput: cmdRes.Stdout,
			Passed:      false,
			FailureNote: note,
		})
		m.Tasks.update(taskID, func(r *TaskRecord) { r.Attempts = append([]AttemptSummary(nil), history...) })
		m.Tasks.emit(taskID, "rewound", note)
		_ = m.Delete(ctx, sbx.SandboxID)
	}

	m.Tasks.update(taskID, func(r *TaskRecord) {
		r.Status = "exhausted"
		r.Attempts = append([]AttemptSummary(nil), history...)
	})
	m.Tasks.emit(taskID, "failed", fmt.Sprintf("Exhausted %d attempt(s) without passing clean-room verification", maxAttempts))
	return TaskResult{
		TaskID:   taskID,
		Status:   "exhausted",
		Attempts: history,
	}, nil
}
