package core

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	aioslog "github.com/hi-donzy/aionos/internal/log"
	"github.com/hi-donzy/aionos/internal/ring"
)

// CronJob defines a recurring autonomous task that wakes a Box, runs Verify, logs Fact/Scar, and returns to 0 RAM.
type CronJob struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	IntervalSeconds int       `json:"interval_seconds"`
	ImageName       string    `json:"image_name"`
	Command         string    `json:"command"`
	Goal            ring.Goal `json:"goal"`
	Enabled         bool      `json:"enabled"`
	RunCount        int       `json:"run_count"`
	LastRunAt       time.Time `json:"last_run_at,omitempty"`
	LastStatus      string    `json:"last_status,omitempty"`
	LastSummary     string    `json:"last_summary,omitempty"`
}

// Scheduler manages (1) automatic 46ms idle Box freezing to 0 CPU / 0 RAM while awaiting Ring Seal,
// and (2) periodic Cron wake jobs running against a Spine.
type Scheduler struct {
	spine           *Spine
	snapRoot        string
	idleFreezeAfter time.Duration

	mu         sync.Mutex
	lastActive map[string]time.Time
	frozen     map[string]bool
	jobs       map[string]*CronJob
	stopCh     chan struct{}
	doneCh     chan struct{}
	running    bool
}

// NewScheduler creates a background freeze & cron scheduler for spine.
func NewScheduler(spine *Spine, snapRoot string, idleFreezeAfter time.Duration) *Scheduler {
	if snapRoot == "" {
		snapRoot = filepath.Join(os.TempDir(), "aios-snaps")
	}
	if idleFreezeAfter <= 0 {
		idleFreezeAfter = 30 * time.Second
	}
	return &Scheduler{
		spine:           spine,
		snapRoot:        snapRoot,
		idleFreezeAfter: idleFreezeAfter,
		lastActive:      make(map[string]time.Time),
		frozen:          make(map[string]bool),
		jobs:            make(map[string]*CronJob),
		stopCh:          make(chan struct{}),
	}
}

// TouchBranch records recent activity on branchID so the idle freezer resets its countdown.
func (sc *Scheduler) TouchBranch(branchID string) {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	sc.lastActive[branchID] = time.Now()
	sc.frozen[branchID] = false
}

// IsFrozen reports whether branchID has been automatically frozen by the idle reaper.
func (sc *Scheduler) IsFrozen(branchID string) bool {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	return sc.frozen[branchID]
}

// AddJob registers or updates a recurring Cron job.
func (sc *Scheduler) AddJob(job CronJob) CronJob {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	if job.ID == "" {
		job.ID = fmt.Sprintf("cron-%d", len(sc.jobs)+1)
	}
	if job.IntervalSeconds <= 0 {
		job.IntervalSeconds = 300
	}
	if job.ImageName == "" {
		job.ImageName = "dev-alpine"
	}
	cp := job
	sc.jobs[job.ID] = &cp
	return cp
}

// ListJobs returns all registered Cron jobs sorted by ID.
func (sc *Scheduler) ListJobs() []CronJob {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	out := make([]CronJob, 0, len(sc.jobs))
	for _, j := range sc.jobs {
		out = append(out, *j)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Start launches the periodic tick loop that auto-freezes idle Boxes and fires due Cron jobs.
func (sc *Scheduler) Start(tickInterval time.Duration) {
	sc.mu.Lock()
	if sc.running {
		sc.mu.Unlock()
		return
	}
	sc.running = true
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	sc.stopCh = stopCh
	sc.doneCh = doneCh
	if tickInterval <= 0 {
		tickInterval = 1 * time.Second
	}
	sc.mu.Unlock()

	go func() {
		defer close(doneCh)
		ticker := time.NewTicker(tickInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				sc.sweepIdle(context.Background())
				sc.fireDueJobs(context.Background())
			}
		}
	}()
}

// Stop halts the background scheduler loop and waits for any in-flight tick to finish.
func (sc *Scheduler) Stop() {
	sc.mu.Lock()
	if !sc.running {
		doneCh := sc.doneCh
		sc.mu.Unlock()
		if doneCh != nil {
			<-doneCh
		}
		return
	}
	stopCh := sc.stopCh
	doneCh := sc.doneCh
	sc.running = false
	close(stopCh)
	sc.mu.Unlock()

	if doneCh != nil {
		<-doneCh
	}
}

// RunJobNow immediately executes a registered Cron job once (80ms wake/fork -> step -> offline Judge -> log -> cleanup).
func (sc *Scheduler) RunJobNow(ctx context.Context, jobID string) (CronJob, error) {
	sc.mu.Lock()
	jobPtr, ok := sc.jobs[jobID]
	if !ok {
		sc.mu.Unlock()
		return CronJob{}, fmt.Errorf("unknown cron job %q", jobID)
	}
	job := *jobPtr
	sc.mu.Unlock()

	goal := job.Goal
	if goal.ID == "" {
		goal.ID = fmt.Sprintf("%s-run-%d", job.ID, job.RunCount+1)
	}
	branchID := fmt.Sprintf("cron-%s-%d", job.ID, time.Now().UnixNano()%1_000_000)

	var status, summary string
	var scarPersistErr error
	if err := sc.spine.Bind(goal); err != nil {
		status = "bind_failed"
		summary = err.Error()
	} else if _, gen, err := sc.spine.forkBoxWithGen(goal.ID, branchID, job.ImageName); err != nil {
		status = "fork_failed"
		summary = err.Error()
	} else {
		out, stepErr := sc.spine.StepBox(ctx, branchID, job.Command, 150, 25)
		if stepErr != nil {
			status = "step_failed"
			summary = stepErr.Error()
			if errors.Is(stepErr, ErrScarPersistence) {
				scarPersistErr = stepErr
			} else {
				_ = sc.spine.pruneBoxIfGen(branchID, gen)
			}
		} else {
			proof, scar, vErr := sc.spine.VerifyBranch(ctx, branchID)
			switch {
			case vErr != nil:
				status = "verify_error"
				summary = vErr.Error()
				if errors.Is(vErr, ErrScarPersistence) {
					scarPersistErr = vErr
				} else {
					_ = sc.spine.pruneBoxIfGen(branchID, gen)
				}
			case scar != nil:
				status = "pruned_scar"
				summary = scar.Reason
			case proof != nil:
				status = "verified"
				safeOut := strings.ToValidUTF8(out, "\uFFFD")
				summary = fmt.Sprintf("proof=%s files=%d out=%s", proof.ProposalDigest[:12], len(proof.Brief.FilesChanged), safeOut)
				_, _ = sc.spine.Log.RecordFact(goal.ID, proof.Base, "cron verified: "+job.Name, proof.ProposalDigest, proof.Brief.TaintLevel)
				// Auto-freeze verified cron branch to 0 RAM while waiting for optional Ring Seal.
				_ = sc.spine.FreezeBox(ctx, branchID, filepath.Join(sc.snapRoot, branchID))
			}
		}
	}

	sc.mu.Lock()
	if cur, exists := sc.jobs[jobID]; exists {
		cur.RunCount++
		cur.LastRunAt = time.Now().UTC()
		cur.LastStatus = status
		cur.LastSummary = summary
		job = *cur
	}
	sc.mu.Unlock()

	if scarPersistErr != nil {
		return job, scarPersistErr
	}

	_, _ = sc.spine.Log.Append(aioslog.Entry{
		Kind:      aioslog.KindWAL,
		TaskID:    goal.ID,
		BaseState: sc.spine.Tree.CurrentBase(),
		Status:    "CRON_" + status,
		Summary:   fmt.Sprintf("cron %s (%s) run #%d: %s", job.ID, job.Name, job.RunCount, summary),
	})
	return job, nil
}

func (sc *Scheduler) sweepIdle(ctx context.Context) {
	now := time.Now()
	var toFreeze []string

	sc.mu.Lock()
	for id, ts := range sc.lastActive {
		if !sc.frozen[id] && now.Sub(ts) >= sc.idleFreezeAfter {
			toFreeze = append(toFreeze, id)
		}
	}
	sc.mu.Unlock()

	for _, id := range toFreeze {
		snapDir := filepath.Join(sc.snapRoot, id)
		if err := sc.spine.FreezeBox(ctx, id, snapDir); err == nil {
			sc.mu.Lock()
			sc.frozen[id] = true
			sc.mu.Unlock()
		}
	}
}

func (sc *Scheduler) fireDueJobs(ctx context.Context) {
	now := time.Now().UTC()
	var due []string

	sc.mu.Lock()
	for id, j := range sc.jobs {
		if !j.Enabled {
			continue
		}
		if j.LastRunAt.IsZero() || now.Sub(j.LastRunAt) >= time.Duration(j.IntervalSeconds)*time.Second {
			due = append(due, id)
		}
	}
	sc.mu.Unlock()

	for _, id := range due {
		_, _ = sc.RunJobNow(ctx, id)
	}
}
