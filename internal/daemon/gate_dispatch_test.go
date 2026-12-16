package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/core"
	"github.com/hi-donzy/aionos/internal/gate"
	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/ring"
)

type dispatchStubConnector struct {
	name   string
	sends  atomic.Int32
	onSend func(d gate.Draft) (string, error)
}

func (c *dispatchStubConnector) Name() string { return c.name }

func (c *dispatchStubConnector) Observe(string) ([]byte, string, int, error) {
	return nil, "", gate.TaintPublic, nil
}

func (c *dispatchStubConnector) Preview(d gate.Draft) string { return d.Target }

func (c *dispatchStubConnector) Send(d gate.Draft) (string, error) {
	c.sends.Add(1)
	if c.onSend != nil {
		return c.onSend(d)
	}
	return "rcpt-" + d.ID, nil
}

func (c *dispatchStubConnector) QueryReceipt(string) (string, string, error) {
	return "UNKNOWN", "", nil
}

func newTestDispatchSpine(t *testing.T, baseDir, workDir string) (*core.Spine, *ring.Device) {
	t.Helper()
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		t.Fatalf("mkdir baseDir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(baseDir, "calc.txt")); os.IsNotExist(err) {
		if err := os.WriteFile(filepath.Join(baseDir, "calc.txt"), []byte("v1\n"), 0o644); err != nil {
			t.Fatalf("write seed file: %v", err)
		}
	}
	sp, err := core.New(core.Config{
		BaseDir:         baseDir,
		WorkDir:         workDir,
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	dev, err := ring.Generate("ring-dispatch-test")
	if err != nil {
		_ = sp.Close()
		t.Fatalf("ring.Generate: %v", err)
	}
	sp.EnrollRing(dev.Identity())
	return sp, dev
}

func commitDraftsOnSpine(t *testing.T, sp *core.Spine, dev *ring.Device, txID, branchID, goalID, marker string, drafts []gate.Draft) core.CollapseResult {
	t.Helper()
	ctx := context.Background()
	goal := ring.Goal{
		ID:           goalID,
		Objective:    "commit drafts for dispatch tests",
		IssuedByRing: dev.RingID,
		Rules: judge.RuleSuite{
			ID:      "rule-" + goalID,
			Command: fmt.Sprintf("grep -q '%s' calc.txt", marker),
		},
	}
	if err := sp.Bind(goal); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if _, err := sp.ForkBox(goal.ID, branchID, "default"); err != nil {
		t.Fatalf("ForkBox: %v", err)
	}
	if _, err := sp.StepBox(ctx, branchID, fmt.Sprintf("echo %s > calc.txt", marker), 10, 10); err != nil {
		t.Fatalf("StepBox: %v", err)
	}
	for _, d := range drafts {
		d.BoxID = branchID
		if _, err := sp.Gate.StageDraft(d); err != nil {
			t.Fatalf("StageDraft(%s): %v", d.ID, err)
		}
	}
	proof, scar, err := sp.VerifyBranch(ctx, branchID)
	if err != nil || scar != nil || proof == nil {
		t.Fatalf("VerifyBranch failed: proof=%v scar=%v err=%v", proof, scar, err)
	}
	seal := dev.SignSeal(*proof)
	res, err := sp.CollapseTx(txID, branchID, seal)
	if err != nil {
		t.Fatalf("CollapseTx(%s): %v", txID, err)
	}
	return res
}

func postDispatch(t *testing.T, url, token string, body any) (int, []byte) {
	t.Helper()
	var reader io.Reader
	switch v := body.(type) {
	case string:
		reader = strings.NewReader(v)
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(http.MethodPost, url+"/v2/gate/dispatch", reader)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /v2/gate/dispatch: %v", err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

func TestGateDispatch_MissingConnectorRecoveryAndIdempotency(t *testing.T) {
	mgr := NewManager("", "", filepath.Join(t.TempDir(), "dead-ends.json"))
	if err := mgr.InitV2(); err != nil {
		t.Fatalf("InitV2: %v", err)
	}
	defer mgr.V2.CloseAll()

	repoDir := filepath.Join(t.TempDir(), "repo-missing-conn")
	workDir := t.TempDir()
	sp, dev := newTestDispatchSpine(t, repoDir, workDir)
	mgr.V2.RegisterSpine(repoDir, sp)

	// Commit two separate transactions without registering the "email" connector.
	res1 := commitDraftsOnSpine(t, sp, dev, "tx-missing-1", "b-m1", "g-m1", "v2", []gate.Draft{
		{
			ID:        "act-m1",
			Connector: "email",
			Operation: "send",
			Target:    "ops@example.com",
			SlotKey:   "slot-m1",
			Payload:   []byte(`{"to":"ops@example.com","subject":"M1","body":"hello"}`),
		},
	})
	if !strings.Contains(res1.Errors["act-m1"], gate.ErrMissingConnector.Error()) {
		t.Fatalf("expected ErrMissingConnector in CollapseResult.Errors, got %+v", res1.Errors)
	}
	if dr, ok := sp.Gate.GetDraft("act-m1"); !ok || dr.Status != "PENDING" {
		t.Fatalf("expected act-m1 to remain PENDING, got ok=%v status=%q", ok, dr.Status)
	}

	res2 := commitDraftsOnSpine(t, sp, dev, "tx-missing-2", "b-m2", "g-m2", "v3", []gate.Draft{
		{
			ID:        "act-m2",
			Connector: "email",
			Operation: "send",
			Target:    "ops@example.com",
			SlotKey:   "slot-m2",
			Payload:   []byte(`{"to":"ops@example.com","subject":"M2","body":"hello2"}`),
		},
	})
	if !strings.Contains(res2.Errors["act-m2"], gate.ErrMissingConnector.Error()) {
		t.Fatalf("expected ErrMissingConnector for act-m2, got %+v", res2.Errors)
	}

	// Now register the connector; slot must not have been exhausted.
	conn := &dispatchStubConnector{name: "email"}
	sp.Gate.RegisterConnector(conn)

	h := NewHTTPHandlerWithAuth(mgr, "admin-tok")
	srv := httptest.NewServer(h)
	defer srv.Close()

	// Dispatch tx-missing-1 by tx_id.
	status, body := postDispatch(t, srv.URL, "admin-tok", map[string]any{
		"repo_dir": repoDir,
		"tx_id":    "tx-missing-1",
	})
	if status != http.StatusOK {
		t.Fatalf("dispatch by tx_id = %d: %s", status, string(body))
	}
	var got1 core.CollapseResult
	if err := json.Unmarshal(body, &got1); err != nil {
		t.Fatalf("unmarshal response 1: %v", err)
	}
	if got1.Receipts["act-m1"] != "rcpt-act-m1" {
		t.Fatalf("unexpected receipt: %+v", got1.Receipts)
	}
	if len(got1.Errors) != 0 {
		t.Fatalf("expected Errors cleared after dispatch, got %+v", got1.Errors)
	}
	if conn.sends.Load() != 1 {
		t.Fatalf("expected sends=1, got %d", conn.sends.Load())
	}

	// Second dispatch on tx-missing-1 must be idempotent (identical receipt, sends still 1).
	status2, body2 := postDispatch(t, srv.URL, "admin-tok", map[string]any{
		"repo_dir":  repoDir,
		"action_id": "act-m1",
	})
	if status2 != http.StatusOK {
		t.Fatalf("second dispatch = %d: %s", status2, string(body2))
	}
	var got1Again core.CollapseResult
	if err := json.Unmarshal(body2, &got1Again); err != nil {
		t.Fatalf("unmarshal response 1 again: %v", err)
	}
	if got1Again.Receipts["act-m1"] != "rcpt-act-m1" || len(got1Again.Errors) != 0 {
		t.Fatalf("unexpected idempotent response: %+v", got1Again)
	}
	if conn.sends.Load() != 1 {
		t.Fatalf("duplicate send on idempotent dispatch: sends=%d", conn.sends.Load())
	}

	// Dispatch tx-missing-2 by action_id on its first attempt.
	status3, body3 := postDispatch(t, srv.URL, "admin-tok", map[string]any{
		"repo_dir":  repoDir,
		"action_id": "act-m2",
	})
	if status3 != http.StatusOK {
		t.Fatalf("dispatch by action_id = %d: %s", status3, string(body3))
	}
	var got2 core.CollapseResult
	if err := json.Unmarshal(body3, &got2); err != nil {
		t.Fatalf("unmarshal response 2: %v", err)
	}
	if got2.TxID != "tx-missing-2" || got2.Receipts["act-m2"] != "rcpt-act-m2" || len(got2.Errors) != 0 {
		t.Fatalf("unexpected action_id dispatch result: %+v", got2)
	}
	if conn.sends.Load() != 2 {
		t.Fatalf("expected total sends=2, got %d", conn.sends.Load())
	}
}

func TestGateDispatch_UnknownFailClosedAndOrderedPrerequisiteHalt(t *testing.T) {
	mgr := NewManager("", "", filepath.Join(t.TempDir(), "dead-ends.json"))
	if err := mgr.InitV2(); err != nil {
		t.Fatalf("InitV2: %v", err)
	}
	defer mgr.V2.CloseAll()

	repoDir := filepath.Join(t.TempDir(), "repo-unknown-halt")
	workDir := t.TempDir()
	sp, dev := newTestDispatchSpine(t, repoDir, workDir)
	mgr.V2.RegisterSpine(repoDir, sp)

	var a1Sends, a2Sends atomic.Int32
	sp.Gate.RegisterConnector(&dispatchStubConnector{
		name: "email",
		onSend: func(d gate.Draft) (string, error) {
			if d.ID == "act-u1" {
				a1Sends.Add(1)
				return "", errors.New("smtp timeout after DATA")
			}
			a2Sends.Add(1)
			return "rcpt-u2", nil
		},
	})

	res := commitDraftsOnSpine(t, sp, dev, "tx-unknown-1", "b-u1", "g-u1", "v2", []gate.Draft{
		{
			ID:        "act-u1",
			Connector: "email",
			Operation: "send",
			Target:    "a@example.com",
			SlotKey:   "slot-u1",
			Payload:   []byte(`{"to":"a@example.com","subject":"1","body":"1"}`),
		},
		{
			ID:        "act-u2",
			Connector: "email",
			Operation: "send",
			Target:    "b@example.com",
			SlotKey:   "slot-u2",
			Payload:   []byte(`{"to":"b@example.com","subject":"2","body":"2"}`),
		},
	})
	if res.Errors["act-u1"] == "" {
		t.Fatalf("expected error for act-u1, got %+v", res)
	}
	if dr, _ := sp.Gate.GetDraft("act-u1"); dr.Status != "UNKNOWN" {
		t.Fatalf("expected act-u1 UNKNOWN, got %q", dr.Status)
	}
	if dr, _ := sp.Gate.GetDraft("act-u2"); dr.Status != "PENDING" {
		t.Fatalf("expected act-u2 PENDING, got %q", dr.Status)
	}

	h := NewHTTPHandlerWithAuth(mgr, "admin-tok")
	srv := httptest.NewServer(h)
	defer srv.Close()

	// Subsequent dispatch must NEVER retry act-u1 and NEVER dispatch act-u2.
	status, body := postDispatch(t, srv.URL, "admin-tok", map[string]any{
		"repo_dir": repoDir,
		"tx_id":    "tx-unknown-1",
	})
	if status != http.StatusOK {
		t.Fatalf("dispatch on UNKNOWN = %d: %s", status, string(body))
	}
	var got core.CollapseResult
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Errors["act-u1"] == "" {
		t.Fatalf("expected act-u1 error preserved, got %+v", got)
	}
	if _, hasR2 := got.Receipts["act-u2"]; hasR2 {
		t.Fatalf("act-u2 must not have been dispatched: %+v", got.Receipts)
	}
	if a1Sends.Load() != 1 {
		t.Fatalf("act-u1 was retried: sends=%d, want 1", a1Sends.Load())
	}
	if a2Sends.Load() != 0 {
		t.Fatalf("act-u2 was dispatched despite act-u1 UNKNOWN: sends=%d, want 0", a2Sends.Load())
	}
}

func TestGateDispatch_RestartRecoveryAndClosedSpine(t *testing.T) {
	repoDir := filepath.Join(t.TempDir(), "repo-restart")
	workDir := t.TempDir()

	// Phase 1: commit while connector is missing so obligation persists as PENDING in ledger, then close Spine.
	sp1, dev := newTestDispatchSpine(t, repoDir, workDir)
	_ = commitDraftsOnSpine(t, sp1, dev, "tx-restart-1", "b-r1", "g-r1", "v2", []gate.Draft{
		{
			ID:        "act-r1",
			Connector: "email",
			Operation: "send",
			Target:    "ops@example.com",
			SlotKey:   "slot-r1",
			Payload:   []byte(`{"to":"ops@example.com","subject":"Restart","body":"recover"}`),
		},
	})
	if dr, _ := sp1.Gate.GetDraft("act-r1"); dr.Status != "PENDING" {
		t.Fatalf("expected act-r1 PENDING before close, got %q", dr.Status)
	}
	if err := sp1.Close(); err != nil {
		t.Fatalf("sp1.Close: %v", err)
	}

	// Verify closed Spine returns ErrSpineClosed -> 503 via HTTP.
	mgrClosed := NewManager("", "", filepath.Join(t.TempDir(), "dead-ends-closed.json"))
	if err := mgrClosed.InitV2(); err != nil {
		t.Fatalf("InitV2 closed: %v", err)
	}
	defer mgrClosed.V2.CloseAll()
	mgrClosed.V2.RegisterSpine(repoDir, sp1)
	srvClosed := httptest.NewServer(NewHTTPHandlerWithAuth(mgrClosed, "admin-tok"))
	defer srvClosed.Close()
	closedStatus, _ := postDispatch(t, srvClosed.URL, "admin-tok", map[string]any{
		"repo_dir": repoDir,
		"tx_id":    "tx-restart-1",
	})
	if closedStatus != http.StatusServiceUnavailable {
		t.Fatalf("dispatch on closed Spine = %d, want 503", closedStatus)
	}

	// Phase 2: reopen fresh Spine on the same WorkDir with connector registered -> dispatch succeeds cleanly.
	sp2, err := core.New(core.Config{
		BaseDir:         repoDir,
		WorkDir:         workDir,
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatalf("reopen core.New: %v", err)
	}
	conn := &dispatchStubConnector{name: "email"}
	sp2.Gate.RegisterConnector(conn)

	mgr := NewManager("", "", filepath.Join(t.TempDir(), "dead-ends.json"))
	if err := mgr.InitV2(); err != nil {
		t.Fatalf("InitV2: %v", err)
	}
	defer mgr.V2.CloseAll()
	mgr.V2.RegisterSpine(repoDir, sp2)

	srv := httptest.NewServer(NewHTTPHandlerWithAuth(mgr, "admin-tok"))
	defer srv.Close()

	status, body := postDispatch(t, srv.URL, "admin-tok", map[string]any{
		"repo_dir": repoDir,
		"tx_id":    "tx-restart-1",
	})
	if status != http.StatusOK {
		t.Fatalf("dispatch after restart = %d: %s", status, string(body))
	}
	var got core.CollapseResult
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Receipts["act-r1"] != "rcpt-act-r1" || len(got.Errors) != 0 {
		t.Fatalf("unexpected restart dispatch result: %+v", got)
	}
	if conn.sends.Load() != 1 {
		t.Fatalf("expected sends=1 after restart, got %d", conn.sends.Load())
	}
}

func TestGateDispatch_ConcurrentSerialization(t *testing.T) {
	mgr := NewManager("", "", filepath.Join(t.TempDir(), "dead-ends.json"))
	if err := mgr.InitV2(); err != nil {
		t.Fatalf("InitV2: %v", err)
	}
	defer mgr.V2.CloseAll()

	repoDir := filepath.Join(t.TempDir(), "repo-concurrent")
	workDir := t.TempDir()
	sp, dev := newTestDispatchSpine(t, repoDir, workDir)
	mgr.V2.RegisterSpine(repoDir, sp)

	// Commit while connector is absent so act-c1 stays PENDING.
	_ = commitDraftsOnSpine(t, sp, dev, "tx-conc-1", "b-c1", "g-c1", "v2", []gate.Draft{
		{
			ID:        "act-c1",
			Connector: "email",
			Operation: "send",
			Target:    "ops@example.com",
			SlotKey:   "slot-c1",
			Payload:   []byte(`{"to":"ops@example.com","subject":"Conc","body":"once"}`),
		},
	})

	conn := &dispatchStubConnector{
		name: "email",
		onSend: func(d gate.Draft) (string, error) {
			// Hold briefly inside Send so all 8 goroutines contend on dispatchMu.
			time.Sleep(15 * time.Millisecond)
			return "rcpt-conc-once", nil
		},
	}
	sp.Gate.RegisterConnector(conn)

	srv := httptest.NewServer(NewHTTPHandlerWithAuth(mgr, "admin-tok"))
	defer srv.Close()

	const workers = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			raw, _ := json.Marshal(map[string]any{
				"repo_dir": repoDir,
				"tx_id":    "tx-conc-1",
			})
			req, err := http.NewRequest(http.MethodPost, srv.URL+"/v2/gate/dispatch", bytes.NewReader(raw))
			if err != nil {
				errs <- err
				return
			}
			req.Header.Set("Authorization", "Bearer admin-tok")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				errs <- err
				return
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				errs <- fmt.Errorf("worker %d status=%d body=%s", idx, resp.StatusCode, string(body))
				return
			}
			var got core.CollapseResult
			if err := json.Unmarshal(body, &got); err != nil {
				errs <- fmt.Errorf("worker %d unmarshal: %v", idx, err)
				return
			}
			if got.Receipts["act-c1"] != "rcpt-conc-once" {
				errs <- fmt.Errorf("worker %d missing/wrong receipt: %+v", idx, got)
				return
			}
			if len(got.Errors) != 0 {
				errs <- fmt.Errorf("worker %d got spurious errors: %+v", idx, got.Errors)
				return
			}
		}(i)
	}

	close(start)
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatal(err)
	}
	if conn.sends.Load() != 1 {
		t.Fatalf("expected Send called exactly once, got %d", conn.sends.Load())
	}
}

func TestGateDispatch_AuthAndValidation(t *testing.T) {
	mgr := NewManager("", "", filepath.Join(t.TempDir(), "dead-ends.json"))
	if err := mgr.InitV2(); err != nil {
		t.Fatalf("InitV2: %v", err)
	}
	defer mgr.V2.CloseAll()

	repoDir := filepath.Join(t.TempDir(), "repo-auth-val")
	workDir := t.TempDir()
	sp, dev := newTestDispatchSpine(t, repoDir, workDir)
	mgr.V2.RegisterSpine(repoDir, sp)

	_ = commitDraftsOnSpine(t, sp, dev, "tx-val-1", "b-v1", "g-v1", "v2", []gate.Draft{
		{
			ID:        "act-v1",
			Connector: "email",
			Operation: "send",
			Target:    "ops@example.com",
			SlotKey:   "slot-v1",
			Payload:   []byte(`{"to":"ops@example.com","subject":"Val","body":"check"}`),
		},
	})

	h, err := NewHTTPHandlerWithAuthConfig(mgr, AuthConfig{
		AdminToken: "admin-secret",
		AgentToken: "agent-secret",
	})
	if err != nil {
		t.Fatalf("NewHTTPHandlerWithAuthConfig: %v", err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	// 1. AgentToken receives 403 Forbidden.
	status, _ := postDispatch(t, srv.URL, "agent-secret", map[string]any{
		"repo_dir": repoDir,
		"tx_id":    "tx-val-1",
	})
	if status != http.StatusForbidden {
		t.Fatalf("AgentToken POST /v2/gate/dispatch = %d, want 403", status)
	}

	// 2. Non-POST method receives 405.
	reqGet, _ := http.NewRequest(http.MethodGet, srv.URL+"/v2/gate/dispatch", nil)
	reqGet.Header.Set("Authorization", "Bearer admin-secret")
	respGet, err := http.DefaultClient.Do(reqGet)
	if err != nil {
		t.Fatal(err)
	}
	respGet.Body.Close()
	if respGet.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /v2/gate/dispatch = %d, want 405", respGet.StatusCode)
	}

	// 3. Invalid JSON -> 400.
	status, _ = postDispatch(t, srv.URL, "admin-secret", "{invalid json")
	if status != http.StatusBadRequest {
		t.Fatalf("invalid JSON = %d, want 400", status)
	}

	// 4. Empty tx_id and action_id -> 400.
	status, _ = postDispatch(t, srv.URL, "admin-secret", map[string]any{
		"repo_dir": repoDir,
	})
	if status != http.StatusBadRequest {
		t.Fatalf("empty tx_id & action_id = %d, want 400", status)
	}

	// 5. Mismatched tx_id and action_id -> 400.
	status, _ = postDispatch(t, srv.URL, "admin-secret", map[string]any{
		"repo_dir":  repoDir,
		"tx_id":     "tx-other",
		"action_id": "act-v1",
	})
	if status != http.StatusBadRequest {
		t.Fatalf("mismatched tx_id & action_id = %d, want 400", status)
	}

	// 6. Unknown tx_id -> 404.
	status, _ = postDispatch(t, srv.URL, "admin-secret", map[string]any{
		"repo_dir": repoDir,
		"tx_id":    "tx-does-not-exist",
	})
	if status != http.StatusNotFound {
		t.Fatalf("unknown tx_id = %d, want 404", status)
	}

	// 7. Unknown action_id -> 404.
	status, _ = postDispatch(t, srv.URL, "admin-secret", map[string]any{
		"repo_dir":  repoDir,
		"action_id": "act-does-not-exist",
	})
	if status != http.StatusNotFound {
		t.Fatalf("unknown action_id = %d, want 404", status)
	}
}
