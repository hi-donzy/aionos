package core_test

import (
	"context"
	"fmt"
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
	aioslog "github.com/hi-donzy/aionos/internal/log"
	"github.com/hi-donzy/aionos/internal/ring"
)

type callbackConnector struct {
	name   string
	onSend func(d gate.Draft) (string, error)
}

func (c *callbackConnector) Name() string                                    { return c.name }
func (c *callbackConnector) Observe(_ string) ([]byte, string, int, error)   { return nil, "", gate.TaintPublic, nil }
func (c *callbackConnector) Preview(d gate.Draft) string                     { return d.Target }
func (c *callbackConnector) Send(d gate.Draft) (string, error)               { return c.onSend(d) }
func (c *callbackConnector) QueryReceipt(_ string) (string, string, error)   { return "UNKNOWN", "", nil }

func hasAckedEntry(entries []aioslog.Entry, actionID string) bool {
	for _, e := range entries {
		if e.Kind == aioslog.KindPointA && e.ActionID == actionID && e.Status == "ACKED" {
			return true
		}
	}
	return false
}

func TestPointA_ReceiptAppendFailureBlocksDependentAction(t *testing.T) {
	ctx := context.Background()
	spine, watch, _ := setupTestSpine(t)

	var e1ID string
	var e2Sent atomic.Int32
	spine.Gate.RegisterConnector(&callbackConnector{
		name: "email",
		onSend: func(d gate.Draft) (string, error) {
			if d.ID == e1ID {
				// Close ledger right before ACKED persistence runs.
				if err := spine.Log.Close(); err != nil {
					return "", err
				}
				return "rcpt-e1", nil
			}
			e2Sent.Add(1)
			return "rcpt-e2", nil
		},
	})

	goal := ring.Goal{
		ID:           "goal-receipt-fail",
		Objective:    "send two ordered actions",
		IssuedByRing: watch.RingID,
		Rules: judge.RuleSuite{
			ID:      "r1",
			Command: "grep -q 'v2' calc.txt",
		},
	}
	if err := spine.Bind(goal); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.ForkBox(goal.ID, "b1", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.StepBox(ctx, "b1", "echo v2 > calc.txt", 10, 10); err != nil {
		t.Fatal(err)
	}

	d1, err := spine.Gate.StageDraft(gate.Draft{
		ID:        "act-1-first",
		BoxID:     "b1",
		Connector: "email",
		Operation: "send",
		Target:    "a@example.com",
		SlotKey:   "slot-1",
		Payload:   []byte(`{"to":"a@example.com","subject":"1","body":"1"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	e1ID = d1.ID
	d2, err := spine.Gate.StageDraft(gate.Draft{
		ID:        "act-2-second",
		BoxID:     "b1",
		Connector: "email",
		Operation: "send",
		Target:    "b@example.com",
		SlotKey:   "slot-2",
		Payload:   []byte(`{"to":"b@example.com","subject":"2","body":"2"}`),
	})
	if err != nil {
		t.Fatal(err)
	}

	proof, scar, err := spine.VerifyBranch(ctx, "b1")
	if err != nil || scar != nil || proof == nil {
		t.Fatalf("VerifyBranch failed: proof=%v scar=%v err=%v", proof, scar, err)
	}
	seal := watch.SignSeal(*proof)

	res, err := spine.CollapseTx("tx-receipt-fail", "b1", seal)
	if err != nil {
		t.Fatalf("CollapseTx failed unexpectedly: %v", err)
	}
	if res.Errors[d1.ID] == "" {
		t.Fatalf("expected receipt persistence error for %s, got receipts=%v errors=%v", d1.ID, res.Receipts, res.Errors)
	}
	if res.Receipts[d1.ID] != "" {
		t.Fatalf("expected no receipt for %s after persistence failure, got %q", d1.ID, res.Receipts[d1.ID])
	}
	if e2Sent.Load() != 0 {
		t.Fatalf("dependent action %s must not dispatch when %s receipt append fails (sent=%d)", d2.ID, d1.ID, e2Sent.Load())
	}
	got1, _ := spine.Gate.GetDraft(d1.ID)
	if got1.Status != "UNKNOWN" {
		t.Fatalf("expected %s status UNKNOWN, got %q", d1.ID, got1.Status)
	}

	// Re-invoking DispatchPending must keep e2 blocked.
	res2, err := spine.DispatchPending("tx-receipt-fail")
	if err != nil {
		t.Fatalf("DispatchPending failed: %v", err)
	}
	if e2Sent.Load() != 0 {
		t.Fatalf("dependent action %s dispatched on retry despite %s being UNKNOWN", d2.ID, d1.ID)
	}
	if res2.Errors[d1.ID] == "" {
		t.Fatalf("expected error preserved for %s on DispatchPending retry", d1.ID)
	}
}

func TestPointA_ConcurrentDispatchPendingNeverObservesAckedBeforeDurableReceipt(t *testing.T) {
	ctx := context.Background()
	for iter := 0; iter < 10; iter++ {
		tmp := t.TempDir()
		baseDir := filepath.Join(tmp, "repo")
		workDir := filepath.Join(tmp, "work")
		if err := os.MkdirAll(baseDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(baseDir, "calc.txt"), []byte("v1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		spine, err := core.New(core.Config{
			BaseDir:         baseDir,
			WorkDir:         workDir,
			ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
			JudgeRunner:     judge.HostTestRunner,
		})
		if err != nil {
			t.Fatal(err)
		}
		watch, err := ring.Generate("ring-conc")
		if err != nil {
			t.Fatal(err)
		}
		spine.EnrollRing(watch.Identity())

		ledgerPath := filepath.Join(workDir, "log", "ledger.jsonl")
		txID := fmt.Sprintf("tx-conc-%d", iter)
		e1Started := make(chan struct{})
		done := make(chan struct{})
		var e1ID string
		var violation atomic.Value

		recordViolation := func(msg string) {
			violation.CompareAndSwap(nil, msg)
		}

		spine.Gate.RegisterConnector(&callbackConnector{
			name: "email",
			onSend: func(d gate.Draft) (string, error) {
				if d.ID == e1ID {
					close(e1Started)
					// Small yield so concurrent observer is actively racing against ACKED transition.
					time.Sleep(time.Millisecond)
					return "rcpt-1", nil
				}
				// Before e2 is sent, e1's ACKED entry must already be durable in Log and on disk.
				if !hasAckedEntry(spine.Log.List(), e1ID) {
					recordViolation("e2 dispatched before e1 ACKED was in ledger")
				}
				raw, rErr := os.ReadFile(ledgerPath)
				if rErr != nil || !strings.Contains(string(raw), `"status":"ACKED"`) {
					recordViolation("e2 dispatched before e1 ACKED was synced on disk")
				}
				return "rcpt-2", nil
			},
		})

		goal := ring.Goal{
			ID:           "goal-conc",
			Objective:    "ordered delivery",
			IssuedByRing: watch.RingID,
			Rules: judge.RuleSuite{
				ID:      "r1",
				Command: "grep -q 'v2' calc.txt",
			},
		}
		if err := spine.Bind(goal); err != nil {
			t.Fatal(err)
		}
		if _, err := spine.ForkBox(goal.ID, "b1", "default"); err != nil {
			t.Fatal(err)
		}
		if _, err := spine.StepBox(ctx, "b1", "echo v2 > calc.txt", 10, 10); err != nil {
			t.Fatal(err)
		}
		d1, err := spine.Gate.StageDraft(gate.Draft{
			ID:        "act-1-e1",
			BoxID:     "b1",
			Connector: "email",
			Operation: "send",
			Target:    "a@example.com",
			SlotKey:   "slot-1",
			Payload:   []byte(`{"to":"a@example.com","subject":"1","body":"1"}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		e1ID = d1.ID
		if _, err := spine.Gate.StageDraft(gate.Draft{
			ID:        "act-2-e2",
			BoxID:     "b1",
			Connector: "email",
			Operation: "send",
			Target:    "b@example.com",
			SlotKey:   "slot-2",
			Payload:   []byte(`{"to":"b@example.com","subject":"2","body":"2"}`),
		}); err != nil {
			t.Fatal(err)
		}

		proof, scar, err := spine.VerifyBranch(ctx, "b1")
		if err != nil || scar != nil || proof == nil {
			t.Fatalf("VerifyBranch failed: proof=%v scar=%v err=%v", proof, scar, err)
		}
		seal := watch.SignSeal(*proof)

		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-e1Started
			for {
				select {
				case <-done:
					return
				default:
				}
				if dr, ok := spine.Gate.GetDraft(e1ID); ok && dr.Status == "ACKED" {
					if !hasAckedEntry(spine.Log.List(), e1ID) {
						recordViolation("observed ACKED in memory before ledger contained ACKED")
						return
					}
					raw, rErr := os.ReadFile(ledgerPath)
					if rErr != nil || !strings.Contains(string(raw), `"status":"ACKED"`) {
						recordViolation("observed ACKED in memory before ledger file contained ACKED")
						return
					}
				}
				_, _ = spine.DispatchPending(txID)
			}
		}()

		_, err = spine.CollapseTx(txID, "b1", seal)
		close(done)
		wg.Wait()
		if err != nil {
			_ = spine.Close()
			t.Fatalf("iter %d CollapseTx failed: %v", iter, err)
		}
		// Either CollapseTx or the concurrent DispatchPending goroutine may dispatch e2
		// once e1 is durably ACKED; after both finish, both actions must be ACKED.
		finalRes, dErr := spine.DispatchPending(txID)
		_ = spine.Close()
		if dErr != nil {
			t.Fatalf("iter %d final DispatchPending failed: %v", iter, dErr)
		}
		if v := violation.Load(); v != nil {
			t.Fatalf("iter %d durability violation: %v", iter, v)
		}
		if finalRes.Receipts[d1.ID] != "rcpt-1" || finalRes.Receipts["act-2-e2"] != "rcpt-2" {
			t.Fatalf("iter %d unexpected receipts: %v errors: %v", iter, finalRes.Receipts, finalRes.Errors)
		}
	}
}
