package core_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/core"
	"github.com/hi-donzy/aionos/internal/gate"
	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/ring"
)

func TestDispatchPending_SerializedWithSpineClose(t *testing.T) {
	ctx := context.Background()
	baseDir := filepath.Join(t.TempDir(), "base")
	workDir := filepath.Join(t.TempDir(), "work")
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		t.Fatalf("mkdir baseDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "calc.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatalf("write seed file: %v", err)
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
	watch, err := ring.Generate("ring-close-test")
	if err != nil {
		_ = sp.Close()
		t.Fatalf("ring.Generate: %v", err)
	}
	sp.EnrollRing(watch.Identity())

	goal := ring.Goal{
		ID:           "goal-dispatch-close",
		Objective:    "commit pending obligation then serialize Close with DispatchPending",
		IssuedByRing: watch.RingID,
		Rules: judge.RuleSuite{
			ID:      "rule-dispatch-close",
			Command: "grep -q 'v2' calc.txt",
		},
	}
	if err := sp.Bind(goal); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if _, err := sp.ForkBox(goal.ID, "b1", "default"); err != nil {
		t.Fatalf("ForkBox: %v", err)
	}
	if _, err := sp.StepBox(ctx, "b1", "echo v2 > calc.txt", 10, 10); err != nil {
		t.Fatalf("StepBox: %v", err)
	}

	const (
		txID     = "tx-dispatch-close"
		actionID = "act-dispatch-close-1"
	)
	if _, err := sp.Gate.StageDraft(gate.Draft{
		ID:        actionID,
		BoxID:     "b1",
		Connector: "email",
		Operation: "send",
		Target:    "ops@example.com",
		SlotKey:   "slot-dispatch-close",
		Payload:   []byte(`{"to":"ops@example.com","subject":"Close Race","body":"hello"}`),
	}); err != nil {
		t.Fatalf("StageDraft: %v", err)
	}

	proof, scar, err := sp.VerifyBranch(ctx, "b1")
	if err != nil || scar != nil || proof == nil {
		t.Fatalf("VerifyBranch failed: proof=%v scar=%v err=%v", proof, scar, err)
	}
	seal := watch.SignSeal(*proof)

	// Commit while "email" connector is unregistered so the obligation remains PENDING.
	commitRes, err := sp.CollapseTx(txID, "b1", seal)
	if err != nil {
		t.Fatalf("CollapseTx: %v", err)
	}
	if commitRes.Errors[actionID] == "" {
		t.Fatalf("expected missing-connector error during CollapseTx, got %+v", commitRes)
	}
	dr, ok := sp.Gate.GetDraft(actionID)
	if !ok || dr.Status != "PENDING" {
		t.Fatalf("expected PENDING draft after CollapseTx without connector, got exists=%v status=%q", ok, dr.Status)
	}

	// Register a blocking connector so DispatchPending pauses inside Send.
	sendStarted := make(chan struct{})
	releaseSend := make(chan struct{})
	sp.Gate.RegisterConnector(&callbackConnector{
		name: "email",
		onSend: func(d gate.Draft) (string, error) {
			close(sendStarted)
			<-releaseSend
			return "rcpt-durable-acked", nil
		},
	})

	type dispatchOut struct {
		res core.CollapseResult
		err error
	}
	dispatchDone := make(chan dispatchOut, 1)
	go func() {
		res, err := sp.DispatchPending(txID)
		dispatchDone <- dispatchOut{res: res, err: err}
	}()

	// Wait until Send is actively in-flight.
	select {
	case <-sendStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for connector Send to start")
	}

	// Launch Close() concurrently; it must block on dispatchMu until DispatchPending finishes.
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- sp.Close()
	}()

	select {
	case err := <-closeDone:
		t.Fatalf("Spine.Close completed prematurely while DispatchPending was in-flight (err=%v)", err)
	case <-time.After(50 * time.Millisecond):
	}

	// Release Send; DispatchPending must finish persisting ACKED before Close completes.
	close(releaseSend)

	var dOut dispatchOut
	select {
	case dOut = <-dispatchDone:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for DispatchPending to finish")
	}
	if dOut.err != nil {
		t.Fatalf("DispatchPending returned error: %v", dOut.err)
	}
	if len(dOut.res.Errors) != 0 {
		t.Fatalf("expected zero DispatchPending errors, got %v", dOut.res.Errors)
	}
	if dOut.res.Receipts[actionID] != "rcpt-durable-acked" {
		t.Fatalf("expected receipt rcpt-durable-acked, got %q", dOut.res.Receipts[actionID])
	}

	select {
	case closeErr := <-closeDone:
		if closeErr != nil {
			t.Fatalf("Spine.Close returned error: %v", closeErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Spine.Close to finish")
	}

	// Subsequent DispatchPending on the closed Spine must fail closed with ErrSpineClosed.
	if _, err := sp.DispatchPending(txID); !errors.Is(err, core.ErrSpineClosed) {
		t.Fatalf("expected ErrSpineClosed on closed Spine, got %v", err)
	}

	// Reopening a fresh Spine on the same WorkDir must replay the action as ACKED (not UNKNOWN).
	reopened, err := core.New(core.Config{
		BaseDir:         baseDir,
		WorkDir:         workDir,
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatalf("reopen core.New: %v", err)
	}
	defer func() {
		if err := reopened.Close(); err != nil {
			t.Errorf("reopened.Close: %v", err)
		}
	}()

	replayed, ok := reopened.Gate.GetDraft(actionID)
	if !ok {
		t.Fatalf("reopened Spine missing action %s", actionID)
	}
	if replayed.Status != "ACKED" {
		t.Fatalf("reopened Spine replayed status %q, want ACKED", replayed.Status)
	}
	if replayed.Receipt != "rcpt-durable-acked" {
		t.Fatalf("reopened Spine replayed receipt %q, want rcpt-durable-acked", replayed.Receipt)
	}
}
