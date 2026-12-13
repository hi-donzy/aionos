package core_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/hi-donzy/aionos/internal/gate"
	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/ring"
)

func TestCollapse_PromotesCommittedDraftsToPendingOnFirstActionFailure(t *testing.T) {
	ctx := context.Background()
	spine, watch, _ := setupTestSpine(t)
	defer spine.Close()

	var firstID string
	spine.Gate.RegisterConnector(&callbackConnector{
		name: "email",
		onSend: func(d gate.Draft) (string, error) {
			if d.ID == firstID {
				return "", errors.New("network timeout after Point-A")
			}
			return "rcpt-" + d.ID, nil
		},
	})

	goal := ring.Goal{
		ID:           "goal-promote",
		Objective:    "update calc and stage two actions",
		IssuedByRing: watch.RingID,
		Rules:        judge.RuleSuite{ID: "r1", Command: "grep -q 'v2' calc.txt"},
	}
	if err := spine.Bind(goal); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.ForkBox(goal.ID, "b-prom", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.StepBox(ctx, "b-prom", "echo v2 > calc.txt", 10, 10); err != nil {
		t.Fatal(err)
	}

	d1, err := spine.Gate.StageDraft(gate.Draft{
		BoxID:     "b-prom",
		Connector: "email",
		Operation: "send",
		Target:    "a@example.com",
		SlotKey:   "slot-p1",
		Payload:   []byte(`{"to":"a@example.com","subject":"1","body":"1"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	firstID = d1.ID
	d2, err := spine.Gate.StageDraft(gate.Draft{
		BoxID:     "b-prom",
		Connector: "email",
		Operation: "send",
		Target:    "b@example.com",
		SlotKey:   "slot-p2",
		Payload:   []byte(`{"to":"b@example.com","subject":"2","body":"2"}`),
	})
	if err != nil {
		t.Fatal(err)
	}

	proof, scar, err := spine.VerifyBranch(ctx, "b-prom")
	if err != nil || scar != nil || proof == nil {
		t.Fatalf("VerifyBranch failed: proof=%v scar=%v err=%v", proof, scar, err)
	}
	seal := watch.SignSeal(*proof)
	res, err := spine.CollapseTx("tx-promote", "b-prom", seal)
	if err != nil {
		t.Fatalf("CollapseTx failed: %v", err)
	}
	if res.Errors[d1.ID] == "" {
		t.Fatalf("expected d1 failure error, got %+v", res)
	}

	got1, ok1 := spine.Gate.GetDraft(d1.ID)
	got2, ok2 := spine.Gate.GetDraft(d2.ID)
	if !ok1 || !ok2 {
		t.Fatalf("expected both drafts present: ok1=%v ok2=%v", ok1, ok2)
	}
	if got1.Status != "UNKNOWN" {
		t.Fatalf("expected e1 status UNKNOWN, got %q", got1.Status)
	}
	if got2.Status != "PENDING" {
		t.Fatalf("expected e2 status immediately promoted to PENDING, got %q", got2.Status)
	}

	pending := spine.Gate.PendingObligations()
	if len(pending) != 2 || pending[0].ID != d1.ID || pending[1].ID != d2.ID || pending[1].Status != "PENDING" {
		t.Fatalf("expected PendingObligations to report [e1=UNKNOWN, e2=PENDING], got %+v", pending)
	}
}

func TestDiscardBranch_PurgesUncommittedDraftsBeforeReuse(t *testing.T) {
	ctx := context.Background()
	spine, watch, _ := setupTestSpine(t)
	defer spine.Close()

	goal := ring.Goal{
		ID:           "goal-reuse",
		Objective:    "update calc cleanly",
		IssuedByRing: watch.RingID,
		Rules:        judge.RuleSuite{ID: "r1", Command: "grep -q 'v2' calc.txt"},
	}
	if err := spine.Bind(goal); err != nil {
		t.Fatal(err)
	}

	if _, err := spine.ForkBox(goal.ID, "b-reuse", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.Gate.StageDraft(gate.Draft{
		BoxID:     "b-reuse",
		Connector: "email",
		Operation: "send",
		Target:    "stale@example.com",
		Payload:   []byte(`{"to":"stale@example.com","subject":"old","body":"old"}`),
	}); err != nil {
		t.Fatal(err)
	}
	if err := spine.DiscardBranch("b-reuse", "discard attempt 1"); err != nil {
		t.Fatalf("DiscardBranch failed: %v", err)
	}
	if drafts := spine.Gate.DraftsForBox("b-reuse"); len(drafts) != 0 {
		t.Fatalf("expected uncommitted drafts purged on discard, got %+v", drafts)
	}

	// Reuse the exact same branch ID; stale drafts must not leak into the new branch's verification.
	if _, err := spine.ForkBox(goal.ID, "b-reuse", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.StepBox(ctx, "b-reuse", "echo v2 > calc.txt", 10, 10); err != nil {
		t.Fatal(err)
	}
	proof, scar, err := spine.VerifyBranch(ctx, "b-reuse")
	if err != nil || scar != nil || proof == nil {
		t.Fatalf("VerifyBranch failed: proof=%v scar=%v err=%v", proof, scar, err)
	}
	if len(proof.Brief.DraftPreviews) != 0 {
		t.Fatalf("stale drafts leaked into reused branch proof: %v", proof.Brief.DraftPreviews)
	}
}

func TestCollapse_12ActionsDispatchedInExactMonotonicStagingOrder(t *testing.T) {
	ctx := context.Background()
	spine, watch, _ := setupTestSpine(t)
	defer spine.Close()

	var mu sync.Mutex
	var sentTargets []string
	spine.Gate.RegisterConnector(&callbackConnector{
		name: "email",
		onSend: func(d gate.Draft) (string, error) {
			mu.Lock()
			sentTargets = append(sentTargets, d.Target)
			mu.Unlock()
			return "rcpt-" + d.Target, nil
		},
	})

	goal := ring.Goal{
		ID:           "goal-12-order",
		Objective:    "send 12 ordered actions",
		IssuedByRing: watch.RingID,
		Rules:        judge.RuleSuite{ID: "r1", Command: "grep -q 'v2' calc.txt"},
	}
	if err := spine.Bind(goal); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.ForkBox(goal.ID, "b-12", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.StepBox(ctx, "b-12", "echo v2 > calc.txt", 10, 10); err != nil {
		t.Fatal(err)
	}

	var wantTargets []string
	for i := 1; i <= 12; i++ {
		target := fmt.Sprintf("step%d@example.com", i)
		wantTargets = append(wantTargets, target)
		if _, err := spine.Gate.StageDraft(gate.Draft{
			BoxID:     "b-12",
			Connector: "email",
			Operation: "send",
			Target:    target,
			SlotKey:   fmt.Sprintf("slot-%d", i),
			Payload:   []byte(fmt.Sprintf(`{"to":"%s","subject":"s%d","body":"b%d"}`, target, i, i)),
		}); err != nil {
			t.Fatal(err)
		}
	}

	proof, scar, err := spine.VerifyBranch(ctx, "b-12")
	if err != nil || scar != nil || proof == nil {
		t.Fatalf("VerifyBranch failed: proof=%v scar=%v err=%v", proof, scar, err)
	}
	seal := watch.SignSeal(*proof)
	res, err := spine.CollapseTx("tx-12-order", "b-12", seal)
	if err != nil {
		t.Fatalf("CollapseTx failed: %v", err)
	}
	if len(res.Errors) != 0 {
		t.Fatalf("unexpected delivery errors: %v", res.Errors)
	}
	if len(sentTargets) != 12 {
		t.Fatalf("expected 12 sent targets, got %d", len(sentTargets))
	}
	for i := range wantTargets {
		if sentTargets[i] != wantTargets[i] {
			t.Fatalf("dispatch order mismatch at %d: got %s want %s (all=%v)", i, sentTargets[i], wantTargets[i], sentTargets)
		}
	}
}
