package core_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/ring"
)

func TestStepBox_ReForkedBranchIDExecutesWithoutAnonCollision(t *testing.T) {
	ctx := context.Background()
	spine, watch, _ := setupTestSpine(t)
	defer func() { _ = spine.Close() }()

	goal := ring.Goal{
		ID:           "goal-refork-anon",
		Objective:    "verify reforked branch executes step",
		IssuedByRing: watch.RingID,
		Quota:        box.Quota{MaxSteps: 4, MaxTokens: 1000, MaxCostMicros: 1000},
		Rules:        judge.RuleSuite{ID: "r1", Command: "true"},
	}
	if err := spine.Bind(goal); err != nil {
		t.Fatalf("Bind failed: %v", err)
	}

	inst1, err := spine.ForkBox(goal.ID, "b1", "default")
	if err != nil {
		t.Fatalf("first ForkBox failed: %v", err)
	}
	if _, err := spine.StepBox(ctx, "b1", "echo first > marker.txt", 10, 10); err != nil {
		t.Fatalf("first StepBox failed: %v", err)
	}
	if err := spine.DiscardBranch("b1", "discard before refork"); err != nil {
		t.Fatalf("DiscardBranch failed: %v", err)
	}

	inst2, err := spine.ForkBox(goal.ID, "b1", "default")
	if err != nil {
		t.Fatalf("second ForkBox failed: %v", err)
	}
	if _, err := spine.StepBox(ctx, "b1", "echo second > marker.txt", 10, 10); err != nil {
		t.Fatalf("second StepBox failed: %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(inst2.Spec.WorkDir, "marker.txt"))
	if err != nil {
		t.Fatalf("read marker.txt on reforked branch: %v", err)
	}
	if got := strings.TrimSpace(string(raw)); got != "second" {
		t.Fatalf("marker.txt = %q, want %q", got, "second")
	}

	stepsUsed, _, _, _, _, _ := inst1.Meter.Usage()
	if stepsUsed != 2 {
		t.Fatalf("shared meter stepsUsed = %d, want 2", stepsUsed)
	}
}
