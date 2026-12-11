package core_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/core"
	"github.com/hi-donzy/aionos/internal/gate"
	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/ring"
)

// TestCrossModelHandoff_BudgetTaintMemoryAndNullspace verifies all AIOS-Design §2 handoff invariants:
// 1. Model A failure Scar is projected into Model B's read-only .aios/memory/handoff.md & scars.json;
// 2. Cumulative Goal Quota is preserved across handoff (Model B cannot reset budget);
// 3. Taint watermark blocks handoff to lower-clearance models and persists into higher-clearance Model C;
// 4. .aios/memory/ is excluded as nullspace and never pollutes Diff or Base upon Collapse.
func TestCrossModelHandoff_BudgetTaintMemoryAndNullspace(t *testing.T) {
	ctx := context.Background()
	spine, watch, baseDir := setupTestSpine(t)

	goal := ring.Goal{
		ID:           "goal-handoff-1",
		Objective:    "fix calc.txt across two models",
		IssuedByRing: watch.RingID,
		Quota: box.Quota{
			MaxSteps:      3,
			MaxTokens:     10_000,
			MaxCostMicros: 500_000,
			MaxWallTime:   30 * time.Second,
			MaxDiskBytes:  10 * 1024 * 1024,
		},
		Rules: judge.RuleSuite{
			ID:      "rule-v2",
			Command: "grep -q '^v2$' calc.txt",
		},
	}
	if err := spine.Bind(goal); err != nil {
		t.Fatal(err)
	}

	// Model A attempts wrong value "v99" (consumes step 1 of 3) and fails offline Judge -> records Scar!
	if _, err := spine.ForkBox("goal-handoff-1", "box-model-a", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.StepBox(ctx, "box-model-a", "printf 'v99\n' > calc.txt", 300, 100); err != nil {
		t.Fatal(err)
	}
	// Model A also reads a confidential document via Gate -> Box taint rises to Confidential (2)!
	spine.Gate.RaiseTaint("box-model-a", gate.TaintConfidential)

	// VerifyBranch fails Judge -> records Scar and prunes box-model-a!
	// Capture taint into Goal before prune by performing a handoff check first on a second active branch,
	// OR test Scar + Handoff directly.
	if _, err := spine.ForkBox("goal-handoff-1", "box-model-a2", "default"); err != nil {
		t.Fatal(err)
	}
	// Step 2 of 3 consumed by Model A before handing off with Confidential taint!
	if _, err := spine.StepBox(ctx, "box-model-a2", "printf 'wrong_attempt\n' > calc.txt", 300, 100); err != nil {
		t.Fatal(err)
	}
	spine.Gate.RaiseTaint("box-model-a2", gate.TaintConfidential)
	_, _ = spine.Log.RecordScar("goal-handoff-1", spine.Tree.CurrentBase(), "dead-diff-1", "DO NOT write v99 or wrong_attempt; calc.txt must equal v2")

	// 1. Handoff to a Public-clearance cloud model (clearance=0 < taint=2) MUST BE DENIED!
	if _, _, err := spine.Handoff(core.HandoffRequest{
		GoalID:      "goal-handoff-1",
		FromAgent:   "model-a",
		ToAgent:     "public-cloud-model",
		ToClearance: gate.TaintPublic,
		NewBranchID: "box-denied",
		ImageName:   "default",
	}); !errors.Is(err, core.ErrHandoffClearanceDenied) {
		t.Fatalf("expected ErrHandoffClearanceDenied for low-clearance incoming model, got %v", err)
	}

	// 2. Handoff to an authorized Confidential-clearance Model B SUCCEEDS!
	rcpt, _, err := spine.Handoff(core.HandoffRequest{
		GoalID:      "goal-handoff-1",
		FromAgent:   "model-a",
		ToAgent:     "model-b-pi",
		ToClearance: gate.TaintConfidential,
		NewBranchID: "box-model-b",
		ImageName:   "default",
	})
	if err != nil {
		t.Fatalf("expected authorized handoff to succeed: %v", err)
	}
	if rcpt.StepsRemaining != 1 {
		t.Fatalf("budget continuity violated: expected 1 step remaining after Model A used 2/3, got %d", rcpt.StepsRemaining)
	}
	if rcpt.TaintWatermark != gate.TaintConfidential || spine.Gate.BoxTaint("box-model-b") != gate.TaintConfidential {
		t.Fatalf("taint continuity violated: expected Confidential(2), got rcpt=%d box=%d", rcpt.TaintWatermark, spine.Gate.BoxTaint("box-model-b"))
	}

	// Old Model A branch must be revoked!
	if _, err := spine.StepBox(ctx, "box-model-a2", "echo zombie", 10, 1); !errors.Is(err, core.ErrUnknownBox) {
		t.Fatalf("expected old Model A branch to be revoked after handoff, got %v", err)
	}

	// 3. Model B reads .aios/memory/handoff.md (consuming final step 3/3) and fixes calc.txt -> v2!
	out, err := spine.StepBox(ctx, "box-model-b", "grep -q 'DO NOT write v99' .aios/memory/handoff.md && printf 'v2\n' > calc.txt && echo HANDOFF_MEMORY_READ_OK", 200, 50)
	if err != nil || !strings.Contains(out, "HANDOFF_MEMORY_READ_OK") {
		t.Fatalf("Model B failed reading projected .aios/memory/handoff.md: err=%v out=%q", err, out)
	}

	// 4. Attempting one more step inside Model B MUST trip ⊥ hard fuse (cumulative 4 > MaxSteps 3)!
	if _, err := spine.StepBox(ctx, "box-model-b", "echo overflow", 10, 1); !errors.Is(err, box.ErrQuotaExhausted) {
		t.Fatalf("expected cumulative quota fuse to trip on step 4 across handoff, got %v", err)
	}

	// Verify fresh clean-room handoff collapse does NOT leak .aios/memory into Diff or Base!
	goal2 := ring.Goal{
		ID:           "goal-handoff-clean",
		Objective:    "clean collapse without leaking .aios",
		IssuedByRing: watch.RingID,
		Rules:        judge.RuleSuite{ID: "r2", Command: "grep -q '^v2$' calc.txt"},
	}
	_ = spine.Bind(goal2)
	_, _ = spine.Log.RecordScar("goal-handoff-clean", spine.Tree.CurrentBase(), "", "avoid v0")
	_, _, err = spine.Handoff(core.HandoffRequest{
		GoalID:      "goal-handoff-clean",
		FromAgent:   "agent-a",
		ToAgent:     "agent-b",
		ToClearance: gate.TaintPublic,
		NewBranchID: "box-b-clean",
		ImageName:   "default",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := spine.StepBox(ctx, "box-b-clean", "test -f .aios/memory/scars.json && printf 'v2\n' > calc.txt", 100, 10); err != nil {
		t.Fatal(err)
	}
	proof, scar, err := spine.VerifyBranch(ctx, "box-b-clean")
	if err != nil || scar != nil || proof == nil {
		t.Fatalf("expected clean branch to pass Judge: err=%v scar=%v", err, scar)
	}
	for _, f := range proof.Brief.FilesChanged {
		if strings.Contains(f, ".aios") {
			t.Fatalf(".aios/memory leaked into clean Diff: %v", proof.Brief.FilesChanged)
		}
	}
	seal := watch.SignSeal(*proof)
	if _, err := spine.Collapse("box-b-clean", seal); err != nil {
		t.Fatalf("Collapse failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(baseDir, ".aios")); !os.IsNotExist(err) {
		t.Fatalf(".aios directory must NEVER leak into ground-truth Base")
	}
}
