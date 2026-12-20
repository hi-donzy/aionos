package core_test

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/core"
	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/ring"
)

func openDurableTestSpine(t *testing.T, baseDir, workDir string, watch *ring.Device) *core.Spine {
	t.Helper()
	spine, err := core.New(core.Config{
		BaseDir:         baseDir,
		WorkDir:         workDir,
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatalf("core.New failed: %v", err)
	}
	spine.EnrollRing(watch.Identity())
	return spine
}

func setupDurableTestDirs(t *testing.T) (string, string, *ring.Device) {
	t.Helper()
	tmp := t.TempDir()
	baseDir := filepath.Join(tmp, "repo")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "calc.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	watch, err := ring.Generate("ring-durable-budget")
	if err != nil {
		t.Fatal(err)
	}
	return baseDir, workDir, watch
}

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

func TestGoalBudget_PersistsAcrossRestartAndReusedBranchID(t *testing.T) {
	ctx := context.Background()
	baseDir, workDir, watch := setupDurableTestDirs(t)

	goal := ring.Goal{
		ID:           "goal-persist-restart",
		Objective:    "durable step and cost budget",
		IssuedByRing: watch.RingID,
		Quota:        box.Quota{MaxSteps: 2, MaxTokens: 1000, MaxCostMicros: 100},
		Rules:        judge.RuleSuite{ID: "r1", Command: "true"},
	}

	sp1 := openDurableTestSpine(t, baseDir, workDir, watch)
	if err := sp1.Bind(goal); err != nil {
		t.Fatalf("sp1.Bind failed: %v", err)
	}
	if _, err := sp1.ForkBox(goal.ID, "b1", "default"); err != nil {
		t.Fatalf("sp1.ForkBox failed: %v", err)
	}
	if _, err := sp1.StepBox(ctx, "b1", "echo step1 > out.txt", 10, 40); err != nil {
		t.Fatalf("sp1.StepBox step 1 failed: %v", err)
	}
	if err := sp1.Close(); err != nil {
		t.Fatalf("sp1.Close failed: %v", err)
	}

	// Reopen Spine on the same directories and re-bind identical goal.
	sp2 := openDurableTestSpine(t, baseDir, workDir, watch)
	defer func() { _ = sp2.Close() }()
	if err := sp2.Bind(goal); err != nil {
		t.Fatalf("sp2.Bind failed: %v", err)
	}
	inst2, err := sp2.ForkBox(goal.ID, "b1", "default")
	if err != nil {
		t.Fatalf("sp2.ForkBox(b1) failed: %v", err)
	}
	// Step 2 must execute on the reused branchID without colliding with step 1's anon ID.
	if _, err := sp2.StepBox(ctx, "b1", "echo step2 > out.txt", 10, 40); err != nil {
		t.Fatalf("sp2.StepBox step 2 failed: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(inst2.Spec.WorkDir, "out.txt"))
	if err != nil {
		t.Fatalf("read out.txt after restart: %v", err)
	}
	if got := strings.TrimSpace(string(raw)); got != "step2" {
		t.Fatalf("out.txt = %q, want %q", got, "step2")
	}

	// Step 3 must fail closed because MaxSteps == 2 was exhausted across the restart.
	if _, err := sp2.StepBox(ctx, "b1", "echo step3 > out.txt", 10, 10); !errors.Is(err, box.ErrQuotaExhausted) {
		t.Fatalf("sp2.StepBox step 3 err = %v, want ErrQuotaExhausted", err)
	}
}

func TestGoalBudget_UnsettledReservationSurvivesRestart(t *testing.T) {
	baseDir, workDir, watch := setupDurableTestDirs(t)

	goal := ring.Goal{
		ID:           "goal-unsettled-restart",
		Objective:    "unsettled reservation survives restart",
		IssuedByRing: watch.RingID,
		Quota:        box.Quota{MaxSteps: 4, MaxTokens: 1000, MaxCostMicros: 100},
		Rules:        judge.RuleSuite{ID: "r1", Command: "true"},
	}

	sp1 := openDurableTestSpine(t, baseDir, workDir, watch)
	if err := sp1.Bind(goal); err != nil {
		t.Fatalf("sp1.Bind failed: %v", err)
	}
	if _, err := sp1.ForkBox(goal.ID, "b-disc", "default"); err != nil {
		t.Fatalf("sp1.ForkBox failed: %v", err)
	}
	// Cancel context before Exec so reservation remains unsettled.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _ = sp1.StepBox(cctx, "b-disc", "echo canceled", 10, 70)
	if err := sp1.Close(); err != nil {
		t.Fatalf("sp1.Close failed: %v", err)
	}

	sp2 := openDurableTestSpine(t, baseDir, workDir, watch)
	defer func() { _ = sp2.Close() }()
	if err := sp2.Bind(goal); err != nil {
		t.Fatalf("sp2.Bind failed: %v", err)
	}
	inst2, err := sp2.ForkBox(goal.ID, "b-next", "default")
	if err != nil {
		t.Fatalf("sp2.ForkBox failed: %v", err)
	}
	steps, _, _, _, cost, _ := inst2.Meter.Usage()
	if steps != 1 || cost != 70 {
		t.Fatalf("replayed usage = (steps=%d, cost=%d), want (1, 70)", steps, cost)
	}
	// Requesting 40 micros on top of the retained 70 micros exceeds MaxCostMicros=100.
	if _, err := sp2.StepBox(context.Background(), "b-next", "true", 10, 40); !errors.Is(err, box.ErrQuotaExhausted) {
		t.Fatalf("StepBox exceeding retained reservation = %v, want ErrQuotaExhausted", err)
	}
}

func TestGoalBudget_ContractConflictAcrossRestartFailsClosed(t *testing.T) {
	baseDir, workDir, watch := setupDurableTestDirs(t)

	goal := ring.Goal{
		ID:           "goal-conflict-restart",
		Objective:    "prevent quota inflation after restart",
		IssuedByRing: watch.RingID,
		Quota:        box.Quota{MaxSteps: 2, MaxTokens: 500, MaxCostMicros: 100, MaxWallTime: time.Minute},
		Rules:        judge.RuleSuite{ID: "r1", Command: "true"},
	}

	sp1 := openDurableTestSpine(t, baseDir, workDir, watch)
	if err := sp1.Bind(goal); err != nil {
		t.Fatalf("sp1.Bind failed: %v", err)
	}
	if err := sp1.Close(); err != nil {
		t.Fatalf("sp1.Close failed: %v", err)
	}

	sp2 := openDurableTestSpine(t, baseDir, workDir, watch)
	defer func() { _ = sp2.Close() }()

	inflatedSteps := goal
	inflatedSteps.Quota.MaxSteps = 10
	if err := sp2.Bind(inflatedSteps); !errors.Is(err, core.ErrGoalConflict) {
		t.Fatalf("Bind with inflated MaxSteps = %v, want ErrGoalConflict", err)
	}

	inflatedCost := goal
	inflatedCost.Quota.MaxCostMicros = 500
	if err := sp2.Bind(inflatedCost); !errors.Is(err, core.ErrGoalConflict) {
		t.Fatalf("Bind with inflated MaxCostMicros = %v, want ErrGoalConflict", err)
	}

	inflatedWall := goal
	inflatedWall.Quota.MaxWallTime = 10 * time.Minute
	if err := sp2.Bind(inflatedWall); !errors.Is(err, core.ErrGoalConflict) {
		t.Fatalf("Bind with inflated MaxWallTime = %v, want ErrGoalConflict", err)
	}
}

func TestGoalBudget_ImmutableWallClockDeadlineAcrossRestart(t *testing.T) {
	baseDir, workDir, watch := setupDurableTestDirs(t)

	goal := ring.Goal{
		ID:           "goal-deadline-restart",
		Objective:    "deadline never resets on restart",
		IssuedByRing: watch.RingID,
		Quota:        box.Quota{MaxSteps: 5, MaxTokens: 1000, MaxCostMicros: 1000, MaxWallTime: 60 * time.Millisecond},
		Rules:        judge.RuleSuite{ID: "r1", Command: "true"},
	}

	sp1 := openDurableTestSpine(t, baseDir, workDir, watch)
	if err := sp1.Bind(goal); err != nil {
		t.Fatalf("sp1.Bind failed: %v", err)
	}
	if err := sp1.Close(); err != nil {
		t.Fatalf("sp1.Close failed: %v", err)
	}

	time.Sleep(100 * time.Millisecond)

	sp2 := openDurableTestSpine(t, baseDir, workDir, watch)
	defer func() { _ = sp2.Close() }()
	if err := sp2.Bind(goal); err != nil {
		t.Fatalf("sp2.Bind failed: %v", err)
	}
	if _, err := sp2.ForkBox(goal.ID, "b-late", "default"); err != nil {
		t.Fatalf("sp2.ForkBox failed: %v", err)
	}
	if _, err := sp2.StepBox(context.Background(), "b-late", "true", 10, 10); !errors.Is(err, box.ErrQuotaExhausted) {
		t.Fatalf("StepBox past original deadline after restart = %v, want ErrQuotaExhausted", err)
	}
}

func TestGoalBudget_HaltedStateSurvivesRestart(t *testing.T) {
	baseDir, workDir, watch := setupDurableTestDirs(t)

	goal := ring.Goal{
		ID:           "goal-halt-restart",
		Objective:    "halted meter survives restart",
		IssuedByRing: watch.RingID,
		Quota:        box.Quota{MaxSteps: 5, MaxTokens: 1000, MaxCostMicros: 1000, MaxDiskBytes: 64 * 1024},
		Rules:        judge.RuleSuite{ID: "r1", Command: "true"},
	}

	sp1 := openDurableTestSpine(t, baseDir, workDir, watch)
	if err := sp1.Bind(goal); err != nil {
		t.Fatalf("sp1.Bind failed: %v", err)
	}
	inst1, err := sp1.ForkBox(goal.ID, "b-halt", "default")
	if err != nil {
		t.Fatalf("sp1.ForkBox failed: %v", err)
	}
	// Trigger a durable settlement overrun halt on the shared meter.
	if _, err := inst1.Meter.Reserve("ov-step", 10, 10); err != nil {
		t.Fatalf("Reserve failed: %v", err)
	}
	if err := inst1.Meter.Settle("ov-step", 20, 10, 0); !errors.Is(err, box.ErrQuotaExhausted) {
		t.Fatalf("Settle overrun = %v, want ErrQuotaExhausted", err)
	}
	if err := sp1.Close(); err != nil {
		t.Fatalf("sp1.Close failed: %v", err)
	}

	sp2 := openDurableTestSpine(t, baseDir, workDir, watch)
	defer func() { _ = sp2.Close() }()
	if err := sp2.Bind(goal); err != nil {
		t.Fatalf("sp2.Bind failed: %v", err)
	}
	if _, err := sp2.ForkBox(goal.ID, "b-after-halt", "default"); err != nil {
		t.Fatalf("sp2.ForkBox failed: %v", err)
	}
	if _, err := sp2.StepBox(context.Background(), "b-after-halt", "true", 1, 1); !errors.Is(err, box.ErrQuotaExhausted) {
		t.Fatalf("StepBox after persisted halt = %v, want ErrQuotaExhausted", err)
	}
}

func TestGoalBudget_BindDeadlineOverflowFailsClosedWithoutCorruptingLog(t *testing.T) {
	baseDir, workDir, watch := setupDurableTestDirs(t)

	sp1 := openDurableTestSpine(t, baseDir, workDir, watch)
	overflowGoal := ring.Goal{
		ID:           "goal-deadline-overflow",
		Objective:    "reject wall time overflowing int64 nanoseconds",
		IssuedByRing: watch.RingID,
		Quota: box.Quota{
			MaxSteps:      5,
			MaxTokens:     1000,
			MaxCostMicros: 1000,
			MaxWallTime:   time.Duration(math.MaxInt64),
			MaxDiskBytes:  1024 * 1024,
		},
		Rules: judge.RuleSuite{ID: "r1", Command: "true"},
	}

	if err := sp1.Bind(overflowGoal); !errors.Is(err, core.ErrInvalidGoal) {
		t.Fatalf("Bind(MaxInt64 MaxWallTime) = %v, want ErrInvalidGoal", err)
	}
	if entries := sp1.Log.List(); len(entries) != 0 {
		t.Fatalf("Log entries after rejected overflow Bind = %d, want 0", len(entries))
	}
	if err := sp1.Close(); err != nil {
		t.Fatalf("sp1.Close failed: %v", err)
	}

	// Reopening Spine must succeed cleanly because no corrupt bind entry was persisted.
	sp2 := openDurableTestSpine(t, baseDir, workDir, watch)
	defer func() { _ = sp2.Close() }()
	if entries := sp2.Log.List(); len(entries) != 0 {
		t.Fatalf("reopened Log entries = %d, want 0", len(entries))
	}
}
