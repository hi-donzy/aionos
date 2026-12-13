package core_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/core"
	"github.com/hi-donzy/aionos/internal/gate"
	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/ring"
)

// TestParallelRace_AutoPruneAndFreezeWinner verifies 3 concurrent Box branches racing:
// 1 dirty /tmp cheat + 1 wrong answer are pruned into Log Scars;
// 1 valid branch wins, auto-freezes, and collapses upon Ring's Seal.
func TestParallelRace_AutoPruneAndFreezeWinner(t *testing.T) {
	ctx := context.Background()
	spine, watch, baseDir := setupTestSpine(t)

	res, err := spine.Race(ctx, core.RaceRequest{
		Goal: ring.Goal{
			ID:           "goal-race-3way",
			Objective:    "race 3 strategies to produce v2",
			IssuedByRing: watch.RingID,
			Rules: judge.RuleSuite{
				ID:      "rule-v2-clean",
				Command: "test ! -e tmp/cheat && grep -qx 'v2' calc.txt",
			},
		},
		Candidates: []core.RaceCandidate{
			{BranchID: "r-dirty", Command: "mkdir -p tmp && echo 1 > tmp/cheat && echo bad > calc.txt"},
			{BranchID: "r-wrong", Command: "echo wrong > calc.txt"},
			{BranchID: "r-good", Command: "printf 'v2\n' > calc.txt"},
		},
		FreezeWinner: true,
	})
	if err != nil {
		t.Fatalf("Race failed: %v", err)
	}
	if res.WinnerBranchID != "r-good" || res.WinnerProof == nil {
		t.Fatalf("expected r-good to win Race, got %+v", res)
	}
	if res.PrunedCount != 2 {
		t.Fatalf("expected 2 pruned losers, got %d", res.PrunedCount)
	}
	if !res.WinnerFrozen {
		t.Fatalf("expected winning branch to be auto-frozen while awaiting Ring Seal")
	}

	handoff := spine.Log.ProjectHandoff("goal-race-3way", gate.TaintPublic)
	if len(handoff.Scars) < 2 {
		t.Fatalf("expected at least 2 Scars recorded from pruned branches, got %d", len(handoff.Scars))
	}

	// Sign Seal locally on Ring and collapse the frozen winner!
	seal := watch.SignSeal(*res.WinnerProof)
	col, err := spine.Collapse(res.WinnerBranchID, seal)
	if err != nil || col.NewBase == "" {
		t.Fatalf("expected Collapse of frozen winner to succeed: err=%v col=%+v", err, col)
	}
	got, _ := os.ReadFile(filepath.Join(baseDir, "calc.txt"))
	if strings.TrimSpace(string(got)) != "v2" {
		t.Fatalf("expected base calc.txt='v2', got %q", string(got))
	}
}

// TestScheduler_AutoFreezeAndCronWake verifies idle Box auto-freezing and periodic Cron job execution.
func TestScheduler_AutoFreezeAndCronWake(t *testing.T) {
	ctx := context.Background()
	spine, watch, _ := setupTestSpine(t)

	sched := core.NewScheduler(spine, filepath.Join(t.TempDir(), "snaps"), 40*time.Millisecond)
	sched.Start(20 * time.Millisecond)
	defer sched.Stop()

	// 1. Idle branch auto-freeze check
	g := ring.Goal{ID: "goal-idle", Objective: "idle test", IssuedByRing: watch.RingID}
	if err := spine.Bind(g); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.ForkBox("goal-idle", "box-idle-1", "default"); err != nil {
		t.Fatal(err)
	}
	sched.TouchBranch("box-idle-1")

	deadline := time.Now().Add(1 * time.Second)
	for !sched.IsFrozen("box-idle-1") && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if !sched.IsFrozen("box-idle-1") {
		t.Fatalf("expected idle branch box-idle-1 to auto-freeze after 40ms")
	}

	// 2. Recurring Cron wake job check
	job := sched.AddJob(core.CronJob{
		ID:              "patrol-1",
		Name:            "daily-check",
		IntervalSeconds: 60,
		Command:         "printf 'v2\n' > calc.txt && echo PATROL_OK",
		Enabled:         true,
		Goal: ring.Goal{
			Objective:    "periodic check",
			IssuedByRing: watch.RingID,
			Rules:        judge.RuleSuite{ID: "r-cron", Command: "grep -qx 'v2' calc.txt"},
		},
	})
	ran, err := sched.RunJobNow(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ran.RunCount < 1 || ran.LastStatus != "verified" {
		t.Fatalf("expected CronJob to run and verify, got %+v", ran)
	}
}

// TestParallelRace_HumanJudgeKeepAllSurvivors verifies Count expansion + Human Judge mode:
// all 3 clean-room-safe branches survive and auto-freeze, human rejects #1, seals #2, and #3 is auto-cleaned.
func TestParallelRace_HumanJudgeKeepAllSurvivors(t *testing.T) {
	ctx := context.Background()
	spine, watch, baseDir := setupTestSpine(t)

	res, err := spine.Race(ctx, core.RaceRequest{
		Goal: ring.Goal{
			ID:           "goal-human-judge",
			Objective:    "compare 3 creative styles and let human pick",
			IssuedByRing: watch.RingID,
			// Empty command with ExplicitNA: clean-room Judge strips /tmp and enforces 0 residuals.
			Rules: judge.RuleSuite{ID: "safety-only", ExplicitNA: true},
		},
		Candidates: []core.RaceCandidate{
			{BranchID: "style-a", Command: "printf 'style-A\n' > calc.txt && echo Option A"},
			{BranchID: "style-b", Command: "printf 'style-B\n' > calc.txt && echo Option B"},
			{BranchID: "style-c", Command: "printf 'style-C\n' > calc.txt && echo Option C"},
		},
		KeepAllSurvivors: true,
		FreezeWinner:     true,
	})
	if err != nil {
		t.Fatalf("Human Judge Race failed: %v", err)
	}
	if res.JudgeMode != "human" || len(res.Survivors) != 3 {
		t.Fatalf("expected 3 survivors in human judge mode, got mode=%s len=%d", res.JudgeMode, len(res.Survivors))
	}
	for _, s := range res.Survivors {
		if !s.Frozen {
			t.Fatalf("expected survivor %s to be auto-frozen", s.BranchID)
		}
	}

	// Human rejects style-a with a reason -> recorded as Scar in Log!
	if err := spine.DiscardBranch("style-a", "too verbose"); err != nil {
		t.Fatalf("DiscardBranch failed: %v", err)
	}

	// Human picks style-b (index 1) and signs local Seal!
	chosen := res.Survivors[1]
	seal := watch.SignSeal(chosen.Proof)
	col, err := spine.Collapse(chosen.BranchID, seal)
	if err != nil || col.NewBase == "" {
		t.Fatalf("Collapse of human-selected style-b failed: err=%v", err)
	}
	got, _ := os.ReadFile(filepath.Join(baseDir, "calc.txt"))
	if strings.TrimSpace(string(got)) != "style-B" {
		t.Fatalf("expected calc.txt='style-B', got %q", string(got))
	}
	// Sibling style-c must have been automatically cleaned up on Collapse!
	if err := spine.DiscardBranch("style-c", ""); err == nil {
		t.Fatalf("expected unselected sibling style-c to be auto-pruned upon Collapse")
	}

	// Verify Count expansion helper works with a single candidate template.
	resCount, err := spine.Race(ctx, core.RaceRequest{
		Goal: ring.Goal{
			ID:           "goal-count-3",
			Objective:    "spin up 3 identical parallel boxes",
			IssuedByRing: watch.RingID,
			Rules:        judge.RuleSuite{ID: "count-safety-only", ExplicitNA: true},
		},
		Candidates:       []core.RaceCandidate{{Command: "echo hi > out.txt"}},
		Count:            3,
		KeepAllSurvivors: true,
	})
	if err != nil || len(resCount.Survivors) != 3 {
		t.Fatalf("expected Count=3 to spawn 3 survivors, got err=%v len=%d", err, len(resCount.Survivors))
	}
}

func TestSchedulerStopDrainsInFlightTickWithoutDeadlock(t *testing.T) {
	tmp := t.TempDir()
	baseDir := filepath.Join(tmp, "repo")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "calc.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	var enterOnce sync.Once

	sp, err := core.New(core.Config{
		BaseDir:         baseDir,
		WorkDir:         workDir,
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
		JudgeRunner: func(_ context.Context, _, _ string) (string, error) {
			enterOnce.Do(func() { close(entered) })
			<-release
			return "ok", nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()

	watch, err := ring.Generate("sched-drain-ring")
	if err != nil {
		t.Fatal(err)
	}
	sp.EnrollRing(watch.Identity())

	sched := core.NewScheduler(sp, filepath.Join(tmp, "snaps"), 30*time.Second)
	sched.AddJob(core.CronJob{
		ID:              "drain-job",
		Name:            "blocking-tick",
		IntervalSeconds: 60,
		Command:         "printf 'v2\n' > calc.txt",
		Enabled:         true,
		Goal: ring.Goal{
			Objective:    "verify stop drains in-flight tick",
			IssuedByRing: watch.RingID,
			Rules:        judge.RuleSuite{ID: "r-drain", Command: "true"},
		},
	})

	sched.Start(10 * time.Millisecond)

	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for scheduler tick to enter in-flight job")
	}

	stopDone := make(chan struct{})
	go func() {
		sched.Stop()
		close(stopDone)
	}()

	select {
	case <-stopDone:
		t.Fatal("Scheduler.Stop returned while in-flight tick was still running")
	case <-time.After(50 * time.Millisecond):
	}

	close(release)

	select {
	case <-stopDone:
	case <-time.After(3 * time.Second):
		t.Fatal("Scheduler.Stop deadlocked after releasing in-flight tick")
	}

	// Second Stop call must return immediately and safely.
	sched.Stop()

	jobs := sched.ListJobs()
	if len(jobs) != 1 || jobs[0].RunCount != 1 {
		t.Fatalf("expected RunCount=1 after drained tick, got %+v", jobs)
	}
}
