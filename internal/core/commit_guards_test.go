package core_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/core"
	"github.com/hi-donzy/aionos/internal/judge"
	aioslog "github.com/hi-donzy/aionos/internal/log"
	"github.com/hi-donzy/aionos/internal/ring"
	"github.com/hi-donzy/aionos/internal/tree"
)

func TestScarPersistenceFailure_PreventsBranchPruning(t *testing.T) {
	ctx := context.Background()

	t.Run("DiscardBranch", func(t *testing.T) {
		spine, watch, _ := setupTestSpine(t)
		goal := ring.Goal{
			ID:           "goal-scar-discard",
			Objective:    "update calc.txt",
			IssuedByRing: watch.RingID,
			Rules:        judge.RuleSuite{ID: "r1", Command: "grep -q 'v2' calc.txt"},
		}
		if err := spine.Bind(goal); err != nil {
			t.Fatal(err)
		}
		if _, err := spine.ForkBox(goal.ID, "b-disc", "default"); err != nil {
			t.Fatal(err)
		}
		if _, err := spine.StepBox(ctx, "b-disc", "echo v2 > calc.txt", 10, 10); err != nil {
			t.Fatal(err)
		}
		if proof, scar, err := spine.VerifyBranch(ctx, "b-disc"); err != nil || scar != nil || proof == nil {
			t.Fatalf("VerifyBranch failed: proof=%v scar=%v err=%v", proof, scar, err)
		}
		if err := spine.Log.Close(); err != nil {
			t.Fatal(err)
		}

		if err := spine.DiscardBranch("b-disc", "rejected by operator"); !errors.Is(err, aioslog.ErrLedgerClosed) {
			t.Fatalf("expected ErrLedgerClosed when Scar append fails, got %v", err)
		}
		if !spine.Tree.HasBranch("b-disc") {
			t.Fatal("branch was pruned despite Scar persistence failure")
		}
		if len(spine.ListCandidates()) != 1 {
			t.Fatalf("candidate was deleted despite Scar persistence failure: %v", spine.ListCandidates())
		}
	})

	t.Run("VerifyBranchScar", func(t *testing.T) {
		spine, watch, _ := setupTestSpine(t)
		goal := ring.Goal{
			ID:           "goal-scar-verify",
			Objective:    "update calc.txt",
			IssuedByRing: watch.RingID,
			Rules:        judge.RuleSuite{ID: "r1", Command: "grep -q 'v2' calc.txt"},
		}
		if err := spine.Bind(goal); err != nil {
			t.Fatal(err)
		}
		if _, err := spine.ForkBox(goal.ID, "b-bad", "default"); err != nil {
			t.Fatal(err)
		}
		// Leave calc.txt as v1 so Judge returns a Scar.
		if err := spine.Log.Close(); err != nil {
			t.Fatal(err)
		}

		proof, scar, err := spine.VerifyBranch(ctx, "b-bad")
		if !errors.Is(err, aioslog.ErrLedgerClosed) {
			t.Fatalf("expected ErrLedgerClosed from VerifyBranch scar append, got proof=%v scar=%v err=%v", proof, scar, err)
		}
		if !spine.Tree.HasBranch("b-bad") {
			t.Fatal("branch was pruned despite verification Scar persistence failure")
		}
	})

	t.Run("StepBoxQuotaScar", func(t *testing.T) {
		spine, watch, _ := setupTestSpine(t)
		goal := ring.Goal{
			ID:           "goal-scar-quota",
			Objective:    "trip quota",
			IssuedByRing: watch.RingID,
			Quota:        box.Quota{MaxSteps: 1, MaxTokens: 100, MaxCostMicros: 100},
			Rules:        judge.RuleSuite{ID: "r1", Command: "true"},
		}
		if err := spine.Bind(goal); err != nil {
			t.Fatal(err)
		}
		if _, err := spine.ForkBox(goal.ID, "b-quota", "default"); err != nil {
			t.Fatal(err)
		}
		if _, err := spine.StepBox(ctx, "b-quota", "true", 10, 10); err != nil {
			t.Fatal(err)
		}
		if err := spine.Log.Close(); err != nil {
			t.Fatal(err)
		}

		_, err := spine.StepBox(ctx, "b-quota", "true", 10, 10)
		if !errors.Is(err, box.ErrQuotaExhausted) || !errors.Is(err, aioslog.ErrLedgerClosed) {
			t.Fatalf("expected wrapped ErrQuotaExhausted + ErrLedgerClosed, got %v", err)
		}
		if !spine.Tree.HasBranch("b-quota") {
			t.Fatal("branch was pruned despite quota Scar persistence failure")
		}
	})
}

func TestScheduler_NonUTF8CommandOutputReplaysCleanly(t *testing.T) {
	ctx := context.Background()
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
	watch, err := ring.Generate("ring-cron-utf8")
	if err != nil {
		t.Fatal(err)
	}
	spine.EnrollRing(watch.Identity())

	sc := core.NewScheduler(spine, filepath.Join(tmp, "snaps"), 0)
	job := sc.AddJob(core.CronJob{
		ID:      "cron-bin",
		Name:    "binary output job",
		Command: `echo v2 > calc.txt && printf 'raw-\377\376-done'`,
		Goal: ring.Goal{
			ID:           "goal-cron-utf8",
			Objective:    "produce non-utf8 output",
			IssuedByRing: watch.RingID,
			Rules:        judge.RuleSuite{ID: "r1", Command: "grep -q 'v2' calc.txt"},
		},
		Enabled: true,
	})
	ran, err := sc.RunJobNow(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ran.LastStatus != "verified" {
		t.Fatalf("expected verified cron status, got %q (%s)", ran.LastStatus, ran.LastSummary)
	}
	if err := spine.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopening Spine must replay the ledger without hash-chain integrity error.
	reopened, err := core.New(core.Config{
		BaseDir:         baseDir,
		WorkDir:         workDir,
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatalf("failed to reopen Spine after non-UTF-8 cron summary: %v", err)
	}
	defer reopened.Close()
}

func TestCollapse_PostCommitWALFinalizationFailureBlocksM2(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0500 does not prevent writes as root")
	}
	ctx := context.Background()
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
	defer spine.Close()
	watch, err := ring.Generate("ring-wal-guard")
	if err != nil {
		t.Fatal(err)
	}
	spine.EnrollRing(watch.Identity())

	// Simulate post-M WAL finalization failure directly on Tree, then verify CollapseTx blocks M2.
	st1, err := spine.Tree.StageRevision(spine.Tree.CurrentRevision(), spine.Tree.CurrentBase(), []tree.FileDiff{
		{Path: "calc.txt", Op: "modify", SHA256: "dummy", Data: []byte("v2\n")},
	})
	if err != nil {
		t.Fatal(err)
	}
	walDir := filepath.Join(workDir, "tree", "commit-wal")
	if err := os.Chmod(walDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(walDir, 0o755) })
	if err := spine.Tree.FinalizeStagedRevision(st1); !errors.Is(err, tree.ErrWALFinalizationBlocked) {
		t.Fatalf("expected ErrWALFinalizationBlocked, got %v", err)
	}
	if err := os.Chmod(walDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Prepare a verified candidate for M2 and attempt CollapseTx -> must fail closed.
	goal := ring.Goal{
		ID:           "goal-m2",
		Objective:    "update calc.txt to v3",
		IssuedByRing: watch.RingID,
		Rules:        judge.RuleSuite{ID: "r2", Command: "grep -q 'v3' calc.txt"},
	}
	if err := spine.Bind(goal); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.ForkBox(goal.ID, "b-m2", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.StepBox(ctx, "b-m2", "echo v3 > calc.txt", 10, 10); err != nil {
		t.Fatal(err)
	}
	proof, scar, err := spine.VerifyBranch(ctx, "b-m2")
	if err != nil || scar != nil || proof == nil {
		t.Fatalf("VerifyBranch failed: proof=%v scar=%v err=%v", proof, scar, err)
	}
	seal := watch.SignSeal(*proof)
	if _, err := spine.CollapseTx("tx-m2", "b-m2", seal); !errors.Is(err, tree.ErrWALFinalizationBlocked) {
		t.Fatalf("expected CollapseTx M2 blocked with ErrWALFinalizationBlocked, got %v", err)
	}

	// Reconcile WAL and verify M2 now succeeds.
	if err := spine.Tree.ReconcilePendingWAL(); err != nil {
		t.Fatalf("ReconcilePendingWAL failed: %v", err)
	}
	if _, err := spine.CollapseTx("tx-m2", "b-m2", seal); err != nil {
		t.Fatalf("CollapseTx M2 failed after WAL reconciliation: %v", err)
	}
}
