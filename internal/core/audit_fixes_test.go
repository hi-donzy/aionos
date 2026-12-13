package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/gate"
	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/ring"
	"github.com/hi-donzy/aionos/internal/tree"
)

type auditHookConnector struct {
	name   string
	onSend func(d gate.Draft) (string, error)
}

func (c *auditHookConnector) Name() string                                  { return c.name }
func (c *auditHookConnector) Observe(_ string) ([]byte, string, int, error) { return nil, "", gate.TaintPublic, nil }
func (c *auditHookConnector) Preview(d gate.Draft) string                   { return d.Target }
func (c *auditHookConnector) Send(d gate.Draft) (string, error)             { return c.onSend(d) }
func (c *auditHookConnector) QueryReceipt(_ string) (string, string, error) { return "UNKNOWN", "", nil }

type closeLogOnExecDriver struct {
	inner box.Driver
	lg    interface{ Close() error }
}

func (d *closeLogOnExecDriver) Kind() box.Kind { return d.inner.Kind() }
func (d *closeLogOnExecDriver) Exec(ctx context.Context, spec box.Spec, command string, out io.Writer) error {
	_ = d.lg.Close()
	return errors.New("injected step failure")
}
func (d *closeLogOnExecDriver) Freeze(ctx context.Context, id, snapDir string) error {
	return d.inner.Freeze(ctx, id, snapDir)
}
func (d *closeLogOnExecDriver) Wake(ctx context.Context, id, snapDir string) error {
	return d.inner.Wake(ctx, id, snapDir)
}
func (d *closeLogOnExecDriver) Destroy(ctx context.Context, id string) error {
	return d.inner.Destroy(ctx, id)
}

func TestForkBox_BumpsGenAndInvalidatesCompositesBeforePurgingDrafts(t *testing.T) {
	ctx := context.Background()
	sp, watch, _ := newWhiteboxSpine(t, nil)
	defer sp.Close()

	goalA := ring.Goal{ID: "gA", Objective: "a", IssuedByRing: watch.RingID, Rules: judge.RuleSuite{ID: "rA", Command: "test -f a.txt"}}
	goalB := ring.Goal{ID: "gB", Objective: "b", IssuedByRing: watch.RingID, Rules: judge.RuleSuite{ID: "rB", Command: "test -f b.txt"}}
	if err := sp.Bind(goalA); err != nil {
		t.Fatal(err)
	}
	if err := sp.Bind(goalB); err != nil {
		t.Fatal(err)
	}

	if _, err := sp.ForkBox("gA", "bA", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.StepBox(ctx, "bA", "echo a > a.txt", 10, 10); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.Gate.StageDraft(gate.Draft{
		BoxID: "bA", Connector: "email", Operation: "send", Target: "a@example.com",
		Payload: []byte(`{"to":"a@example.com","subject":"a","body":"a"}`),
	}); err != nil {
		t.Fatal(err)
	}
	proofA, scarA, err := sp.VerifyBranch(ctx, "bA")
	if err != nil || scarA != nil || proofA == nil {
		t.Fatalf("VerifyBranch(bA) failed: proof=%v scar=%v err=%v", proofA, scarA, err)
	}

	if _, err := sp.ForkBox("gB", "bB", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.StepBox(ctx, "bB", "echo b > b.txt", 10, 10); err != nil {
		t.Fatal(err)
	}
	if _, _, err := sp.VerifyBranch(ctx, "bB"); err != nil {
		t.Fatal(err)
	}

	proofAB, scarAB, err := sp.ComposeFootprints(ctx, "bA", "bB", "bAB", []string{"a.txt"}, []string{"b.txt"}, true, true)
	if err != nil || scarAB != nil || proofAB == nil {
		t.Fatalf("Compose(bA,bB) failed: proof=%v scar=%v err=%v", proofAB, scarAB, err)
	}

	sealA := watch.SignSeal(*proofA)
	sealAB := watch.SignSeal(*proofAB)

	// Re-forking bA must bump bA's generation and invalidate both bA and composite bAB.
	if _, err := sp.ForkBox("gA", "bA", "default"); err != nil {
		t.Fatalf("re-ForkBox(bA) failed: %v", err)
	}
	if _, err := sp.CollapseTx("tx-old-a", "bA", sealA); !errors.Is(err, ErrProposalMismatch) {
		t.Fatalf("expected ErrProposalMismatch collapsing old bA after re-fork, got %v", err)
	}
	if _, err := sp.CollapseTx("tx-old-ab", "bAB", sealAB); !errors.Is(err, ErrProposalMismatch) {
		t.Fatalf("expected ErrProposalMismatch collapsing composite bAB after bA re-fork, got %v", err)
	}
	if drafts := sp.Gate.DraftsForBox("bA"); len(drafts) != 0 {
		t.Fatalf("expected old drafts purged on re-fork, got %+v", drafts)
	}

	// Concurrent race: ForkBox vs CollapseTx on the same branchID must never commit after purge.
	for i := 0; i < 8; i++ {
		sp2, watch2, _ := newWhiteboxSpine(t, nil)
		var sent atomic.Int32
		sp2.Gate.RegisterConnector(&auditHookConnector{
			name: "email",
			onSend: func(d gate.Draft) (string, error) {
				sent.Add(1)
				return "rcpt-" + d.ID, nil
			},
		})
		g := ring.Goal{ID: fmt.Sprintf("g-race-%d", i), Objective: "x", IssuedByRing: watch2.RingID, Rules: judge.RuleSuite{ID: "r", Command: "grep -q v2 calc.txt"}}
		if err := sp2.Bind(g); err != nil {
			t.Fatal(err)
		}
		if _, err := sp2.ForkBox(g.ID, "b1", "default"); err != nil {
			t.Fatal(err)
		}
		if _, err := sp2.StepBox(ctx, "b1", "echo v2 > calc.txt", 10, 10); err != nil {
			t.Fatal(err)
		}
		if _, err := sp2.Gate.StageDraft(gate.Draft{
			BoxID: "b1", Connector: "email", Operation: "send", Target: "x@example.com",
			Payload: []byte(`{"to":"x@example.com","subject":"x","body":"x"}`),
		}); err != nil {
			t.Fatal(err)
		}
		p, sc, err := sp2.VerifyBranch(ctx, "b1")
		if err != nil || sc != nil || p == nil {
			t.Fatalf("VerifyBranch failed: %v", err)
		}
		s := watch2.SignSeal(*p)

		start := make(chan struct{})
		var cErr, fErr error
		var res CollapseResult
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			res, cErr = sp2.CollapseTx(fmt.Sprintf("tx-rf-%d", i), "b1", s)
		}()
		go func() {
			defer wg.Done()
			<-start
			_, fErr = sp2.ForkBox(g.ID, "b1", "default")
		}()
		close(start)
		wg.Wait()
		_ = sp2.Close()

		if fErr != nil {
			t.Fatalf("iter %d re-ForkBox failed: %v", i, fErr)
		}
		if cErr == nil {
			// If CollapseTx won, its committed obligation must have dispatched (not been purged before commit).
			if sent.Load() != 1 || len(res.Receipts) != 1 {
				t.Fatalf("iter %d CollapseTx succeeded but obligation was lost/purged: sent=%d res=%+v", i, sent.Load(), res)
			}
		} else if !errors.Is(cErr, ErrProposalMismatch) {
			t.Fatalf("iter %d unexpected CollapseTx error: %v", i, cErr)
		}
	}
}

func TestCollapseTx_PostCommitReforkSurvivesCleanup(t *testing.T) {
	ctx := context.Background()
	sp, watch, _ := newWhiteboxSpine(t, nil)
	defer sp.Close()

	goal := ring.Goal{
		ID:           "goal-post-refork",
		Objective:    "update calc.txt",
		IssuedByRing: watch.RingID,
		Rules:        judge.RuleSuite{ID: "r1", Command: "grep -q 'v2' calc.txt"},
	}
	if err := sp.Bind(goal); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.ForkBox(goal.ID, "b-win", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.ForkBox(goal.ID, "b-sib", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.StepBox(ctx, "b-win", "echo v2 > calc.txt", 10, 10); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.Gate.StageDraft(gate.Draft{
		BoxID: "b-win", Connector: "email", Operation: "send", Target: "ops@example.com",
		Payload: []byte(`{"to":"ops@example.com","subject":"ok","body":"ok"}`),
	}); err != nil {
		t.Fatal(err)
	}
	proof, scar, err := sp.VerifyBranch(ctx, "b-win")
	if err != nil || scar != nil || proof == nil {
		t.Fatalf("VerifyBranch failed: proof=%v scar=%v err=%v", proof, scar, err)
	}
	seal := watch.SignSeal(*proof)

	var reforkErr error
	var newWinDir, newSibDir string
	sp.Gate.RegisterConnector(&auditHookConnector{
		name: "email",
		onSend: func(d gate.Draft) (string, error) {
			// During DispatchPending (post-commit, pre-cleanup), re-fork both b-win and b-sib.
			instW, err := sp.ForkBox(goal.ID, "b-win", "default")
			if err != nil {
				reforkErr = err
				return "rcpt-ok", nil
			}
			newWinDir = instW.Spec.WorkDir
			if err := os.WriteFile(filepath.Join(newWinDir, "post_commit_win.txt"), []byte("keep-win"), 0o644); err != nil {
				reforkErr = err
			}
			instS, err := sp.ForkBox(goal.ID, "b-sib", "default")
			if err != nil {
				reforkErr = err
				return "rcpt-ok", nil
			}
			newSibDir = instS.Spec.WorkDir
			if err := os.WriteFile(filepath.Join(newSibDir, "post_commit_sib.txt"), []byte("keep-sib"), 0o644); err != nil {
				reforkErr = err
			}
			return "rcpt-ok", nil
		},
	})

	if _, err := sp.CollapseTx("tx-post-refork", "b-win", seal); err != nil {
		t.Fatalf("CollapseTx failed: %v", err)
	}
	if reforkErr != nil {
		t.Fatalf("post-commit refork failed: %v", reforkErr)
	}

	// Both post-commit re-forked branches must survive CollapseTx's cleanup.
	if !sp.Tree.HasBranch("b-win") || !sp.Tree.HasBranch("b-sib") {
		t.Fatalf("post-commit re-forked branches were clobbered: hasWin=%v hasSib=%v", sp.Tree.HasBranch("b-win"), sp.Tree.HasBranch("b-sib"))
	}
	if _, err := os.Stat(filepath.Join(newWinDir, "post_commit_win.txt")); err != nil {
		t.Fatalf("new b-win workspace file destroyed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(newSibDir, "post_commit_sib.txt")); err != nil {
		t.Fatalf("new b-sib workspace file destroyed: %v", err)
	}
}

func TestDiscardBranch_GenerationGuardedAgainstConcurrentRefork(t *testing.T) {
	ctx := context.Background()
	sp, watch, _ := newWhiteboxSpine(t, nil)
	defer sp.Close()

	goal := ring.Goal{
		ID:           "goal-disc-gen",
		Objective:    "update calc.txt",
		IssuedByRing: watch.RingID,
		Rules:        judge.RuleSuite{ID: "r1", Command: "true"},
	}
	if err := sp.Bind(goal); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.ForkBox(goal.ID, "b-gen", "default"); err != nil {
		t.Fatal(err)
	}
	sp.mu.Lock()
	gen1 := sp.branchGen["b-gen"]
	sp.mu.Unlock()

	// Re-fork b-gen to gen2 and write a marker file.
	inst2, err := sp.ForkBox(goal.ID, "b-gen", "default")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sp.StepBox(ctx, "b-gen", "echo gen2 > marker.txt", 10, 10); err != nil {
		t.Fatal(err)
	}

	// Stale generation-guarded prune for gen1 must be a strict no-op and leave gen2 intact.
	if err := sp.pruneBoxIfGen("b-gen", gen1); err != nil {
		t.Fatalf("pruneBoxIfGen returned unexpected error: %v", err)
	}
	if !sp.Tree.HasBranch("b-gen") {
		t.Fatal("stale gen1 prune destroyed gen2 branch")
	}
	if _, err := os.Stat(filepath.Join(inst2.Spec.WorkDir, "marker.txt")); err != nil {
		t.Fatalf("gen2 marker file missing after stale gen1 prune: %v", err)
	}
}

func TestComposeCandidates_RejectsInvalidAndCollidingMergedBranchID(t *testing.T) {
	ctx := context.Background()
	inJudge := make(chan struct{})
	releaseJudge := make(chan struct{})
	var pauseNext atomic.Bool

	runner := func(ctx context.Context, cleanDir, cmd string) (string, error) {
		if pauseNext.CompareAndSwap(true, false) {
			close(inJudge)
			<-releaseJudge
		}
		return judge.HostTestRunner(ctx, cleanDir, cmd)
	}

	sp, watch, _ := newWhiteboxSpine(t, runner)
	defer sp.Close()

	for _, g := range []ring.Goal{
		{ID: "gA", Objective: "a", IssuedByRing: watch.RingID, Rules: judge.RuleSuite{ID: "rA", Command: "test -f a.txt"}},
		{ID: "gB", Objective: "b", IssuedByRing: watch.RingID, Rules: judge.RuleSuite{ID: "rB", Command: "test -f b.txt"}},
		{ID: "gC", Objective: "c", IssuedByRing: watch.RingID, Rules: judge.RuleSuite{ID: "rC", Command: "test -f c.txt"}},
		{ID: "gL", Objective: "l", IssuedByRing: watch.RingID, Rules: judge.RuleSuite{ID: "rL", Command: "true"}},
	} {
		if err := sp.Bind(g); err != nil {
			t.Fatal(err)
		}
	}

	setupBranch := func(goalID, branchID, cmd string) {
		t.Helper()
		if _, err := sp.ForkBox(goalID, branchID, "default"); err != nil {
			t.Fatal(err)
		}
		if _, err := sp.StepBox(ctx, branchID, cmd, 10, 10); err != nil {
			t.Fatal(err)
		}
		if p, sc, err := sp.VerifyBranch(ctx, branchID); err != nil || sc != nil || p == nil {
			t.Fatalf("VerifyBranch(%s) failed: p=%v sc=%v err=%v", branchID, p, sc, err)
		}
	}
	setupBranch("gA", "bA", "echo a > a.txt")
	setupBranch("gB", "bB", "echo b > b.txt")
	setupBranch("gC", "bC", "echo c > c.txt")
	if _, err := sp.ForkBox("gL", "bLive", "default"); err != nil {
		t.Fatal(err)
	}

	badMergedIDs := []string{
		"commit-wal",
		"../escape",
		"a/b",
		"bA",
		"bB",
		"bLive",
	}
	for _, mid := range badMergedIDs {
		if _, _, err := sp.ComposeFootprints(ctx, "bA", "bB", mid, []string{"a.txt"}, []string{"b.txt"}, true, true); !errors.Is(err, tree.ErrInvalidBranchID) {
			t.Fatalf("expected ErrInvalidBranchID for mergedBranchID=%q, got %v", mid, err)
		}
	}

	// Valid AB composition succeeds, then nested (AB + C) colliding with sourceGen "bA" must be rejected.
	if p, sc, err := sp.ComposeFootprints(ctx, "bA", "bB", "bAB", []string{"a.txt"}, []string{"b.txt"}, true, true); err != nil || sc != nil || p == nil {
		t.Fatalf("Compose(bA,bB) failed: p=%v sc=%v err=%v", p, sc, err)
	}
	if _, _, err := sp.ComposeFootprints(ctx, "bAB", "bC", "bA", []string{"a.txt", "b.txt"}, []string{"c.txt"}, true, true); !errors.Is(err, tree.ErrInvalidBranchID) {
		t.Fatalf("expected ErrInvalidBranchID when nested mergedBranchID collides with sourceGens key bA, got %v", err)
	}

	// Concurrent live box collision created while Judge runs during composition must be rejected at publish.
	pauseNext.Store(true)
	var compErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _, compErr = sp.ComposeFootprints(ctx, "bA", "bB", "bLateBox", []string{"a.txt"}, []string{"b.txt"}, true, true)
	}()
	<-inJudge
	if _, err := sp.ForkBox("gL", "bLateBox", "default"); err != nil {
		close(releaseJudge)
		t.Fatalf("concurrent ForkBox(bLateBox) failed: %v", err)
	}
	close(releaseJudge)
	wg.Wait()
	if !errors.Is(compErr, tree.ErrInvalidBranchID) {
		t.Fatalf("expected ErrInvalidBranchID on concurrent live box collision during compose publish, got %v", compErr)
	}
	if !sp.Tree.HasBranch("bLateBox") {
		t.Fatal("concurrent live box bLateBox was disturbed")
	}
}

func TestRaceAndScheduler_ScarPersistenceErrorPreservesBranch(t *testing.T) {
	ctx := context.Background()

	t.Run("RaceVerifyScarFailure", func(t *testing.T) {
		var sp *Spine
		runner := func(ctx context.Context, cleanDir, cmd string) (string, error) {
			_ = sp.Log.Close()
			return "rule failed", errors.New("exit status 1")
		}
		var watch *ring.Device
		sp, watch, _ = newWhiteboxSpine(t, runner)
		defer sp.Close()

		_, err := sp.Race(ctx, RaceRequest{
			Goal: ring.Goal{
				ID:           "goal-race-scar-verify",
				Objective:    "fail verify with closed ledger",
				IssuedByRing: watch.RingID,
				Rules:        judge.RuleSuite{ID: "r1", Command: "false"},
			},
			Candidates: []RaceCandidate{
				{BranchID: "r-ver-fail", Command: "echo ok > a.txt"},
			},
		})
		if !errors.Is(err, ErrScarPersistence) {
			t.Fatalf("expected ErrScarPersistence from Race, got %v", err)
		}
		if !sp.Tree.HasBranch("r-ver-fail") {
			t.Fatal("Race pruned branch despite verification Scar persistence failure")
		}
	})

	t.Run("RaceStepScarFailure", func(t *testing.T) {
		sp, watch, _ := newWhiteboxSpine(t, nil)
		defer sp.Close()
		sp.ContainerDriver = &closeLogOnExecDriver{inner: sp.ContainerDriver, lg: sp.Log}

		_, err := sp.Race(ctx, RaceRequest{
			Goal: ring.Goal{
				ID:           "goal-race-scar-step",
				Objective:    "fail step with closed ledger",
				IssuedByRing: watch.RingID,
				Rules:        judge.RuleSuite{ID: "r1", Command: "true"},
			},
			Candidates: []RaceCandidate{
				{BranchID: "r-step-fail", Command: "false"},
			},
		})
		if !errors.Is(err, ErrScarPersistence) {
			t.Fatalf("expected ErrScarPersistence from Race step scar failure, got %v", err)
		}
		if !sp.Tree.HasBranch("r-step-fail") {
			t.Fatal("Race pruned branch despite step Scar persistence failure")
		}
	})

	t.Run("SchedulerVerifyScarFailure", func(t *testing.T) {
		var sp *Spine
		runner := func(ctx context.Context, cleanDir, cmd string) (string, error) {
			_ = sp.Log.Close()
			return "rule failed", errors.New("exit status 1")
		}
		var watch *ring.Device
		sp, watch, _ = newWhiteboxSpine(t, runner)
		defer sp.Close()

		sc := NewScheduler(sp, t.TempDir(), 0)
		job := sc.AddJob(CronJob{
			ID:      "cron-scar-fail",
			Name:    "scar fail cron",
			Command: "echo hi > a.txt",
			Goal: ring.Goal{
				ID:           "goal-cron-scar-fail",
				Objective:    "fail verify with closed ledger",
				IssuedByRing: watch.RingID,
				Rules:        judge.RuleSuite{ID: "r1", Command: "false"},
			},
			Enabled: true,
		})

		_, err := sc.RunJobNow(ctx, job.ID)
		if !errors.Is(err, ErrScarPersistence) {
			t.Fatalf("expected ErrScarPersistence from Scheduler.RunJobNow, got %v", err)
		}
		// Branch created by the cron job must remain unpruned in Spine/Tree.
		sp.mu.Lock()
		liveBranches := len(sp.boxes)
		sp.mu.Unlock()
		if liveBranches == 0 {
			t.Fatal("Scheduler.RunJobNow pruned branch despite Scar persistence failure")
		}
	})
}

func TestHandoff_InvalidNewBranchIDPreservesOldBranch(t *testing.T) {
	ctx := context.Background()
	sp, watch, _ := newWhiteboxSpine(t, nil)
	defer sp.Close()

	goal := ring.Goal{
		ID:           "goal-handoff-preval",
		Objective:    "preserve old branch on invalid handoff target",
		IssuedByRing: watch.RingID,
		Rules:        judge.RuleSuite{ID: "r1", Command: "true"},
	}
	if err := sp.Bind(goal); err != nil {
		t.Fatal(err)
	}
	inst, err := sp.ForkBox(goal.ID, "b-old", "default")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sp.StepBox(ctx, "b-old", "echo keep > work.txt", 10, 10); err != nil {
		t.Fatal(err)
	}

	for _, badID := range []string{"commit-wal", "../escape", "a/b", ""} {
		if _, _, err := sp.Handoff(HandoffRequest{
			GoalID:      goal.ID,
			FromAgent:   "agent-a",
			ToAgent:     "agent-b",
			ToClearance: gate.TaintLocalOnly,
			NewBranchID: badID,
			ImageName:   "default",
		}); !errors.Is(err, tree.ErrInvalidBranchID) {
			t.Fatalf("expected ErrInvalidBranchID for NewBranchID=%q, got %v", badID, err)
		}
		if !sp.Tree.HasBranch("b-old") {
			t.Fatalf("old branch destroyed after rejected Handoff with NewBranchID=%q", badID)
		}
		if _, err := os.Stat(filepath.Join(inst.Spec.WorkDir, "work.txt")); err != nil {
			t.Fatalf("old branch work file missing after rejected Handoff(%q): %v", badID, err)
		}
	}
}
