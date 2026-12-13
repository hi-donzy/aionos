package core

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/ring"
)

func newWhiteboxSpine(t *testing.T, runner judge.CleanRoomRunner) (*Spine, *ring.Device, string) {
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
	if runner == nil {
		runner = judge.HostTestRunner
	}
	sp, err := New(Config{
		BaseDir:         baseDir,
		WorkDir:         workDir,
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
		JudgeRunner:     runner,
	})
	if err != nil {
		t.Fatal(err)
	}
	watch, err := ring.Generate("ring-wb")
	if err != nil {
		t.Fatal(err)
	}
	sp.EnrollRing(watch.Identity())
	return sp, watch, baseDir
}

func TestCompose_NestedPreservesMiddleBranchMandatoryRule(t *testing.T) {
	ctx := context.Background()
	sp, watch, _ := newWhiteboxSpine(t, nil)
	defer sp.Close()

	goalA := ring.Goal{
		ID:           "goal-a",
		Objective:    "create a.txt",
		IssuedByRing: watch.RingID,
		Rules:        judge.RuleSuite{ID: "rA", Command: "test -f a.txt"},
	}
	goalB := ring.Goal{
		ID:           "goal-b",
		Objective:    "create b.txt and forbid forbidden.flag",
		IssuedByRing: watch.RingID,
		Rules: judge.RuleSuite{
			ID:             "rB",
			Command:        "test -f b.txt && ! test -f forbidden.flag",
			ProtectedPaths: []string{"b_protected.cfg"},
		},
	}
	goalC := ring.Goal{
		ID:           "goal-c",
		Objective:    "create forbidden.flag",
		IssuedByRing: watch.RingID,
		Rules:        judge.RuleSuite{ID: "rC", Command: "test -f forbidden.flag"},
	}
	goalC2 := ring.Goal{
		ID:           "goal-c2",
		Objective:    "modify b_protected.cfg",
		IssuedByRing: watch.RingID,
		Rules:        judge.RuleSuite{ID: "rC2", Command: "test -f b_protected.cfg"},
	}

	for _, g := range []ring.Goal{goalA, goalB, goalC, goalC2} {
		if err := sp.Bind(g); err != nil {
			t.Fatal(err)
		}
	}

	forkAndVerify := func(goalID, branchID, cmd string) {
		t.Helper()
		if _, err := sp.ForkBox(goalID, branchID, "default"); err != nil {
			t.Fatal(err)
		}
		if _, err := sp.StepBox(ctx, branchID, cmd, 10, 10); err != nil {
			t.Fatal(err)
		}
		proof, scar, err := sp.VerifyBranch(ctx, branchID)
		if err != nil || scar != nil || proof == nil {
			t.Fatalf("VerifyBranch(%s) failed: proof=%v scar=%v err=%v", branchID, proof, scar, err)
		}
	}

	forkAndVerify("goal-a", "bA", "echo a > a.txt")
	forkAndVerify("goal-b", "bB", "echo b > b.txt")
	forkAndVerify("goal-c", "bC", "echo bad > forbidden.flag")
	forkAndVerify("goal-c2", "bC2", "echo tamper > b_protected.cfg")

	// Compose A + B -> succeeds.
	proofAB, scarAB, err := sp.ComposeFootprints(ctx, "bA", "bB", "bAB", []string{"a.txt"}, []string{"b.txt"}, true, true)
	if err != nil || scarAB != nil || proofAB == nil {
		t.Fatalf("Compose(bA, bB) failed: proof=%v scar=%v err=%v", proofAB, scarAB, err)
	}

	// Nested compose (A + B) + C -> must catch violation of B's mandatory command rule.
	proofABC, scarABC, err := sp.ComposeFootprints(ctx, "bAB", "bC", "bABC", []string{"a.txt", "b.txt"}, []string{"forbidden.flag"}, true, true)
	if err != nil {
		t.Fatalf("unexpected error from Compose(bAB, bC): %v", err)
	}
	if proofABC != nil || scarABC == nil {
		t.Fatalf("expected nested (A+B)+C to fail B's rule with Scar, got proof=%v scar=%v", proofABC, scarABC)
	}

	// Nested compose (A + B) + C2 -> must also catch B's ProtectedPaths violation.
	proofABC2, scarABC2, err := sp.ComposeFootprints(ctx, "bAB", "bC2", "bABC2", []string{"a.txt", "b.txt"}, []string{"b_protected.cfg"}, true, true)
	if err != nil {
		t.Fatalf("unexpected error from Compose(bAB, bC2): %v", err)
	}
	if proofABC2 != nil || scarABC2 == nil {
		t.Fatalf("expected nested (A+B)+C2 to fail B's ProtectedPaths with Scar, got proof=%v scar=%v", proofABC2, scarABC2)
	}
}

func TestVerifyBranch_ConcurrentDiscardDoesNotResurrectCandidate(t *testing.T) {
	ctx := context.Background()
	inJudge := make(chan struct{})
	releaseJudge := make(chan struct{})
	var entered atomic.Bool

	runner := func(ctx context.Context, cleanDir, cmd string) (string, error) {
		if entered.CompareAndSwap(false, true) {
			close(inJudge)
			<-releaseJudge
		}
		return judge.HostTestRunner(ctx, cleanDir, cmd)
	}

	sp, watch, _ := newWhiteboxSpine(t, runner)
	defer sp.Close()

	goal := ring.Goal{
		ID:           "goal-verify-race",
		Objective:    "update calc.txt",
		IssuedByRing: watch.RingID,
		Rules:        judge.RuleSuite{ID: "r1", Command: "grep -q 'v2' calc.txt"},
	}
	if err := sp.Bind(goal); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.ForkBox(goal.ID, "b1", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.StepBox(ctx, "b1", "echo v2 > calc.txt", 10, 10); err != nil {
		t.Fatal(err)
	}

	var verifyErr error
	var verifyProof *judge.Proof
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		verifyProof, _, verifyErr = sp.VerifyBranch(ctx, "b1")
	}()

	<-inJudge
	if err := sp.DiscardBranch("b1", "operator discarded while verifying"); err != nil {
		close(releaseJudge)
		t.Fatalf("DiscardBranch failed: %v", err)
	}
	close(releaseJudge)
	wg.Wait()

	if !errors.Is(verifyErr, ErrUnknownBox) || verifyProof != nil {
		t.Fatalf("expected VerifyBranch to fail with ErrUnknownBox after concurrent discard, got proof=%v err=%v", verifyProof, verifyErr)
	}
	if cands := sp.ListCandidates(); len(cands) != 0 {
		t.Fatalf("discarded branch was resurrected into candidates: %+v", cands)
	}
}

func TestCollapse_SealExpiryDetectedInsideCommitLock(t *testing.T) {
	ctx := context.Background()
	sp, watch, _ := newWhiteboxSpine(t, nil)
	defer sp.Close()

	goal := ring.Goal{
		ID:           "goal-expiry-lock",
		Objective:    "update calc.txt",
		IssuedByRing: watch.RingID,
		Rules:        judge.RuleSuite{ID: "r1", Command: "grep -q 'v2' calc.txt"},
	}
	if err := sp.Bind(goal); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.ForkBox(goal.ID, "b-exp", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.StepBox(ctx, "b-exp", "echo v2 > calc.txt", 10, 10); err != nil {
		t.Fatal(err)
	}
	proof, scar, err := sp.VerifyBranch(ctx, "b-exp")
	if err != nil || scar != nil || proof == nil {
		t.Fatalf("VerifyBranch failed: proof=%v scar=%v err=%v", proof, scar, err)
	}

	seal := watch.SignSealWithExpiry(*proof, "apv-exp-lock", 5*time.Second)
	var clockCalls atomic.Int32
	sp.clock = func() time.Time {
		if clockCalls.Add(1) == 1 {
			// Call 1 (outside commit lock in VerifySealAt): valid.
			return seal.ExpiresAt.Add(-time.Second)
		}
		// Call 2 (inside commit lock right before staging/commit): expired!
		return seal.ExpiresAt.Add(time.Second)
	}

	origBase := sp.Tree.CurrentBase()
	if _, err := sp.CollapseTx("tx-exp", "b-exp", seal); !errors.Is(err, ring.ErrInvalidSeal) {
		t.Fatalf("expected ErrInvalidSeal when seal expires before commit lock, got %v", err)
	}
	if clockCalls.Load() < 2 {
		t.Fatalf("expected clock revalidation inside commit lock (calls=%d)", clockCalls.Load())
	}
	if sp.Tree.CurrentBase() != origBase || sp.Tree.CurrentRevision() != "r0" {
		t.Fatalf("Base mutated despite expired seal under commit lock: rev=%s base=%s", sp.Tree.CurrentRevision(), sp.Tree.CurrentBase())
	}
}

func TestCollapse_ConcurrentDiscardBlockedInsideCommitLock(t *testing.T) {
	ctx := context.Background()

	// Part 1: Deterministic interleave — discard runs right between VerifySealAt and commit lock acquisition.
	sp, watch, _ := newWhiteboxSpine(t, nil)
	defer sp.Close()

	goal := ring.Goal{
		ID:           "goal-collapse-discard",
		Objective:    "update calc.txt",
		IssuedByRing: watch.RingID,
		Rules:        judge.RuleSuite{ID: "r1", Command: "grep -q 'v2' calc.txt"},
	}
	if err := sp.Bind(goal); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.ForkBox(goal.ID, "b-cd", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.StepBox(ctx, "b-cd", "echo v2 > calc.txt", 10, 10); err != nil {
		t.Fatal(err)
	}
	proof, scar, err := sp.VerifyBranch(ctx, "b-cd")
	if err != nil || scar != nil || proof == nil {
		t.Fatalf("VerifyBranch failed: proof=%v scar=%v err=%v", proof, scar, err)
	}
	seal := watch.SignSeal(*proof)

	var discarded atomic.Bool
	sp.clock = func() time.Time {
		if discarded.CompareAndSwap(false, true) {
			if dErr := sp.DiscardBranch("b-cd", "discarded right before commit lock"); dErr != nil {
				t.Errorf("DiscardBranch failed: %v", dErr)
			}
		}
		return time.Now().UTC()
	}

	origBase := sp.Tree.CurrentBase()
	if _, err := sp.CollapseTx("tx-cd", "b-cd", seal); !errors.Is(err, ErrProposalMismatch) {
		t.Fatalf("expected ErrProposalMismatch when branch discarded before commit lock, got %v", err)
	}
	if sp.Tree.CurrentBase() != origBase || sp.Tree.CurrentRevision() != "r0" {
		t.Fatalf("Base advanced despite discarded branch: rev=%s", sp.Tree.CurrentRevision())
	}

	// Part 2: Multi-goroutine -race stress test racing CollapseTx vs DiscardBranch.
	for i := 0; i < 10; i++ {
		sp2, watch2, _ := newWhiteboxSpine(t, nil)
		g := ring.Goal{
			ID:           fmt.Sprintf("goal-race-%d", i),
			Objective:    "update calc.txt",
			IssuedByRing: watch2.RingID,
			Rules:        judge.RuleSuite{ID: "r1", Command: "grep -q 'v2' calc.txt"},
		}
		if err := sp2.Bind(g); err != nil {
			t.Fatal(err)
		}
		if _, err := sp2.ForkBox(g.ID, "b-race", "default"); err != nil {
			t.Fatal(err)
		}
		if _, err := sp2.StepBox(ctx, "b-race", "echo v2 > calc.txt", 10, 10); err != nil {
			t.Fatal(err)
		}
		p, sc, err := sp2.VerifyBranch(ctx, "b-race")
		if err != nil || sc != nil || p == nil {
			t.Fatalf("VerifyBranch failed: %v", err)
		}
		s := watch2.SignSeal(*p)
		base0 := sp2.Tree.CurrentBase()

		start := make(chan struct{})
		var cErr, dErr error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, cErr = sp2.CollapseTx(fmt.Sprintf("tx-race-%d", i), "b-race", s)
		}()
		go func() {
			defer wg.Done()
			<-start
			dErr = sp2.DiscardBranch("b-race", "concurrent reject")
		}()
		close(start)
		wg.Wait()
		_ = sp2.Close()

		if cErr == nil {
			if sp2.Tree.CurrentRevision() != "r1" || sp2.Tree.CurrentBase() == base0 {
				t.Fatalf("iter %d: CollapseTx succeeded but Base did not advance", i)
			}
		} else {
			if dErr != nil {
				t.Fatalf("iter %d: both CollapseTx (%v) and DiscardBranch (%v) failed", i, cErr, dErr)
			}
			if sp2.Tree.CurrentRevision() != "r0" || sp2.Tree.CurrentBase() != base0 {
				t.Fatalf("iter %d: CollapseTx failed (%v) but Base mutated to %s", i, cErr, sp2.Tree.CurrentRevision())
			}
		}
	}
}

func TestCompose_ConstituentDiscardDuringJudgeDoesNotPublishComposite(t *testing.T) {
	ctx := context.Background()
	inComposeJudge := make(chan struct{})
	releaseComposeJudge := make(chan struct{})
	var callNum atomic.Int32

	runner := func(ctx context.Context, cleanDir, cmd string) (string, error) {
		if callNum.Add(1) == 3 {
			// 3rd Judge invocation is ComposeFootprints(bA, bB).
			close(inComposeJudge)
			<-releaseComposeJudge
		}
		return judge.HostTestRunner(ctx, cleanDir, cmd)
	}

	sp, watch, _ := newWhiteboxSpine(t, runner)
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
	if _, _, err := sp.VerifyBranch(ctx, "bA"); err != nil {
		t.Fatal(err)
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

	var compErr error
	var compProof *judge.Proof
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		compProof, _, compErr = sp.ComposeFootprints(ctx, "bA", "bB", "bAB", []string{"a.txt"}, []string{"b.txt"}, true, true)
	}()

	<-inComposeJudge
	if err := sp.DiscardBranch("bB", "discarded mid-compose"); err != nil {
		close(releaseComposeJudge)
		t.Fatalf("DiscardBranch(bB) failed: %v", err)
	}
	close(releaseComposeJudge)
	wg.Wait()

	if !errors.Is(compErr, ErrProposalMismatch) || compProof != nil {
		t.Fatalf("expected ErrProposalMismatch when constituent bB discarded mid-compose, got proof=%v err=%v", compProof, compErr)
	}
	for _, c := range sp.ListCandidates() {
		if c.BranchID == "bAB" {
			t.Fatalf("stale composite bAB was published despite bB discard")
		}
	}
}
