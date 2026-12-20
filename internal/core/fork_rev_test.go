package core_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/hi-donzy/aionos/internal/core"
	"github.com/hi-donzy/aionos/internal/judge"
	aioslog "github.com/hi-donzy/aionos/internal/log"
	"github.com/hi-donzy/aionos/internal/ring"
	"github.com/hi-donzy/aionos/internal/tree"
)

func TestVerifyBranch_RejectsStaleForkAndABA(t *testing.T) {
	ctx := context.Background()
	spine, watch, baseDir := setupTestSpine(t)

	goal1 := ring.Goal{
		ID:           "g-b1",
		Objective:    "add new.txt",
		IssuedByRing: watch.RingID,
		Rules:        judge.RuleSuite{ID: "r-b1", Command: "test -f new.txt"},
	}
	goal2 := ring.Goal{
		ID:           "g-b2",
		Objective:    "update calc.txt",
		IssuedByRing: watch.RingID,
		Rules:        judge.RuleSuite{ID: "r-b2", Command: "grep -q v2 calc.txt"},
	}
	if err := spine.Bind(goal1); err != nil {
		t.Fatal(err)
	}
	if err := spine.Bind(goal2); err != nil {
		t.Fatal(err)
	}

	// Fork both b1 and b2 at r0.
	if _, err := spine.ForkBox(goal1.ID, "b1", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.ForkBox(goal2.ID, "b2", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.StepBox(ctx, "b1", "printf 'fresh\\n' > new.txt", 10, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.StepBox(ctx, "b2", "printf 'v2\\n' > calc.txt", 10, 1); err != nil {
		t.Fatal(err)
	}

	p1, scar1, err := spine.VerifyBranch(ctx, "b1")
	if err != nil || scar1 != nil || p1 == nil {
		t.Fatalf("VerifyBranch(b1) failed: proof=%v scar=%v err=%v", p1, scar1, err)
	}
	if _, err := spine.Collapse("b1", watch.SignSeal(*p1)); err != nil {
		t.Fatalf("Collapse(b1) failed: %v", err)
	}
	r0Base := p1.Base
	if spine.Tree.CurrentRevision() != "r1" {
		t.Fatalf("expected r1 after collapsing b1, got %s", spine.Tree.CurrentRevision())
	}

	// Tree.ExtractDiff on b2 must fail with ErrRevisionConflict rather than marking new.txt deleted.
	if diffs, _, err := spine.Tree.ExtractDiff("b2"); !errors.Is(err, tree.ErrRevisionConflict) {
		t.Fatalf("ExtractDiff(b2) = (%v, %v), want ErrRevisionConflict", diffs, err)
	}

	scarsBefore := countScars(spine.Log.List())
	p2, scar2, err := spine.VerifyBranch(ctx, "b2")
	if !errors.Is(err, core.ErrBaseMoved) || p2 != nil || scar2 != nil {
		t.Fatalf("VerifyBranch(b2) = (proof=%v, scar=%v, err=%v), want ErrBaseMoved", p2, scar2, err)
	}
	if got := countScars(spine.Log.List()); got != scarsBefore {
		t.Fatalf("stale VerifyBranch recorded scar: before=%d after=%d", scarsBefore, got)
	}
	for _, c := range spine.ListCandidates() {
		if c.BranchID == "b2" {
			t.Fatalf("stale branch b2 published candidate")
		}
	}

	// ABA cycle back to identical bytes of r0 (r1 -> r2).
	r2, r2Base, err := spine.Tree.CommitRevision("r1", spine.Tree.CurrentBase(), []tree.FileDiff{
		{Path: "new.txt", Op: "delete"},
	})
	if err != nil || r2 != "r2" || r2Base != r0Base {
		t.Fatalf("ABA r1->r2 failed: rev=%q base=%q want=%q err=%v", r2, r2Base, r0Base, err)
	}
	if _, err := os.ReadFile(filepath.Join(baseDir, "calc.txt")); err != nil {
		t.Fatal(err)
	}
	p2ABA, scar2ABA, err := spine.VerifyBranch(ctx, "b2")
	if !errors.Is(err, core.ErrBaseMoved) || p2ABA != nil || scar2ABA != nil {
		t.Fatalf("ABA VerifyBranch(b2) = (proof=%v, scar=%v, err=%v), want ErrBaseMoved", p2ABA, scar2ABA, err)
	}
	if got := countScars(spine.Log.List()); got != scarsBefore {
		t.Fatalf("ABA stale VerifyBranch recorded scar: before=%d after=%d", scarsBefore, got)
	}
}

func TestVerifyBranch_ConcurrentCollapseRace(t *testing.T) {
	ctx := context.Background()
	spine, watch, _ := setupTestSpine(t)

	// Slow the Judge runner briefly to widen the VerifyBranch vs Collapse window.
	origJudge, err := judge.New(func(ctx context.Context, cleanDir, cmd string) (string, error) {
		time.Sleep(15 * time.Millisecond)
		return judge.HostTestRunner(ctx, cleanDir, cmd)
	})
	if err != nil {
		t.Fatal(err)
	}
	spine.Judge = origJudge

	g1 := ring.Goal{
		ID:           "g-race-1",
		Objective:    "add one.txt",
		IssuedByRing: watch.RingID,
		Rules:        judge.RuleSuite{ID: "r1", Command: "test -f one.txt"},
	}
	g2 := ring.Goal{
		ID:           "g-race-2",
		Objective:    "add two.txt",
		IssuedByRing: watch.RingID,
		Rules:        judge.RuleSuite{ID: "r2", Command: "test -f two.txt"},
	}
	if err := spine.Bind(g1); err != nil {
		t.Fatal(err)
	}
	if err := spine.Bind(g2); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.ForkBox(g1.ID, "r-b1", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.ForkBox(g2.ID, "r-b2", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.StepBox(ctx, "r-b1", "echo 1 > one.txt", 10, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.StepBox(ctx, "r-b2", "echo 2 > two.txt", 10, 1); err != nil {
		t.Fatal(err)
	}

	// Verify r-b1 first so it is ready to collapse while r-b2 verifies concurrently.
	p1, scar1, err := spine.VerifyBranch(ctx, "r-b1")
	if err != nil || scar1 != nil || p1 == nil {
		t.Fatalf("VerifyBranch(r-b1) failed: proof=%v scar=%v err=%v", p1, scar1, err)
	}
	seal1 := watch.SignSeal(*p1)

	var (
		wg          sync.WaitGroup
		collapseErr error
		verifyErr   error
		verifyProof *judge.Proof
		verifyScar  *judge.Scar
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		verifyProof, verifyScar, verifyErr = spine.VerifyBranch(ctx, "r-b2")
	}()
	go func() {
		defer wg.Done()
		time.Sleep(5 * time.Millisecond)
		_, collapseErr = spine.Collapse("r-b1", seal1)
	}()
	wg.Wait()

	if collapseErr != nil {
		t.Fatalf("Collapse(r-b1) failed: %v", collapseErr)
	}
	if verifyScar != nil {
		t.Fatalf("concurrent VerifyBranch fabricated a scar: %+v", verifyScar)
	}
	if verifyErr == nil && verifyProof != nil {
		// If verify somehow returned a proof, it must NOT be published under r1.
		for _, c := range spine.ListCandidates() {
			if c.BranchID == "r-b2" && c.Proof.Revision != spine.Tree.CurrentRevision() {
				t.Fatalf("stale candidate r-b2 published at %s while current is %s", c.Proof.Revision, spine.Tree.CurrentRevision())
			}
		}
		t.Fatalf("expected ErrBaseMoved when Base moved during VerifyBranch, got proof at %s", verifyProof.Revision)
	}
	if !errors.Is(verifyErr, core.ErrBaseMoved) {
		t.Fatalf("VerifyBranch(r-b2) err = %v, want ErrBaseMoved", verifyErr)
	}
}

func countScars(entries []aioslog.Entry) int {
	n := 0
	for _, e := range entries {
		if e.Kind == aioslog.KindScar {
			n++
		}
	}
	return n
}
