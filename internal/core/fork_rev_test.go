package core_test

import (
	"context"
	"errors"
	"fmt"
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

func TestVerifyBranch_ConcurrentCollapseWithPinnedPathsNoFalseScar(t *testing.T) {
	ctx := context.Background()
	spine, watch, baseDir := setupTestSpine(t)

	scriptsDir := filepath.Join(baseDir, "scripts")
	if err := os.MkdirAll(scriptsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(scriptsDir, "check.sh"), []byte("#!/bin/sh\ntest -f work.txt && echo OK\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Re-open spine over baseDir containing scripts/check.sh.
	_ = spine.Close()
	spine, err := core.New(core.Config{
		BaseDir:         baseDir,
		WorkDir:         t.TempDir(),
		ContainerDriver: spine.ContainerDriver,
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = spine.Close() })
	spine.EnrollRing(watch.Identity())

	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var notifyOnce sync.Once
	slowJudge, err := judge.New(func(ctx context.Context, cleanDir, cmd string) (string, error) {
		if cmd == "slow-fail" {
			notifyOnce.Do(func() { entered <- struct{}{} })
			<-release
			// Return error so VerifyBranch enters the scar path after CollapseTx moves Base.
			return "simulated fail after base move", errors.New("exit status 1")
		}
		return judge.HostTestRunner(ctx, cleanDir, cmd)
	})
	if err != nil {
		t.Fatal(err)
	}
	spine.Judge = slowJudge

	g1 := ring.Goal{
		ID:           "g-pin-c1",
		Objective:    "update pinned check",
		IssuedByRing: watch.RingID,
		Rules:        judge.RuleSuite{ID: "r1", Command: "test -f added.txt"},
	}
	g2 := ring.Goal{
		ID:           "g-pin-c2",
		Objective:    "slow verify with pinned path",
		IssuedByRing: watch.RingID,
		Rules: judge.RuleSuite{
			ID:              "r2",
			Command:         "slow-fail",
			PinnedBasePaths: []string{"scripts/check.sh"},
			ProtectedPaths:  []string{"scripts/check.sh"},
		},
	}
	if err := spine.Bind(g1); err != nil {
		t.Fatal(err)
	}
	if err := spine.Bind(g2); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.ForkBox(g1.ID, "b-pin-c1", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.ForkBox(g2.ID, "b-pin-c2", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.StepBox(ctx, "b-pin-c1", "echo 1 > added.txt", 10, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.StepBox(ctx, "b-pin-c2", "echo 2 > work.txt", 10, 1); err != nil {
		t.Fatal(err)
	}
	p1, scar1, err := spine.VerifyBranch(ctx, "b-pin-c1")
	if err != nil || scar1 != nil || p1 == nil {
		t.Fatalf("VerifyBranch(b-pin-c1): proof=%v scar=%v err=%v", p1, scar1, err)
	}
	seal1 := watch.SignSeal(*p1)
	scarsBefore := countScars(spine.Log.List())

	var (
		wg        sync.WaitGroup
		verifyErr error
		scar      *judge.Scar
		proof     *judge.Proof
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		proof, scar, verifyErr = spine.VerifyBranch(ctx, "b-pin-c2")
	}()
	<-entered
	if _, err := spine.Collapse("b-pin-c1", seal1); err != nil {
		close(release)
		wg.Wait()
		t.Fatalf("Collapse(b-pin-c1) failed: %v", err)
	}
	close(release)
	wg.Wait()

	if !errors.Is(verifyErr, core.ErrBaseMoved) || proof != nil || scar != nil {
		t.Fatalf("VerifyBranch(b-pin-c2) = (proof=%v, scar=%v, err=%v), want ErrBaseMoved", proof, scar, verifyErr)
	}
	if got := countScars(spine.Log.List()); got != scarsBefore {
		t.Fatalf("false scar recorded during concurrent Collapse: before=%d after=%d", scarsBefore, got)
	}
	if !spine.Tree.HasBranch("b-pin-c2") {
		t.Fatal("live branch b-pin-c2 was erroneously pruned after Base moved during verification")
	}
}

func TestComposeAndOrthogonalCompose_BaseMovedAndABA(t *testing.T) {
	ctx := context.Background()
	spine, watch, _ := setupTestSpine(t)

	entered := make(chan struct{}, 4)
	release := make(chan struct{})
	var mu sync.Mutex
	blockOn := ""
	hookJudge, err := judge.New(func(ctx context.Context, cleanDir, cmd string) (string, error) {
		mu.Lock()
		b := blockOn
		mu.Unlock()
		if b != "" && cmd != "" {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-release
			return "fail", errors.New("exit 1")
		}
		return judge.HostTestRunner(ctx, cleanDir, cmd)
	})
	if err != nil {
		t.Fatal(err)
	}
	spine.Judge = hookJudge

	g1 := ring.Goal{ID: "g-cmp-1", Objective: "f1", IssuedByRing: watch.RingID, Rules: judge.RuleSuite{ID: "r1", Command: "test -f f1.txt"}}
	g2 := ring.Goal{ID: "g-cmp-2", Objective: "f2", IssuedByRing: watch.RingID, Rules: judge.RuleSuite{ID: "r2", Command: "test -f f2.txt"}}
	g3 := ring.Goal{ID: "g-cmp-3", Objective: "f3", IssuedByRing: watch.RingID, Rules: judge.RuleSuite{ID: "r3", Command: "test -f f3.txt"}}
	for _, g := range []ring.Goal{g1, g2, g3} {
		if err := spine.Bind(g); err != nil {
			t.Fatal(err)
		}
	}
	r0Base := spine.Tree.CurrentBase()
	// VerifyOrthogonalCompose ABA: advance r0 -> r1 -> r2 back to identical r0 bytes.
	if _, _, err := spine.Tree.CommitRevision("r0", r0Base, []tree.FileDiff{{Path: "tmp_aba.txt", Op: "add", Data: []byte("1")}}); err != nil {
		t.Fatal(err)
	}
	r2, r2Base, err := spine.Tree.CommitRevision("r1", spine.Tree.CurrentBase(), []tree.FileDiff{{Path: "tmp_aba.txt", Op: "delete"}})
	if err != nil || r2 != "r2" || r2Base != r0Base {
		t.Fatalf("ABA r1->r2 failed: rev=%s base=%s want=%s err=%v", r2, r2Base, r0Base, err)
	}

	// Prepare three branches at r2 for Compose vs concurrent Collapse.
	for _, pair := range [][2]string{{g1.ID, "c-b1"}, {g2.ID, "c-b2"}, {g3.ID, "c-b3"}} {
		if _, err := spine.ForkBox(pair[0], pair[1], "default"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := spine.StepBox(ctx, "c-b1", "echo 1 > f1.txt", 10, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.StepBox(ctx, "c-b2", "echo 2 > f2.txt", 10, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.StepBox(ctx, "c-b3", "echo 3 > f3.txt", 10, 1); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"c-b1", "c-b2", "c-b3"} {
		if p, sc, err := spine.VerifyBranch(ctx, id); err != nil || sc != nil || p == nil {
			t.Fatalf("VerifyBranch(%s): proof=%v scar=%v err=%v", id, p, sc, err)
		}
	}
	c3 := spine.ListCandidates()
	var p3 judge.Proof
	for _, c := range c3 {
		if c.BranchID == "c-b3" {
			p3 = c.Proof
		}
	}
	seal3 := watch.SignSeal(p3)
	scarsBefore := countScars(spine.Log.List())

	// Concurrent Compose(c-b1, c-b2) blocked in Judge while c-b3 collapses r2 -> r3.
	mu.Lock()
	blockOn = "compose"
	mu.Unlock()
	var (
		wg         sync.WaitGroup
		cmpProof   *judge.Proof
		cmpScar    *judge.Scar
		cmpErr     error
		orthoProof *judge.Proof
		orthoScar  *judge.Scar
		orthoErr   error
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		cmpProof, cmpScar, cmpErr = spine.Compose(ctx, "c-b1", "c-b2", "c-merged", []string{"f1.txt"}, []string{"f2.txt"})
	}()
	go func() {
		defer wg.Done()
		orthoProof, orthoScar, _, orthoErr = spine.VerifyOrthogonalCompose(ctx, g1.ID,
			tree.PatchFootprint{Base: r2Base, ReadSet: []string{"o1.txt"}, ReadSetKnown: true, FileDiffs: []tree.FileDiff{{Path: "o1.txt", Op: "add", Data: []byte("1")}}},
			tree.PatchFootprint{Base: r2Base, ReadSet: []string{"o2.txt"}, ReadSetKnown: true, FileDiffs: []tree.FileDiff{{Path: "o2.txt", Op: "add", Data: []byte("2")}}},
			judge.RuleSuite{ID: "r-o", Command: "true"},
		)
	}()
	<-entered
	<-entered
	if _, err := spine.Collapse("c-b3", seal3); err != nil {
		close(release)
		wg.Wait()
		t.Fatalf("Collapse(c-b3) failed: %v", err)
	}
	close(release)
	wg.Wait()

	if !errors.Is(cmpErr, core.ErrBaseMoved) || cmpProof != nil || cmpScar != nil {
		t.Fatalf("Compose = (proof=%v, scar=%v, err=%v), want ErrBaseMoved", cmpProof, cmpScar, cmpErr)
	}
	if !errors.Is(orthoErr, core.ErrBaseMoved) || orthoProof != nil || orthoScar != nil {
		t.Fatalf("VerifyOrthogonalCompose = (proof=%v, scar=%v, err=%v), want ErrBaseMoved", orthoProof, orthoScar, orthoErr)
	}
	if got := countScars(spine.Log.List()); got != scarsBefore {
		t.Fatalf("false scar recorded during concurrent compose: before=%d after=%d", scarsBefore, got)
	}
	for _, c := range spine.ListCandidates() {
		if c.BranchID == "c-merged" {
			t.Fatal("stale compose candidate c-merged was published")
		}
	}

	// VerifyOrthogonalCompose must also reject stale base upfront before invoking Judge.
	mu.Lock()
	blockOn = ""
	mu.Unlock()
	staleBase := "0000000000000000"
	if _, _, _, err := spine.VerifyOrthogonalCompose(ctx, g1.ID,
		tree.PatchFootprint{Base: staleBase, ReadSet: []string{"x1.txt"}, ReadSetKnown: true},
		tree.PatchFootprint{Base: staleBase, ReadSet: []string{"x2.txt"}, ReadSetKnown: true},
		judge.RuleSuite{ID: "r-stale", ExplicitNA: true},
	); !errors.Is(err, core.ErrBaseMoved) || !errors.Is(err, tree.ErrBaseDriftConflict) {
		t.Fatalf("stale VerifyOrthogonalCompose err = %v, want ErrBaseMoved+ErrBaseDriftConflict", err)
	}

	// VerifyOrthogonalCompose ABA across r3 -> r4 -> r5 back to r3Base.
	r3Base := spine.Tree.CurrentBase()
	if _, _, err := spine.Tree.CommitRevision("r3", r3Base, []tree.FileDiff{{Path: "aba2.txt", Op: "add", Data: []byte("x")}}); err != nil {
		t.Fatal(err)
	}
	if r5, r5Base, err := spine.Tree.CommitRevision("r4", spine.Tree.CurrentBase(), []tree.FileDiff{{Path: "aba2.txt", Op: "delete"}}); err != nil || r5 != "r5" || r5Base != r3Base {
		t.Fatalf("ABA r4->r5 failed: %s %s %v", r5, r5Base, err)
	}
	op, os, _, err := spine.VerifyOrthogonalCompose(ctx, g1.ID,
		tree.PatchFootprint{Base: r3Base, ReadSet: []string{"f1.txt"}, ReadSetKnown: true, FileDiffs: []tree.FileDiff{{Path: "f1.txt", Op: "add", Data: []byte("1")}}},
		tree.PatchFootprint{Base: r3Base, ReadSet: []string{"f2.txt"}, ReadSetKnown: true, FileDiffs: []tree.FileDiff{{Path: "f2.txt", Op: "add", Data: []byte("2")}}},
		judge.RuleSuite{ID: "r-aba", Command: "true"},
	)
	if err != nil || os != nil || op == nil || op.Revision != "r5" {
		t.Fatalf("VerifyOrthogonalCompose at r5 = (proof=%v, scar=%v, err=%v), want revision r5", op, os, err)
	}
}

func TestForkBox_ConcurrentSameBranchID(t *testing.T) {
	spine, watch, _ := setupTestSpine(t)
	g := ring.Goal{
		ID:           "g-same-id",
		Objective:    "concurrent fork same branchID",
		IssuedByRing: watch.RingID,
		Rules:        judge.RuleSuite{ID: "r-same", ExplicitNA: true},
	}
	if err := spine.Bind(g); err != nil {
		t.Fatal(err)
	}

	const workers = 12
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := spine.ForkBox(g.ID, "shared-branch", "default")
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent ForkBox failed: %v", err)
		}
	}
	if !spine.Tree.HasBranch("shared-branch") {
		t.Fatal("shared-branch missing from Tree after concurrent ForkBox")
	}
	if _, _, rev, base, err := spine.Tree.ExtractDiffAtBase("shared-branch"); err != nil {
		t.Fatalf("ExtractDiffAtBase(shared-branch) failed: %v", err)
	} else if rev != spine.Tree.CurrentRevision() || base != spine.Tree.CurrentBase() {
		t.Fatalf("Tree branch (%s,%s) != current (%s,%s)", rev, base, spine.Tree.CurrentRevision(), spine.Tree.CurrentBase())
	}
	if _, _, err := spine.VerifyBranch(context.Background(), "shared-branch"); err != nil {
		t.Fatalf("VerifyBranch(shared-branch) after concurrent forks failed: %v", err)
	}
}

func TestVerifyBranch_ConcurrentCollapseDeleteReturnsBaseMoved(t *testing.T) {
	ctx := context.Background()
	spine, watch, baseDir := setupTestSpine(t)

	// Populate baseDir with many files so CollapseTx deleting them overlaps with sibling VerifyBranch scans.
	victimDir := filepath.Join(baseDir, "victim")
	if err := os.MkdirAll(victimDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 64; i++ {
		name := fmt.Sprintf("f%03d.txt", i)
		if err := os.WriteFile(filepath.Join(victimDir, name), []byte("payload\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	_ = spine.Close()
	spine, err := core.New(core.Config{
		BaseDir:         baseDir,
		WorkDir:         t.TempDir(),
		ContainerDriver: spine.ContainerDriver,
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = spine.Close() })
	spine.EnrollRing(watch.Identity())

	gDel := ring.Goal{
		ID:           "g-del",
		Objective:    "delete victim dir",
		IssuedByRing: watch.RingID,
		Rules:        judge.RuleSuite{ID: "r-del", Command: "test ! -e victim"},
	}
	gSib := ring.Goal{
		ID:           "g-sib",
		Objective:    "sibling update",
		IssuedByRing: watch.RingID,
		Rules:        judge.RuleSuite{ID: "r-sib", Command: "test -f sib.txt"},
	}
	if err := spine.Bind(gDel); err != nil {
		t.Fatal(err)
	}
	if err := spine.Bind(gSib); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.ForkBox(gDel.ID, "b-del", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.ForkBox(gSib.ID, "b-sib", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.StepBox(ctx, "b-del", "rm -rf victim", 10, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.StepBox(ctx, "b-sib", "echo ok > sib.txt", 10, 1); err != nil {
		t.Fatal(err)
	}
	pDel, scarDel, err := spine.VerifyBranch(ctx, "b-del")
	if err != nil || scarDel != nil || pDel == nil {
		t.Fatalf("VerifyBranch(b-del): proof=%v scar=%v err=%v", pDel, scarDel, err)
	}
	sealDel := watch.SignSeal(*pDel)
	scarsBefore := countScars(spine.Log.List())

	const readers = 4
	var (
		wg          sync.WaitGroup
		collapseErr error
		errs        = make([]error, readers)
		scars       = make([]*judge.Scar, readers)
	)
	wg.Add(readers + 1)
	go func() {
		defer wg.Done()
		_, collapseErr = spine.CollapseTx("tx-del-race", "b-del", sealDel)
	}()
	for i := 0; i < readers; i++ {
		i := i
		go func() {
			defer wg.Done()
			_, scars[i], errs[i] = spine.VerifyBranch(ctx, "b-sib")
		}()
	}
	wg.Wait()

	if collapseErr != nil {
		t.Fatalf("CollapseTx(b-del) failed: %v", collapseErr)
	}
	for i := 0; i < readers; i++ {
		if scars[i] != nil {
			t.Fatalf("reader %d produced false scar: %+v", i, scars[i])
		}
		if errs[i] != nil && !errors.Is(errs[i], core.ErrBaseMoved) {
			t.Fatalf("reader %d err = %v, want ErrBaseMoved (never raw ENOENT)", i, errs[i])
		}
	}
	if _, sc, err := spine.VerifyBranch(ctx, "b-sib"); !errors.Is(err, core.ErrBaseMoved) || sc != nil {
		t.Fatalf("post-CollapseTx VerifyBranch(b-sib) = (scar=%v, err=%v), want ErrBaseMoved", sc, err)
	}
	if got := countScars(spine.Log.List()); got != scarsBefore {
		t.Fatalf("false scar recorded during concurrent delete collapse: before=%d after=%d", scarsBefore, got)
	}
}

func TestVerifyBranch_RejectsFIFOInBox(t *testing.T) {
	ctx := context.Background()
	spine, watch, _ := setupTestSpine(t)

	g := ring.Goal{
		ID:           "g-fifo",
		Objective:    "reject fifo",
		IssuedByRing: watch.RingID,
		Rules:        judge.RuleSuite{ID: "r-fifo", ExplicitNA: true},
	}
	if err := spine.Bind(g); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.ForkBox(g.ID, "b-fifo", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.StepBox(ctx, "b-fifo", "mkfifo pipe", 10, 1); err != nil {
		t.Fatal(err)
	}

	type result struct {
		proof *judge.Proof
		scar  *judge.Scar
		err   error
	}
	resCh := make(chan result, 1)
	go func() {
		p, sc, err := spine.VerifyBranch(ctx, "b-fifo")
		resCh <- result{proof: p, scar: sc, err: err}
	}()
	select {
	case res := <-resCh:
		if res.proof != nil || res.scar != nil || !errors.Is(res.err, tree.ErrUnsafeDiffPath) {
			t.Fatalf("VerifyBranch(b-fifo) = (proof=%v, scar=%v, err=%v), want ErrUnsafeDiffPath", res.proof, res.scar, res.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("VerifyBranch(b-fifo) hung on mkfifo")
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
