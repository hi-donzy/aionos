package core

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/ring"
)

type blockingTestDriver struct {
	mu      sync.Mutex
	onExec  func(spec box.Spec, command string)
	kind    box.Kind
	inner   box.Driver
}

func (d *blockingTestDriver) Kind() box.Kind {
	if d.kind != "" {
		return d.kind
	}
	return box.KindContainer
}

func (d *blockingTestDriver) Exec(ctx context.Context, spec box.Spec, command string, out io.Writer) error {
	d.mu.Lock()
	cb := d.onExec
	d.mu.Unlock()
	if cb != nil {
		cb(spec, command)
	}
	if d.inner != nil {
		return d.inner.Exec(ctx, spec, command, out)
	}
	return nil
}

func (d *blockingTestDriver) Freeze(ctx context.Context, boxID, snapDir string) error {
	if d.inner != nil {
		return d.inner.Freeze(ctx, boxID, snapDir)
	}
	return nil
}

func (d *blockingTestDriver) Wake(ctx context.Context, boxID, snapDir string) error {
	if d.inner != nil {
		return d.inner.Wake(ctx, boxID, snapDir)
	}
	return nil
}

func (d *blockingTestDriver) Destroy(ctx context.Context, boxID string) error {
	if d.inner != nil {
		return d.inner.Destroy(ctx, boxID)
	}
	return nil
}

func findBranchProgress(t *testing.T, list []BranchProgress, branchID string) BranchProgress {
	t.Helper()
	for _, bp := range list {
		if bp.BranchID == branchID {
			return bp
		}
	}
	t.Fatalf("branch %q not found in progress list (%+v)", branchID, list)
	return BranchProgress{}
}

func TestBranchProgressLifecycleAndConcurrentVisibility(t *testing.T) {
	tmp := t.TempDir()
	baseDir := filepath.Join(tmp, "base")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "README.md"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	execEntered := make(chan string, 4)
	execRelease := make(chan struct{})
	judgeEntered := make(chan struct{}, 4)
	judgeRelease := make(chan struct{})
	var gateHookMu sync.Mutex
	blockExec := true
	blockJudge := true

	drv := &blockingTestDriver{
		inner: &box.ContainerDriver{AllowHostFS: true},
		onExec: func(spec box.Spec, _ string) {
			gateHookMu.Lock()
			shouldBlock := blockExec
			gateHookMu.Unlock()
			if shouldBlock {
				execEntered <- spec.ID
				<-execRelease
			}
		},
	}

	judgeRunner := func(ctx context.Context, cleanDir, cmd string) (string, error) {
		gateHookMu.Lock()
		shouldBlock := blockJudge
		gateHookMu.Unlock()
		if shouldBlock {
			judgeEntered <- struct{}{}
			<-judgeRelease
		}
		return judge.HostTestRunner(ctx, cleanDir, cmd)
	}

	sp, err := New(Config{
		BaseDir:         baseDir,
		WorkDir:         workDir,
		ContainerDriver: drv,
		JudgeRunner:     judgeRunner,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()

	// Fresh Spine returns non-nil empty slice.
	initial := sp.ListBranches()
	if initial == nil || len(initial) != 0 {
		t.Fatalf("initial ListBranches() = %#v, want non-nil empty slice", initial)
	}

	dev, err := ring.Generate("ring-progress")
	if err != nil {
		t.Fatal(err)
	}
	sp.EnrollRing(dev.Identity())

	goal := ring.Goal{
		ID:           "goal-prog",
		Objective:    "verify branch progress phases",
		IssuedByRing: dev.RingID,
		Quota:        box.DefaultQuota(),
		Rules:        judge.RuleSuite{ID: "r-ok", Command: "true"},
	}
	if err := sp.Bind(goal); err != nil {
		t.Fatal(err)
	}

	if _, err := sp.ForkBox(goal.ID, "br-main", "dev-alpine"); err != nil {
		t.Fatal(err)
	}
	bp := findBranchProgress(t, sp.ListBranches(), "br-main")
	if bp.Phase != PhaseForking || bp.GoalID != goal.ID || bp.Driver != string(box.KindContainer) {
		t.Fatalf("after ForkBox: %+v", bp)
	}

	// StepBox transitions to "running" concurrently observable via ListBranches().
	stepDone := make(chan error, 1)
	go func() {
		_, err := sp.StepBox(context.Background(), "br-main", "printf 'hello\n' > a.txt", 100, 10)
		stepDone <- err
	}()
	if gotID := <-execEntered; gotID != "br-main" {
		t.Fatalf("exec entered branch = %q, want br-main", gotID)
	}
	bp = findBranchProgress(t, sp.ListBranches(), "br-main")
	if bp.Phase != PhaseRunning {
		t.Fatalf("during StepBox phase = %q, want %q", bp.Phase, PhaseRunning)
	}
	close(execRelease)
	if err := <-stepDone; err != nil {
		t.Fatalf("StepBox failed: %v", err)
	}

	// VerifyBranch transitions to "judging" concurrently observable via ListBranches(), then "verified".
	type verifyOut struct {
		proof *judge.Proof
		scar  *judge.Scar
		err   error
	}
	verifyDone := make(chan verifyOut, 1)
	go func() {
		p, sc, vErr := sp.VerifyBranch(context.Background(), "br-main")
		verifyDone <- verifyOut{proof: p, scar: sc, err: vErr}
	}()
	<-judgeEntered
	bp = findBranchProgress(t, sp.ListBranches(), "br-main")
	if bp.Phase != PhaseJudging || bp.FilesChanged != 1 {
		t.Fatalf("during VerifyBranch: %+v, want phase=judging files_changed=1", bp)
	}
	close(judgeRelease)
	vo := <-verifyDone
	if vo.err != nil || vo.scar != nil || vo.proof == nil {
		t.Fatalf("VerifyBranch failed: err=%v scar=%+v", vo.err, vo.scar)
	}
	bp = findBranchProgress(t, sp.ListBranches(), "br-main")
	if bp.Phase != PhaseVerified || bp.FilesChanged != 1 {
		t.Fatalf("after VerifyBranch: %+v, want phase=verified files_changed=1", bp)
	}

	// FreezeBox -> "frozen", WakeBox -> "verified".
	if err := sp.FreezeBox(context.Background(), "br-main", filepath.Join(tmp, "snap-main")); err != nil {
		t.Fatal(err)
	}
	if bp = findBranchProgress(t, sp.ListBranches(), "br-main"); bp.Phase != PhaseFrozen {
		t.Fatalf("after FreezeBox phase = %q, want frozen", bp.Phase)
	}
	if err := sp.WakeBox(context.Background(), "br-main"); err != nil {
		t.Fatal(err)
	}
	if bp = findBranchProgress(t, sp.ListBranches(), "br-main"); bp.Phase != PhaseVerified {
		t.Fatalf("after WakeBox phase = %q, want verified", bp.Phase)
	}

	// Unblock hooks for remaining branches.
	gateHookMu.Lock()
	blockExec = false
	blockJudge = false
	gateHookMu.Unlock()

	// Second branch orthogonal to br-main -> ComposeAuto -> Discard composed branch.
	if _, err := sp.ForkBox(goal.ID, "br-orth", "dev-alpine"); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.StepBox(context.Background(), "br-orth", "printf 'b\n' > b.txt", 100, 10); err != nil {
		t.Fatal(err)
	}
	if p, sc, err := sp.VerifyBranch(context.Background(), "br-orth"); err != nil || sc != nil || p == nil {
		t.Fatalf("verify br-orth failed: err=%v scar=%+v", err, sc)
	}
	emptyReads := []string{}
	if p, sc, err := sp.ComposeAuto(context.Background(), "br-main", "br-orth", "br-composed", &emptyReads, &emptyReads); err != nil || sc != nil || p == nil {
		t.Fatalf("ComposeAuto failed: err=%v scar=%+v", err, sc)
	}
	bp = findBranchProgress(t, sp.ListBranches(), "br-composed")
	if bp.Phase != PhaseVerified || bp.FilesChanged != 2 {
		t.Fatalf("after ComposeAuto: %+v, want phase=verified files_changed=2", bp)
	}
	if err := sp.DiscardBranch("br-composed", "superseded by direct collapse"); err != nil {
		t.Fatal(err)
	}
	bp = findBranchProgress(t, sp.ListBranches(), "br-composed")
	if bp.Phase != PhaseDiscarded || bp.ScarReason != "superseded by direct collapse" {
		t.Fatalf("after DiscardBranch: %+v", bp)
	}

	// Failing Judge branch -> "pruned" with scar_reason.
	failGoal := ring.Goal{
		ID:           "goal-fail",
		Objective:    "fail judge",
		IssuedByRing: dev.RingID,
		Quota:        box.DefaultQuota(),
		Rules:        judge.RuleSuite{ID: "r-fail", Command: "false"},
	}
	if err := sp.Bind(failGoal); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.ForkBox(failGoal.ID, "br-fail", "dev-alpine"); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.StepBox(context.Background(), "br-fail", "printf 'bad\n' > bad.txt", 100, 10); err != nil {
		t.Fatal(err)
	}
	if _, sc, err := sp.VerifyBranch(context.Background(), "br-fail"); err != nil || sc == nil {
		t.Fatalf("expected scar for br-fail, err=%v sc=%+v", err, sc)
	}
	bp = findBranchProgress(t, sp.ListBranches(), "br-fail")
	if bp.Phase != PhasePruned || bp.ScarReason == "" {
		t.Fatalf("after Judge scar: %+v, want phase=pruned with scar_reason", bp)
	}

	// Collapse br-main -> "collapsed" (and sibling br-orth pruned).
	seal := dev.SignSeal(*vo.proof)
	colRes, err := sp.Collapse("br-main", seal)
	if err != nil {
		t.Fatalf("Collapse failed: %v", err)
	}
	bp = findBranchProgress(t, sp.ListBranches(), "br-main")
	if bp.Phase != PhaseCollapsed || bp.Base != colRes.NewBase {
		t.Fatalf("after Collapse: %+v, want phase=collapsed base=%s", bp, colRes.NewBase)
	}
	bpOrth := findBranchProgress(t, sp.ListBranches(), "br-orth")
	if bpOrth.Phase != PhasePruned {
		t.Fatalf("sibling br-orth after Collapse: %+v, want phase=pruned", bpOrth)
	}
}

func TestBranchProgressTerminalCapAndOrdering(t *testing.T) {
	tmp := t.TempDir()
	baseDir := filepath.Join(tmp, "base")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sp, err := New(Config{
		BaseDir:         baseDir,
		WorkDir:         workDir,
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()

	// Seed 3 active/pending branches and 80 terminal branches with deterministic timestamps.
	t0 := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	sp.progressMu.Lock()
	sp.branchProgress["active-old"] = &branchProgressRecord{
		progress: BranchProgress{BranchID: "active-old", Phase: PhaseRunning, StartedAt: t0.Add(1 * time.Second), UpdatedAt: t0.Add(1 * time.Second)},
	}
	sp.branchProgress["active-tie-b"] = &branchProgressRecord{
		progress: BranchProgress{BranchID: "active-tie-b", Phase: PhaseVerified, StartedAt: t0.Add(5 * time.Second), UpdatedAt: t0.Add(5 * time.Second)},
	}
	sp.branchProgress["active-tie-a"] = &branchProgressRecord{
		progress: BranchProgress{BranchID: "active-tie-a", Phase: PhaseFrozen, StartedAt: t0.Add(5 * time.Second), UpdatedAt: t0.Add(5 * time.Second)},
	}
	for i := 0; i < 80; i++ {
		id := fmt.Sprintf("term-%03d", i)
		phase := []string{PhasePruned, PhaseCollapsed, PhaseDiscarded, PhaseError}[i%4]
		ts := t0.Add(time.Duration(i) * time.Second)
		sp.branchProgress[id] = &branchProgressRecord{
			progress: BranchProgress{BranchID: id, Phase: phase, StartedAt: ts, UpdatedAt: ts},
		}
	}
	sp.pruneRetainedTerminalBranchesLocked()
	sp.progressMu.Unlock()

	// Also push one more terminal via public helper to exercise eviction through recordBranchPhase.
	sp.recordBranchPhase("term-newest", sp.allocBranchGen(), branchProgressPatch{
		phase:      PhasePruned,
		scarReason: "latest pruned",
	})

	list := sp.ListBranches()
	activeCount := 0
	terminalCount := 0
	seenTerminal := false
	for _, bp := range list {
		if isTerminalBranchPhase(bp.Phase) {
			seenTerminal = true
			terminalCount++
		} else {
			if seenTerminal {
				t.Fatalf("active branch %q appeared after terminal branch in %+v", bp.BranchID, list)
			}
			activeCount++
		}
	}
	if activeCount != 3 {
		t.Fatalf("active count = %d, want 3", activeCount)
	}
	if terminalCount > maxRetainedTerminalBranches {
		t.Fatalf("terminal count = %d, exceeds cap %d", terminalCount, maxRetainedTerminalBranches)
	}
	if terminalCount != maxRetainedTerminalBranches {
		t.Fatalf("terminal count = %d, want %d", terminalCount, maxRetainedTerminalBranches)
	}

	// Verify active ordering: StartedAt desc, then BranchID asc.
	if list[0].BranchID != "active-tie-a" || list[1].BranchID != "active-tie-b" || list[2].BranchID != "active-old" {
		t.Fatalf("unexpected active ordering: %q, %q, %q", list[0].BranchID, list[1].BranchID, list[2].BranchID)
	}
	// Verify most recently updated terminal is first among terminals and oldest (term-000..term-016) were evicted.
	if list[3].BranchID != "term-newest" {
		t.Fatalf("first terminal branch = %q, want term-newest", list[3].BranchID)
	}
	for _, bp := range list[3:] {
		if bp.BranchID == "term-000" || bp.BranchID == "term-015" {
			t.Fatalf("expected oldest terminal branch %q to be evicted", bp.BranchID)
		}
	}
}

func TestBranchProgressNeverResurrectsOnConcurrentDiscard(t *testing.T) {
	tmp := t.TempDir()
	baseDir := filepath.Join(tmp, "base")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "seed.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	execEntered := make(chan string, 4)
	execRelease := make(chan struct{})
	judgeEntered := make(chan struct{}, 4)
	judgeRelease := make(chan struct{})

	var hookMu sync.Mutex
	blockExecID := "br-step-discard"
	blockJudge := false

	drv := &blockingTestDriver{
		inner: &box.ContainerDriver{AllowHostFS: true},
		onExec: func(spec box.Spec, _ string) {
			hookMu.Lock()
			target := blockExecID
			hookMu.Unlock()
			if target == spec.ID {
				execEntered <- spec.ID
				<-execRelease
			}
		},
	}

	judgeRunner := func(ctx context.Context, cleanDir, cmd string) (string, error) {
		hookMu.Lock()
		shouldBlock := blockJudge
		hookMu.Unlock()
		if shouldBlock {
			judgeEntered <- struct{}{}
			<-judgeRelease
		}
		return judge.HostTestRunner(ctx, cleanDir, cmd)
	}

	sp, err := New(Config{
		BaseDir:         baseDir,
		WorkDir:         workDir,
		ContainerDriver: drv,
		JudgeRunner:     judgeRunner,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()

	// Direct invariant check: terminal record cannot transition back to non-terminal for same gen,
	// and gen=0 updates are ignored.
	g := sp.allocBranchGen()
	sp.recordBranchStart("br-term-guard", "g1", "container", "base", PhaseRunning, 0, g)
	sp.recordBranchPhase("br-term-guard", g, branchProgressPatch{phase: PhaseDiscarded, scarReason: "done"})
	for _, nonTerm := range []string{PhaseForking, PhaseRunning, PhaseJudging, PhaseVerified, PhaseFrozen} {
		sp.recordBranchPhase("br-term-guard", g, branchProgressPatch{phase: nonTerm})
		if bp := findBranchProgress(t, sp.ListBranches(), "br-term-guard"); bp.Phase != PhaseDiscarded {
			t.Fatalf("terminal branch resurrected to %q via non-terminal patch %q", bp.Phase, nonTerm)
		}
	}
	sp.recordBranchPhase("br-zero-gen", 0, branchProgressPatch{phase: PhaseRunning})
	for _, bp := range sp.ListBranches() {
		if bp.BranchID == "br-zero-gen" {
			t.Fatal("gen=0 recordBranchPhase should be ignored")
		}
	}

	dev, err := ring.Generate("ring-no-resurrect")
	if err != nil {
		t.Fatal(err)
	}
	sp.EnrollRing(dev.Identity())
	goal := ring.Goal{
		ID:           "goal-resurrect",
		Objective:    "prevent resurrection",
		IssuedByRing: dev.RingID,
		Quota:        box.DefaultQuota(),
		Rules:        judge.RuleSuite{ID: "r-ok", Command: "true"},
	}
	if err := sp.Bind(goal); err != nil {
		t.Fatal(err)
	}

	// (a) Concurrent StepBox + DiscardBranch: StepBox completing after DiscardBranch MUST NOT resurrect PhaseRunning.
	if _, err := sp.ForkBox(goal.ID, "br-step-discard", "dev-alpine"); err != nil {
		t.Fatal(err)
	}
	stepDone := make(chan error, 1)
	go func() {
		_, err := sp.StepBox(context.Background(), "br-step-discard", "printf 'x\n' > x.txt", 10, 1)
		stepDone <- err
	}()
	if got := <-execEntered; got != "br-step-discard" {
		t.Fatalf("execEntered = %q, want br-step-discard", got)
	}
	if err := sp.DiscardBranch("br-step-discard", "aborted during step"); err != nil {
		t.Fatalf("DiscardBranch during StepBox failed: %v", err)
	}
	close(execRelease)
	<-stepDone

	bp := findBranchProgress(t, sp.ListBranches(), "br-step-discard")
	if bp.Phase != PhaseDiscarded || bp.ScarReason != "aborted during step" {
		t.Fatalf("after concurrent StepBox+DiscardBranch: %+v, want phase=discarded", bp)
	}

	// (b) Concurrent VerifyBranch + DiscardBranch: VerifyBranch finishing after DiscardBranch MUST NOT resurrect PhaseJudging/PhaseVerified.
	hookMu.Lock()
	blockExecID = ""
	blockJudge = true
	hookMu.Unlock()

	if _, err := sp.ForkBox(goal.ID, "br-judge-discard", "dev-alpine"); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.StepBox(context.Background(), "br-judge-discard", "printf 'y\n' > y.txt", 10, 1); err != nil {
		t.Fatal(err)
	}
	verifyDone := make(chan error, 1)
	go func() {
		_, _, err := sp.VerifyBranch(context.Background(), "br-judge-discard")
		verifyDone <- err
	}()
	<-judgeEntered
	if err := sp.DiscardBranch("br-judge-discard", "aborted during judge"); err != nil {
		t.Fatalf("DiscardBranch during VerifyBranch failed: %v", err)
	}
	close(judgeRelease)
	<-verifyDone

	bp = findBranchProgress(t, sp.ListBranches(), "br-judge-discard")
	if bp.Phase != PhaseDiscarded || bp.ScarReason != "aborted during judge" {
		t.Fatalf("after concurrent VerifyBranch+DiscardBranch: %+v, want phase=discarded", bp)
	}
}

func TestRaceAndComposeSupersedeNeverClobberNewerLiveBranch(t *testing.T) {
	tmp := t.TempDir()
	baseDir := filepath.Join(tmp, "base")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "seed.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	raceEntered := make(chan struct{}, 2)
	raceRelease := make(chan struct{})
	composeJudgeEntered := make(chan struct{}, 2)
	composeJudgeRelease := make(chan struct{})

	var hookMu sync.Mutex
	blockRaceCmd := "exit 7"
	blockComposeJudge := false

	drv := &blockingTestDriver{
		inner: &box.ContainerDriver{AllowHostFS: true},
		onExec: func(_ box.Spec, command string) {
			hookMu.Lock()
			targetCmd := blockRaceCmd
			hookMu.Unlock()
			if targetCmd != "" && command == targetCmd {
				raceEntered <- struct{}{}
				<-raceRelease
			}
		},
	}

	judgeRunner := func(ctx context.Context, cleanDir, cmd string) (string, error) {
		hookMu.Lock()
		shouldBlock := blockComposeJudge
		hookMu.Unlock()
		if shouldBlock {
			composeJudgeEntered <- struct{}{}
			<-composeJudgeRelease
		}
		return judge.HostTestRunner(ctx, cleanDir, cmd)
	}

	sp, err := New(Config{
		BaseDir:         baseDir,
		WorkDir:         workDir,
		ContainerDriver: drv,
		JudgeRunner:     judgeRunner,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()

	dev, err := ring.Generate("ring-supersede")
	if err != nil {
		t.Fatal(err)
	}
	sp.EnrollRing(dev.Identity())

	goal := ring.Goal{
		ID:           "goal-supersede",
		Objective:    "ensure superseded goroutines cannot clobber newer live branches",
		IssuedByRing: dev.RingID,
		Quota:        box.DefaultQuota(),
		Rules:        judge.RuleSuite{ID: "r-ok", Command: "true"},
	}
	if err := sp.Bind(goal); err != nil {
		t.Fatal(err)
	}

	// (a) Race branch fails after being superseded by a newer ForkBox+StepBox+VerifyBranch on the same branch ID.
	raceDone := make(chan error, 1)
	go func() {
		_, rErr := sp.Race(context.Background(), RaceRequest{
			Goal: goal,
			Candidates: []RaceCandidate{
				{BranchID: "br-reuse", ImageName: "dev-alpine", Command: "exit 7"},
			},
		})
		raceDone <- rErr
	}()
	<-raceEntered

	// Supersede "br-reuse" with a fresh live branch while Race goroutine is still in-flight.
	if _, err := sp.ForkBox(goal.ID, "br-reuse", "dev-alpine"); err != nil {
		close(raceRelease)
		t.Fatal(err)
	}
	if _, err := sp.StepBox(context.Background(), "br-reuse", "printf 'newer\n' > newer.txt", 10, 1); err != nil {
		close(raceRelease)
		t.Fatal(err)
	}
	if p, sc, err := sp.VerifyBranch(context.Background(), "br-reuse"); err != nil || sc != nil || p == nil {
		close(raceRelease)
		t.Fatalf("verify newer br-reuse failed: err=%v sc=%+v", err, sc)
	}

	// Release stale Race goroutine (its step exits 7 and attempts pruneBoxIfGenWithPhase on old gen).
	close(raceRelease)
	if err := <-raceDone; err != nil {
		t.Fatalf("Race returned unexpected error: %v", err)
	}

	// Newer live "br-reuse" MUST remain verified, intact in Tree, and present in ListCandidates!
	if !sp.Tree.HasBranch("br-reuse") {
		t.Fatal("stale Race goroutine tore down newer live br-reuse workspace")
	}
	foundCand := false
	for _, c := range sp.ListCandidates() {
		if c.BranchID == "br-reuse" {
			foundCand = true
		}
	}
	if !foundCand {
		t.Fatal("stale Race goroutine evicted newer live br-reuse candidate")
	}
	if bp := findBranchProgress(t, sp.ListBranches(), "br-reuse"); bp.Phase != PhaseVerified {
		t.Fatalf("newer live br-reuse progress clobbered to %+v, want phase=verified", bp)
	}

	// (b) ComposeAuto superseded by a concurrent ForkBox with the same mergedBranchID MUST NOT clobber newer live branch progress.
	if _, err := sp.ForkBox(goal.ID, "br-c1", "dev-alpine"); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.StepBox(context.Background(), "br-c1", "printf '1\n' > c1.txt", 10, 1); err != nil {
		t.Fatal(err)
	}
	if p, sc, err := sp.VerifyBranch(context.Background(), "br-c1"); err != nil || sc != nil || p == nil {
		t.Fatalf("verify br-c1 failed: err=%v sc=%+v", err, sc)
	}
	if _, err := sp.ForkBox(goal.ID, "br-c2", "dev-alpine"); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.StepBox(context.Background(), "br-c2", "printf '2\n' > c2.txt", 10, 1); err != nil {
		t.Fatal(err)
	}
	if p, sc, err := sp.VerifyBranch(context.Background(), "br-c2"); err != nil || sc != nil || p == nil {
		t.Fatalf("verify br-c2 failed: err=%v sc=%+v", err, sc)
	}

	hookMu.Lock()
	blockComposeJudge = true
	hookMu.Unlock()

	emptyReads := []string{}
	composeDone := make(chan error, 1)
	go func() {
		_, _, cErr := sp.ComposeAuto(context.Background(), "br-c1", "br-c2", "br-comp-live", &emptyReads, &emptyReads)
		composeDone <- cErr
	}()
	<-composeJudgeEntered

	// Fork a newer live box with the exact same branch ID "br-comp-live" while ComposeAuto is in Judge.
	if _, err := sp.ForkBox(goal.ID, "br-comp-live", "dev-alpine"); err != nil {
		close(composeJudgeRelease)
		t.Fatal(err)
	}
	close(composeJudgeRelease)
	if err := <-composeDone; err == nil {
		t.Fatal("expected ComposeAuto collision error when newer live box took mergedBranchID")
	}

	if !sp.Tree.HasBranch("br-comp-live") {
		t.Fatal("newer live br-comp-live workspace disturbed by superseded ComposeAuto")
	}
	if bp := findBranchProgress(t, sp.ListBranches(), "br-comp-live"); bp.Phase != PhaseForking {
		t.Fatalf("newer live br-comp-live progress clobbered to %+v, want phase=forking", bp)
	}
}

func TestConcurrentComposeSameMergedBranchIDSerializesCleanly(t *testing.T) {
	tmp := t.TempDir()
	baseDir := filepath.Join(tmp, "base")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "seed.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	composeEntered := make(chan struct{}, 2)
	composeRelease := make(chan struct{})
	var hookMu sync.Mutex
	blockCompose := false

	judgeRunner := func(ctx context.Context, cleanDir, cmd string) (string, error) {
		hookMu.Lock()
		shouldBlock := blockCompose
		hookMu.Unlock()
		if shouldBlock {
			composeEntered <- struct{}{}
			<-composeRelease
		}
		return judge.HostTestRunner(ctx, cleanDir, cmd)
	}

	sp, err := New(Config{
		BaseDir:         baseDir,
		WorkDir:         workDir,
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
		JudgeRunner:     judgeRunner,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()

	dev, err := ring.Generate("ring-compose-serial")
	if err != nil {
		t.Fatal(err)
	}
	sp.EnrollRing(dev.Identity())
	goal := ring.Goal{
		ID:           "goal-compose-serial",
		Objective:    "serialize concurrent compose on same mergedBranchID",
		IssuedByRing: dev.RingID,
		Quota:        box.DefaultQuota(),
		Rules:        judge.RuleSuite{ID: "r-ok", Command: "true"},
	}
	if err := sp.Bind(goal); err != nil {
		t.Fatal(err)
	}

	for _, br := range []struct{ id, cmd string }{
		{"br-a", "printf 'a\n' > a.txt"},
		{"br-b", "printf 'b\n' > b.txt"},
	} {
		if _, err := sp.ForkBox(goal.ID, br.id, "dev-alpine"); err != nil {
			t.Fatal(err)
		}
		if _, err := sp.StepBox(context.Background(), br.id, br.cmd, 10, 1); err != nil {
			t.Fatal(err)
		}
		if p, sc, err := sp.VerifyBranch(context.Background(), br.id); err != nil || sc != nil || p == nil {
			t.Fatalf("verify %s failed: err=%v sc=%+v", br.id, err, sc)
		}
	}

	hookMu.Lock()
	blockCompose = true
	hookMu.Unlock()

	emptyReads := []string{}
	type compResult struct {
		proof *judge.Proof
		err   error
	}
	firstDone := make(chan compResult, 1)
	go func() {
		p, _, err := sp.ComposeAuto(context.Background(), "br-a", "br-b", "br-same-compose", &emptyReads, &emptyReads)
		firstDone <- compResult{proof: p, err: err}
	}()
	<-composeEntered

	// Second concurrent ComposeAuto with the exact same mergedBranchID MUST fail cleanly right away.
	p2, sc2, err2 := sp.ComposeAuto(context.Background(), "br-a", "br-b", "br-same-compose", &emptyReads, &emptyReads)
	if err2 == nil || p2 != nil || sc2 != nil {
		close(composeRelease)
		t.Fatalf("second concurrent ComposeAuto unexpectedly succeeded: proof=%v scar=%v err=%v", p2, sc2, err2)
	}

	close(composeRelease)
	first := <-firstDone
	if first.err != nil || first.proof == nil {
		t.Fatalf("first ComposeAuto failed: err=%v", first.err)
	}

	// Verify final branch progress has br-same-compose in PhaseVerified and NO phantom PhaseJudging record remains.
	branches := sp.ListBranches()
	var found bool
	for _, bp := range branches {
		if bp.Phase == PhaseJudging {
			t.Fatalf("phantom PhaseJudging record remained: %+v", bp)
		}
		if bp.BranchID == "br-same-compose" {
			found = true
			if bp.Phase != PhaseVerified {
				t.Fatalf("br-same-compose phase = %q, want verified", bp.Phase)
			}
		}
	}
	if !found {
		t.Fatal("br-same-compose missing from ListBranches()")
	}
}
