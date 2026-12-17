package core_test

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/core"
	"github.com/hi-donzy/aionos/internal/gate"
	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/ring"
)

func newTestSpineWithTokens(t *testing.T) (*core.Spine, *ring.Device, *sync.Mutex, map[string]string) {
	t.Helper()
	tmp := t.TempDir()
	baseDir := filepath.Join(tmp, "repo")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	var (
		tokMu  sync.Mutex
		active = make(map[string]string) // token -> boxID
		seq    int
	)
	sp, err := core.New(core.Config{
		BaseDir:         baseDir,
		WorkDir:         workDir,
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
		JudgeRunner:     judge.HostTestRunner,
		IssueBoxGateToken: func(boxID, _ string) string {
			tokMu.Lock()
			defer tokMu.Unlock()
			seq++
			tok := "tok-" + boxID + "-" + string(rune('a'+(seq%26))) + "-" + filepath.Base(tmp)
			// Ensure uniqueness across many iterations.
			tok = boxID + "-" + string(rune('0'+(seq/100)%10)) + string(rune('0'+(seq/10)%10)) + string(rune('0'+seq%10))
			active[tok] = boxID
			return tok
		},
		RevokeBoxGateToken: func(tok string) {
			tokMu.Lock()
			delete(active, tok)
			tokMu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	dev, err := ring.Generate("ring-k1-fixes")
	if err != nil {
		t.Fatal(err)
	}
	sp.EnrollRing(dev.Identity())
	return sp, dev, &tokMu, active
}

func TestBoxTaintForTokenFailClosedAndOrder(t *testing.T) {
	sp, dev, tokMu, active := newTestSpineWithTokens(t)
	defer sp.Close()

	if err := sp.Bind(ring.Goal{
		ID:           "g-taint-tok",
		Objective:    "verify BoxTaintForToken fail-closed",
		IssuedByRing: dev.RingID,
		Quota:        box.DefaultQuota(),
		Rules:        judge.RuleSuite{ID: "r-ok", Command: "true"},
	}); err != nil {
		t.Fatal(err)
	}

	inst, err := sp.ForkBox("g-taint-tok", "box-tok-1", "dev-alpine")
	if err != nil {
		t.Fatal(err)
	}
	tok := inst.Spec.GateToken
	if tok == "" {
		t.Fatal("expected non-empty GateToken")
	}

	sp.Gate.RaiseTaint("box-tok-1", gate.TaintConfidential)

	// Active token returns exact taint and ok=true.
	if lvl, ok := sp.BoxTaintForToken("box-tok-1", tok); !ok || lvl != gate.TaintConfidential {
		t.Fatalf("BoxTaintForToken(active) = (%d, %v), want (%d, true)", lvl, ok, gate.TaintConfidential)
	}
	// Wrong or empty token fails closed.
	if lvl, ok := sp.BoxTaintForToken("box-tok-1", "wrong-tok"); ok || lvl != 0 {
		t.Fatalf("BoxTaintForToken(wrong) = (%d, %v), want (0, false)", lvl, ok)
	}
	if lvl, ok := sp.BoxTaintForToken("", tok); ok || lvl != 0 {
		t.Fatalf("BoxTaintForToken(empty box) = (%d, %v), want (0, false)", lvl, ok)
	}

	// Verify revocation happens BEFORE Gate.ClearBoxTaint during DiscardBranch.
	var sawTaintDuringRevoke int
	sp.SetBoxGateTokenHooks(nil, func(revoked string) {
		sawTaintDuringRevoke = sp.Gate.BoxTaint("box-tok-1")
		tokMu.Lock()
		delete(active, revoked)
		tokMu.Unlock()
	})
	if err := sp.DiscardBranch("box-tok-1", "done"); err != nil {
		t.Fatal(err)
	}
	if sawTaintDuringRevoke != gate.TaintConfidential {
		t.Fatalf("Gate taint at token revocation time = %d, want %d (must revoke before clearing taint)", sawTaintDuringRevoke, gate.TaintConfidential)
	}
	if lvl, ok := sp.BoxTaintForToken("box-tok-1", tok); ok || lvl != 0 {
		t.Fatalf("BoxTaintForToken(after discard) = (%d, %v), want (0, false)", lvl, ok)
	}
}

func TestConcurrentCloseDuringForkBoxLeaksZeroTokens(t *testing.T) {
	for iter := 0; iter < 10; iter++ {
		sp, dev, tokMu, active := newTestSpineWithTokens(t)
		if err := sp.Bind(ring.Goal{
			ID:           "g-close-race",
			Objective:    "close during fork",
			IssuedByRing: dev.RingID,
			Quota:        box.DefaultQuota(),
			Rules:        judge.RuleSuite{ID: "r-ok", Command: "true"},
		}); err != nil {
			t.Fatal(err)
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < 6; i++ {
			wg.Add(1)
			branch := "b-race-" + string(rune('a'+i))
			go func(br string) {
				defer wg.Done()
				<-start
				_, _ = sp.ForkBox("g-close-race", br, "dev-alpine")
			}(branch)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_ = sp.Close()
		}()
		close(start)
		wg.Wait()

		// After Close + all concurrent ForkBox calls complete, zero tokens may remain active.
		tokMu.Lock()
		remaining := len(active)
		tokMu.Unlock()
		if remaining != 0 {
			t.Fatalf("iter %d: leaked %d active gate tokens after concurrent Spine.Close()", iter, remaining)
		}

		// Post-close ForkBox must fail closed with ErrSpineClosed.
		if _, err := sp.ForkBox("g-close-race", "b-after-close", "dev-alpine"); !errors.Is(err, core.ErrSpineClosed) {
			t.Fatalf("post-close ForkBox err = %v, want ErrSpineClosed", err)
		}
	}
}

func TestMultiBranchHandoffFoldsSiblingTaintAndRevokesAllTokens(t *testing.T) {
	sp, dev, tokMu, active := newTestSpineWithTokens(t)
	defer sp.Close()

	if err := sp.Bind(ring.Goal{
		ID:           "g-multi-ho",
		Objective:    "multi-branch handoff",
		IssuedByRing: dev.RingID,
		Quota:        box.DefaultQuota(),
		Rules:        judge.RuleSuite{ID: "r-ok", Command: "true"},
	}); err != nil {
		t.Fatal(err)
	}

	// Fork two sibling branches on the same Goal.
	// Taint b-tainted (first), then fork b-clean (second, so goalActiveBox["g-multi-ho"] == "b-clean").
	instTainted, err := sp.ForkBox("g-multi-ho", "b-tainted", "dev-alpine")
	if err != nil {
		t.Fatal(err)
	}
	sp.Gate.RaiseTaint("b-tainted", gate.TaintConfidential)

	instClean, err := sp.ForkBox("g-multi-ho", "b-clean", "dev-alpine")
	if err != nil {
		t.Fatal(err)
	}
	tokTainted := instTainted.Spec.GateToken
	tokClean := instClean.Spec.GateToken

	// 1. Handoff to clearance=1 MUST fail because sibling b-tainted has Confidential (2) taint,
	// even though goalActiveBox points to b-clean (taint 0).
	if _, _, err := sp.Handoff(core.HandoffRequest{
		GoalID:      "g-multi-ho",
		FromAgent:   "agent-a",
		ToAgent:     "agent-low",
		ToClearance: gate.TaintInternal,
		NewBranchID: "b-handoff-low",
		ImageName:   "dev-alpine",
	}); !errors.Is(err, core.ErrHandoffClearanceDenied) {
		t.Fatalf("Handoff with low clearance err = %v, want ErrHandoffClearanceDenied", err)
	}

	// 2. Handoff to clearance=2 succeeds, inherits Confidential taint, and revokes BOTH sibling tokens.
	rcpt, instNew, err := sp.Handoff(core.HandoffRequest{
		GoalID:      "g-multi-ho",
		FromAgent:   "agent-a",
		ToAgent:     "agent-high",
		ToClearance: gate.TaintConfidential,
		NewBranchID: "b-handoff-ok",
		ImageName:   "dev-alpine",
	})
	if err != nil {
		t.Fatalf("Handoff with sufficient clearance failed: %v", err)
	}
	if rcpt.TaintWatermark != gate.TaintConfidential {
		t.Fatalf("handoff receipt TaintWatermark = %d, want %d", rcpt.TaintWatermark, gate.TaintConfidential)
	}
	if lvl, ok := sp.BoxTaintForToken("b-handoff-ok", instNew.Spec.GateToken); !ok || lvl != gate.TaintConfidential {
		t.Fatalf("new handoff branch BoxTaintForToken = (%d, %v), want (%d, true)", lvl, ok, gate.TaintConfidential)
	}

	// Both old sibling tokens MUST be revoked and fail closed.
	if _, ok := sp.BoxTaintForToken("b-tainted", tokTainted); ok {
		t.Fatal("old sibling b-tainted token still accepted after Handoff")
	}
	if _, ok := sp.BoxTaintForToken("b-clean", tokClean); ok {
		t.Fatal("old sibling b-clean token still accepted after Handoff")
	}
	tokMu.Lock()
	_, taintedActive := active[tokTainted]
	_, cleanActive := active[tokClean]
	_, newActive := active[instNew.Spec.GateToken]
	totalActive := len(active)
	tokMu.Unlock()
	if taintedActive || cleanActive || !newActive || totalActive != 1 {
		t.Fatalf("unexpected active tokens after multi-branch Handoff: tainted=%v clean=%v new=%v total=%d",
			taintedActive, cleanActive, newActive, totalActive)
	}
}

type destroyHookDriver struct {
	onDestroy func(boxID string)
}

func (d *destroyHookDriver) Kind() box.Kind                                        { return box.KindMicroVM }
func (d *destroyHookDriver) Exec(context.Context, box.Spec, string, io.Writer) error { return nil }
func (d *destroyHookDriver) Freeze(context.Context, string, string) error          { return nil }
func (d *destroyHookDriver) Wake(context.Context, string, string) error            { return nil }
func (d *destroyHookDriver) Destroy(_ context.Context, boxID string) error {
	if d.onDestroy != nil {
		d.onDestroy(boxID)
	}
	return nil
}

func TestBoxTaintForGenFailClosedOnDiscardReforkHandoffAndClose(t *testing.T) {
	tmp := t.TempDir()
	baseDir := filepath.Join(tmp, "repo")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		t.Fatal(err)
	}

	var (
		mu             sync.Mutex
		taintAtDestroy = -1
		activeTaintFn  func(string) int
	)
	vmDrv := &destroyHookDriver{
		onDestroy: func(boxID string) {
			mu.Lock()
			fn := activeTaintFn
			mu.Unlock()
			if fn != nil {
				mu.Lock()
				taintAtDestroy = fn(boxID)
				mu.Unlock()
			}
		},
	}

	sp, err := core.New(core.Config{
		BaseDir:         baseDir,
		WorkDir:         workDir,
		VMDriver:        vmDrv,
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatal(err)
	}
	dev, err := ring.Generate("ring-k3b-taint")
	if err != nil {
		t.Fatal(err)
	}
	sp.EnrollRing(dev.Identity())

	if err := sp.Bind(ring.Goal{
		ID:           "g-vm-taint",
		Objective:    "verify BoxTaintForGen fail-closed",
		IssuedByRing: dev.RingID,
		HighRisk:     true, // routes to VMDriver
		Quota:        box.DefaultQuota(),
		Rules:        judge.RuleSuite{ID: "r-ok", Command: "true"},
	}); err != nil {
		t.Fatal(err)
	}

	// 1. ForkBox wires generation-scoped TaintWatermark.
	inst1, err := sp.ForkBox("g-vm-taint", "vm-branch", "dev-alpine")
	if err != nil {
		t.Fatal(err)
	}
	if inst1.Spec.TaintWatermark == nil {
		t.Fatal("expected non-nil Spec.TaintWatermark on ForkBox")
	}
	if got := inst1.Spec.TaintWatermark("vm-branch"); got != 0 {
		t.Fatalf("active clean TaintWatermark = %d, want 0", got)
	}
	sp.Gate.RaiseTaint("vm-branch", gate.TaintConfidential)
	if got := inst1.Spec.TaintWatermark("vm-branch"); got != gate.TaintConfidential {
		t.Fatalf("active tainted TaintWatermark = %d, want %d", got, gate.TaintConfidential)
	}

	// Direct BoxTaintForGen with wrong or zero gen must fail closed.
	if got := sp.BoxTaintForGen("vm-branch", 0); got != gate.TaintLocalOnly {
		t.Fatalf("BoxTaintForGen(gen=0) = %d, want %d", got, gate.TaintLocalOnly)
	}
	if got := sp.BoxTaintForGen("vm-branch", 999999); got != gate.TaintLocalOnly {
		t.Fatalf("BoxTaintForGen(stale gen) = %d, want %d", got, gate.TaintLocalOnly)
	}

	// 2. DiscardBranch must invalidate generation BEFORE ClearBoxTaint / Driver.Destroy,
	// so even during Driver.Destroy the old TaintWatermark returns TaintLocalOnly (never 0).
	mu.Lock()
	activeTaintFn = inst1.Spec.TaintWatermark
	mu.Unlock()
	if err := sp.DiscardBranch("vm-branch", "discarded"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	gotDuringDestroy := taintAtDestroy
	activeTaintFn = nil
	mu.Unlock()
	if gotDuringDestroy != gate.TaintLocalOnly {
		t.Fatalf("TaintWatermark during Driver.Destroy = %d, want %d (fail-closed)", gotDuringDestroy, gate.TaintLocalOnly)
	}
	if got := inst1.Spec.TaintWatermark("vm-branch"); got != gate.TaintLocalOnly {
		t.Fatalf("TaintWatermark after DiscardBranch = %d, want %d", got, gate.TaintLocalOnly)
	}

	// 3. Re-forking the same branchID invalidates the prior generation immediately.
	inst2, err := sp.ForkBox("g-vm-taint", "vm-branch", "dev-alpine")
	if err != nil {
		t.Fatal(err)
	}
	if got := inst2.Spec.TaintWatermark("vm-branch"); got != 0 {
		t.Fatalf("gen2 TaintWatermark = %d, want 0", got)
	}
	inst3, err := sp.ForkBox("g-vm-taint", "vm-branch", "dev-alpine")
	if err != nil {
		t.Fatal(err)
	}
	if got := inst2.Spec.TaintWatermark("vm-branch"); got != gate.TaintLocalOnly {
		t.Fatalf("superseded gen2 TaintWatermark after re-fork = %d, want %d", got, gate.TaintLocalOnly)
	}
	if got := inst3.Spec.TaintWatermark("vm-branch"); got != 0 {
		t.Fatalf("active gen3 TaintWatermark = %d, want 0", got)
	}

	// 4. Handoff invalidates the old branch and wires BoxTaintForGen on the new branch.
	sp.Gate.RaiseTaint("vm-branch", gate.TaintInternal)
	_, instHandoff, err := sp.Handoff(core.HandoffRequest{
		GoalID:      "g-vm-taint",
		FromAgent:   "agent-a",
		ToAgent:     "agent-b",
		ToClearance: gate.TaintInternal,
		NewBranchID: "vm-branch-ho",
		ImageName:   "dev-alpine",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := inst3.Spec.TaintWatermark("vm-branch"); got != gate.TaintLocalOnly {
		t.Fatalf("old branch TaintWatermark after Handoff = %d, want %d", got, gate.TaintLocalOnly)
	}
	if got := instHandoff.Spec.TaintWatermark("vm-branch-ho"); got != gate.TaintInternal {
		t.Fatalf("handoff branch TaintWatermark = %d, want %d", got, gate.TaintInternal)
	}

	// 5. Spine.Close() immediately forces BoxTaintForGen to fail closed with TaintLocalOnly.
	if err := sp.Close(); err != nil {
		t.Fatal(err)
	}
	if got := instHandoff.Spec.TaintWatermark("vm-branch-ho"); got != gate.TaintLocalOnly {
		t.Fatalf("TaintWatermark after Spine.Close() = %d, want %d", got, gate.TaintLocalOnly)
	}
}
