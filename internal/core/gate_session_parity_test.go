package core_test

import (
	"context"
	"errors"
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

func TestAttachBoxGateTokenDisplacingEphemeralUnblocksForkAndDiscard(t *testing.T) {
	sp, dev, tokMu, active := newTestSpineWithTokens(t)
	defer sp.Close()

	if err := sp.Bind(ring.Goal{
		ID:           "g-attach-displace",
		Objective:    "kernel token displaces ephemeral session marker",
		IssuedByRing: dev.RingID,
		Quota:        box.DefaultQuota(),
		Rules:        judge.RuleSuite{ID: "r-ok", Command: "true"},
	}); err != nil {
		t.Fatal(err)
	}

	if err := sp.TryAttachBoxGateToken("b-displace", "eph-token-1"); err != nil {
		t.Fatalf("TryAttachBoxGateToken = %v, want nil", err)
	}
	if _, err := sp.ForkBox("g-attach-displace", "b-displace", "dev-alpine"); !errors.Is(err, core.ErrBoxSessionConflict) {
		t.Fatalf("ForkBox against active ephemeral session = %v, want ErrBoxSessionConflict", err)
	}
	if err := sp.DiscardBranch("b-displace", ""); !errors.Is(err, core.ErrBoxSessionConflict) {
		t.Fatalf("DiscardBranch against active ephemeral session = %v, want ErrBoxSessionConflict", err)
	}

	// Binding a kernel Box token must clear the ephemeral session marker so the branch
	// is no longer permanently blocked from ForkBox/DiscardBranch.
	if !sp.AttachBoxGateToken("b-displace", "kernel-token-1") {
		t.Fatal("AttachBoxGateToken = false, want true")
	}
	inst, err := sp.ForkBox("g-attach-displace", "b-displace", "dev-alpine")
	if err != nil {
		t.Fatalf("ForkBox after ephemeral displacement = %v, want nil", err)
	}
	if inst.Spec.GateToken == "" {
		t.Fatal("expected non-empty kernel Box GateToken after ForkBox")
	}
	tokMu.Lock()
	_, activeTok := active[inst.Spec.GateToken]
	tokMu.Unlock()
	if !activeTok {
		t.Fatal("new kernel Box GateToken not registered as active")
	}
	if err := sp.DiscardBranch("b-displace", "done"); err != nil {
		t.Fatalf("DiscardBranch after ephemeral displacement = %v, want nil", err)
	}
}

func TestHandoffEphemeralConflictPreservesLiveGoalBox(t *testing.T) {
	sp, dev, tokMu, active := newTestSpineWithTokens(t)
	defer sp.Close()

	if err := sp.Bind(ring.Goal{
		ID:           "g-handoff-ephemeral",
		Objective:    "handoff conflict must not prune live goal boxes",
		IssuedByRing: dev.RingID,
		Quota:        box.DefaultQuota(),
		Rules:        judge.RuleSuite{ID: "r-ok", Command: "true"},
	}); err != nil {
		t.Fatal(err)
	}

	live, err := sp.ForkBox("g-handoff-ephemeral", "b-live", "dev-alpine")
	if err != nil {
		t.Fatal(err)
	}
	liveTok := live.Spec.GateToken
	if liveTok == "" {
		t.Fatal("expected non-empty live Box GateToken")
	}
	sp.Gate.RaiseTaint("b-live", gate.TaintInternal)

	if err := sp.TryAttachBoxGateToken("b-ephemeral", "eph-conflict-tok"); err != nil {
		t.Fatalf("TryAttachBoxGateToken = %v, want nil", err)
	}

	_, _, err = sp.Handoff(core.HandoffRequest{
		GoalID:      "g-handoff-ephemeral",
		FromAgent:   "model-a",
		ToAgent:     "model-b",
		ToClearance: gate.TaintConfidential,
		NewBranchID: "b-ephemeral",
		ImageName:   "dev-alpine",
	})
	if !errors.Is(err, core.ErrBoxSessionConflict) {
		t.Fatalf("Handoff against active ephemeral session = %v, want ErrBoxSessionConflict", err)
	}

	// The Goal's existing live Box, token, and taint must be completely untouched.
	if got := sp.BoxGateToken("b-live"); got != liveTok {
		t.Fatalf("live Box token after Handoff conflict = %q, want %q", got, liveTok)
	}
	if lvl, ok := sp.BoxTaintForToken("b-live", liveTok); !ok || lvl != gate.TaintInternal {
		t.Fatalf("BoxTaintForToken(b-live) after Handoff conflict = (%d, %v), want (%d, true)", lvl, ok, gate.TaintInternal)
	}
	tokMu.Lock()
	_, activeTok := active[liveTok]
	tokMu.Unlock()
	if !activeTok {
		t.Fatal("live Box GateToken was revoked by rejected Handoff")
	}
	if lvl := sp.Gate.BoxTaint("b-live"); lvl != gate.TaintInternal {
		t.Fatalf("Gate taint for b-live after Handoff conflict = %d, want %d", lvl, gate.TaintInternal)
	}
	if wd, ok := sp.BoxWorkDir("b-live"); !ok || wd == "" {
		t.Fatalf("live Box workdir missing after Handoff conflict: wd=%q ok=%v", wd, ok)
	}
	if got := sp.BoxGateToken("b-ephemeral"); got != "eph-conflict-tok" {
		t.Fatalf("ephemeral token disturbed by Handoff conflict: got %q want eph-conflict-tok", got)
	}
}

type blockingDestroyDriver struct {
	*box.ContainerDriver
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func (d *blockingDestroyDriver) Destroy(ctx context.Context, boxID string) error {
	d.once.Do(func() { close(d.entered) })
	<-d.release
	return d.ContainerDriver.Destroy(ctx, boxID)
}

func TestHandoffReservationRejectsTryAttachBoxGateToken(t *testing.T) {
	tmp := t.TempDir()
	baseDir := filepath.Join(tmp, "repo")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	drv := &blockingDestroyDriver{
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
		entered:         make(chan struct{}),
		release:         make(chan struct{}),
	}
	sp, err := core.New(core.Config{
		BaseDir:         baseDir,
		WorkDir:         workDir,
		ContainerDriver: drv,
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()
	dev, err := ring.Generate("ring-handoff-reserve")
	if err != nil {
		t.Fatal(err)
	}
	sp.EnrollRing(dev.Identity())
	if err := sp.Bind(ring.Goal{
		ID:           "g-handoff-reserve",
		Objective:    "reserve NewBranchID across unlocked handoff window",
		IssuedByRing: dev.RingID,
		Quota:        box.DefaultQuota(),
		Rules:        judge.RuleSuite{ID: "r-ok", Command: "true"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.ForkBox("g-handoff-reserve", "b-old", "dev-alpine"); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		_, _, err := sp.Handoff(core.HandoffRequest{
			GoalID:      "g-handoff-reserve",
			FromAgent:   "model-a",
			ToAgent:     "model-b",
			ToClearance: gate.TaintConfidential,
			NewBranchID: "b-reserved",
			ImageName:   "dev-alpine",
		})
		done <- err
	}()

	<-drv.entered
	if err := sp.TryAttachBoxGateToken("b-reserved", "race-tok"); !errors.Is(err, core.ErrBoxSessionConflict) {
		t.Fatalf("TryAttachBoxGateToken during Handoff reservation = %v, want ErrBoxSessionConflict", err)
	}
	close(drv.release)
	if err := <-done; err != nil {
		t.Fatalf("Handoff = %v, want nil", err)
	}
}
