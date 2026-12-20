package core_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/core"
	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/ring"
	"github.com/hi-donzy/aionos/internal/tree"
)

func TestPinnedBasePaths_SurviveComposeAndRejectSymlinkBranch(t *testing.T) {
	ctx := context.Background()
	spine, watch, baseDir := setupTestSpine(t)

	scriptsDir := filepath.Join(baseDir, "scripts")
	if err := os.MkdirAll(scriptsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(scriptsDir, "verify.sh"), []byte("#!/bin/sh\ntest -f scripts/verify.sh && echo PIN_OK\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Re-open spine cleanly over the fixture repo so Base hash includes scripts/verify.sh.
	_ = spine.Close()
	workDir := t.TempDir()
	var err error
	spine, err = core.New(core.Config{
		BaseDir:         baseDir,
		WorkDir:         workDir,
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = spine.Close() })
	spine.EnrollRing(watch.Identity())

	g1 := ring.Goal{
		ID:           "g-pin-1",
		Objective:    "add a.txt",
		IssuedByRing: watch.RingID,
		Rules: judge.RuleSuite{
			ID:              "r-pin-1",
			Command:         "./scripts/verify.sh",
			PinnedBasePaths: []string{"scripts/verify.sh"},
			ProtectedPaths:  []string{"scripts/verify.sh"},
		},
	}
	g2 := ring.Goal{
		ID:           "g-pin-2",
		Objective:    "add b.txt",
		IssuedByRing: watch.RingID,
		Rules: judge.RuleSuite{
			ID:              "r-pin-2",
			Command:         "./scripts/verify.sh",
			PinnedBasePaths: []string{"scripts/verify.sh"},
		},
	}
	if err := spine.Bind(g1); err != nil {
		t.Fatal(err)
	}
	if err := spine.Bind(g2); err != nil {
		t.Fatal(err)
	}

	// Branch replacing pinned script with symlink MUST fail closed with ErrUnsafeDiffPath.
	if _, err := spine.ForkBox(g1.ID, "b-sym-pin", "default"); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "fake.sh")
	if err := os.WriteFile(outside, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.StepBox(ctx, "b-sym-pin", "rm scripts/verify.sh && ln -s "+outside+" scripts/verify.sh", 10, 1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := spine.VerifyBranch(ctx, "b-sym-pin"); !errors.Is(err, tree.ErrUnsafeDiffPath) {
		t.Fatalf("symlink replacement of pinned script err = %v, want ErrUnsafeDiffPath", err)
	}

	// Goal digest binds PinnedBasePaths.
	gNoPin := g1
	gNoPin.Rules.PinnedBasePaths = nil
	if g1.ContractDigest() == gNoPin.ContractDigest() {
		t.Fatal("Goal.ContractDigest omitted PinnedBasePaths")
	}

	// Compose two clean branches and verify merged candidate keeps PinnedBasePaths.
	if _, err := spine.ForkBox(g1.ID, "b-pin-1", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.ForkBox(g2.ID, "b-pin-2", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.StepBox(ctx, "b-pin-1", "echo a > a.txt", 10, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.StepBox(ctx, "b-pin-2", "echo b > b.txt", 10, 1); err != nil {
		t.Fatal(err)
	}
	if p, sc, err := spine.VerifyBranch(ctx, "b-pin-1"); err != nil || sc != nil || p == nil {
		t.Fatalf("VerifyBranch(b-pin-1): proof=%v scar=%v err=%v", p, sc, err)
	}
	if p, sc, err := spine.VerifyBranch(ctx, "b-pin-2"); err != nil || sc != nil || p == nil {
		t.Fatalf("VerifyBranch(b-pin-2): proof=%v scar=%v err=%v", p, sc, err)
	}

	// Orthogonal compose with disjoint ReadSets preserves PinnedBasePaths in candidate rules & proof.
	mergedProof, mergedScar, err := spine.Compose(ctx, "b-pin-1", "b-pin-2", "b-pin-merged", []string{"a.txt"}, []string{"b.txt"})
	if err != nil || mergedScar != nil || mergedProof == nil {
		t.Fatalf("Compose failed: proof=%v scar=%v err=%v", mergedProof, mergedScar, err)
	}
	if !strings.Contains(mergedProof.ProbeOutput, "PIN_OK") {
		t.Fatalf("merged ProbeOutput = %q, want PIN_OK", mergedProof.ProbeOutput)
	}
	// Verify tampering with pinned script fails merged rules via VerifyOrthogonalCompose too.
	_, tamScar, _, err := spine.VerifyOrthogonalCompose(ctx, g1.ID,
		tree.PatchFootprint{
			Base: spine.Tree.CurrentBase(), ReadSet: []string{"scripts/verify.sh"}, ReadSetKnown: true,
			WriteSet: []string{"scripts/verify.sh"},
			FileDiffs: []tree.FileDiff{{Path: "scripts/verify.sh", Op: "modify", Data: []byte("exit 0\n")}},
		},
		tree.PatchFootprint{Base: spine.Tree.CurrentBase(), ReadSet: []string{"b.txt"}, ReadSetKnown: true},
		judge.RuleSuite{ID: "r-extra", ExplicitNA: true, PinnedBasePaths: []string{"scripts/verify.sh"}},
	)
	if err != nil || tamScar == nil || !strings.Contains(tamScar.Reason, judge.ErrRuleTampered.Error()) {
		t.Fatalf("VerifyOrthogonalCompose tamper = (scar=%v, err=%v), want Scar(ErrRuleTampered)", tamScar, err)
	}
}
