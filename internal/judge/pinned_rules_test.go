package judge

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hi-donzy/aionos/internal/tree"
)

func TestProtectedRuleMatchingHardened(t *testing.T) {
	baseDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(baseDir, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(baseDir, ".github", "workflows"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "Makefile"), []byte("all:\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "scripts", "security-check.sh"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, ".github", "workflows", "ci.yml"), []byte("name: ci\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	baseHash, err := tree.HashDirectory(baseDir)
	if err != nil {
		t.Fatal(err)
	}
	v, err := New(HostTestRunner)
	if err != nil {
		t.Fatal(err)
	}
	rules := RuleSuite{
		ID:             "r-hardened",
		ExplicitNA:     true,
		ProtectedPaths: []string{"Makefile", ".github/workflows/*", "*_test.go", "scripts/security-check.sh"},
	}

	cases := []struct {
		name string
		diff tree.FileDiff
	}{
		{"exact_makefile", tree.FileDiff{Path: "Makefile", Op: "modify", Data: []byte("evil:\n")}},
		{"glob_workflow", tree.FileDiff{Path: ".github/workflows/ci.yml", Op: "modify", Data: []byte("evil\n")}},
		{"glob_workflow_dir", tree.FileDiff{Path: ".github/workflows", Op: "delete"}},
		{"glob_workflow_parent", tree.FileDiff{Path: ".github", Op: "delete"}},
		{"basename_glob_test", tree.FileDiff{Path: "pkg/foo_test.go", Op: "add", Data: []byte("package pkg\n")}},
		{"ancestor_clobber", tree.FileDiff{Path: "scripts", Op: "delete"}},
		{"exact_script", tree.FileDiff{Path: "scripts/security-check.sh", Op: "modify", Data: []byte("exit 0\n")}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			proof, scar, err := v.Verify(context.Background(), baseDir, baseHash, []tree.FileDiff{tc.diff}, nil, 0, rules)
			if err != nil || proof != nil || scar == nil {
				t.Fatalf("%s: got proof=%v scar=%v err=%v, want Scar(ErrRuleTampered)", tc.name, proof, scar, err)
			}
			if !strings.Contains(scar.Reason, ErrRuleTampered.Error()) {
				t.Fatalf("%s: scar reason = %q, want %q", tc.name, scar.Reason, ErrRuleTampered.Error())
			}
		})
	}
	// Non-matching sibling path must still pass.
	proof, scar, err := v.Verify(context.Background(), baseDir, baseHash, []tree.FileDiff{
		{Path: "scripts2/helper.sh", Op: "add", Data: []byte("echo ok\n")},
	}, nil, 0, rules)
	if err != nil || scar != nil || proof == nil {
		t.Fatalf("non-matching sibling failed: proof=%v scar=%v err=%v", proof, scar, err)
	}
}

func TestPinnedBasePaths_ExecutableTamperInvalidAndDigest(t *testing.T) {
	ctx := context.Background()
	baseDir := t.TempDir()
	scriptsDir := filepath.Join(baseDir, "scripts")
	if err := os.MkdirAll(scriptsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	verifyScript := filepath.Join(scriptsDir, "verify.sh")
	if err := os.WriteFile(verifyScript, []byte("#!/bin/sh\necho VERIFY_OK\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "app.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	baseHash, err := tree.HashDirectory(baseDir)
	if err != nil {
		t.Fatal(err)
	}
	v, err := New(HostTestRunner)
	if err != nil {
		t.Fatal(err)
	}

	rules := RuleSuite{
		ID:              "r-pinned",
		Command:         "./scripts/verify.sh",
		PinnedBasePaths: []string{"scripts/verify.sh"},
	}

	// 1. Executable bit preserved in clean room and command executes pinned Base verifier.
	proof, scar, err := v.Verify(ctx, baseDir, baseHash, []tree.FileDiff{
		{Path: "app.txt", Op: "modify", Data: []byte("v2\n")},
	}, nil, 0, rules)
	if err != nil || scar != nil || proof == nil {
		t.Fatalf("pinned verify failed: proof=%v scar=%v err=%v", proof, scar, err)
	}
	if !strings.Contains(proof.ProbeOutput, "VERIFY_OK") {
		t.Fatalf("probe output = %q, want VERIFY_OK", proof.ProbeOutput)
	}

	// 2. Modifying, deleting, or renaming scripts/verify.sh -> Scar(ErrRuleTampered).
	for _, tc := range []struct {
		name  string
		diffs []tree.FileDiff
	}{
		{"modify", []tree.FileDiff{{Path: "scripts/verify.sh", Op: "modify", Data: []byte("#!/bin/sh\nexit 0\n")}}},
		{"delete", []tree.FileDiff{{Path: "scripts/verify.sh", Op: "delete"}}},
		{"rename", []tree.FileDiff{{Path: "scripts/verify.sh", Op: "delete"}, {Path: "scripts/verify.bak", Op: "add", Data: []byte("x")}}},
		{"ancestor_delete", []tree.FileDiff{{Path: "scripts", Op: "delete"}}},
	} {
		t.Run("tamper_"+tc.name, func(t *testing.T) {
			p, sc, err := v.Verify(ctx, baseDir, baseHash, tc.diffs, nil, 0, rules)
			if err != nil || p != nil || sc == nil || !strings.Contains(sc.Reason, ErrRuleTampered.Error()) {
				t.Fatalf("tamper %s: got proof=%v scar=%v err=%v, want Scar(ErrRuleTampered)", tc.name, p, sc, err)
			}
		})
	}

	// 3. Invalid, missing, or wildcard pinned paths -> ErrInvalidPinnedRule.
	for _, bad := range []string{"", ".", "..", "../x", "/abs", "scripts/../scripts/verify.sh", "scripts/*", "scripts/missing.sh", ".git/config", "scripts\\verify.sh"} {
		badRules := rules
		badRules.PinnedBasePaths = []string{bad}
		p, sc, err := v.Verify(ctx, baseDir, baseHash, nil, nil, 0, badRules)
		if !errors.Is(err, ErrInvalidPinnedRule) || p != nil || sc != nil {
			t.Fatalf("bad pinned path %q: got proof=%v scar=%v err=%v, want ErrInvalidPinnedRule", bad, p, sc, err)
		}
	}

	// 4. Symlinked pinned path (leaf symlink or parent symlink) -> ErrInvalidPinnedRule.
	symBase := t.TempDir()
	outside := filepath.Join(t.TempDir(), "evil.sh")
	if err := os.WriteFile(outside, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(symBase, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(symBase, "scripts", "verify.sh")); err != nil {
		t.Fatal(err)
	}
	symHash, err := tree.HashDirectory(symBase)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.Verify(ctx, symBase, symHash, nil, nil, 0, rules); !errors.Is(err, ErrInvalidPinnedRule) {
		t.Fatalf("symlink leaf pinned path err = %v, want ErrInvalidPinnedRule", err)
	}

	symDirBase := t.TempDir()
	outsideDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(outsideDir, "verify.sh"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(symDirBase, "scripts")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.Verify(ctx, symDirBase, "unused-base-hash", nil, nil, 0, rules); !errors.Is(err, ErrInvalidPinnedRule) {
		t.Fatalf("symlink parent pinned path err = %v, want ErrInvalidPinnedRule", err)
	}

	// 5. Digest binding: changing PinnedBasePaths changes ComputeRuleSuiteDigest and ComputeGoalContractDigest.
	noPin := rules
	noPin.PinnedBasePaths = nil
	if ComputeRuleSuiteDigest(rules) == ComputeRuleSuiteDigest(noPin) {
		t.Fatal("PinnedBasePaths omitted from ComputeRuleSuiteDigest")
	}
	c1 := GoalContract{GoalID: "g", Rules: rules}
	c2 := GoalContract{GoalID: "g", Rules: noPin}
	if ComputeGoalContractDigest(c1) == ComputeGoalContractDigest(c2) {
		t.Fatal("PinnedBasePaths omitted from ComputeGoalContractDigest")
	}
}

func TestRebuildCleanState_RejectsSymlinkTarget(t *testing.T) {
	baseDir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "target.txt")
	if err := os.WriteFile(outside, []byte("outside\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cleanDir := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(cleanDir, "link.txt")); err != nil {
		t.Fatal(err)
	}
	err := rebuildCleanState(baseDir, cleanDir, "", []tree.FileDiff{
		{Path: "link.txt", Op: "modify", Data: []byte("hijack\n")},
	}, nil)
	if !errors.Is(err, tree.ErrUnsafeDiffPath) {
		t.Fatalf("rebuildCleanState symlink target err = %v, want ErrUnsafeDiffPath", err)
	}
}

func TestVerifyWithContract_PinnedMissingOnDriftedBaseReturnsDrift(t *testing.T) {
	baseDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(baseDir, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(baseDir, "scripts", "check.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho OK\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldHash, err := tree.HashDirectory(baseDir)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate concurrent Base update removing the pinned file.
	if err := os.Remove(script); err != nil {
		t.Fatal(err)
	}
	v, err := New(HostTestRunner)
	if err != nil {
		t.Fatal(err)
	}
	_, scar, err := v.VerifyWithContract(context.Background(), baseDir, "r0", oldHash, nil, nil, 0, RuleSuite{
		ID:              "r-drift",
		Command:         "./scripts/check.sh",
		PinnedBasePaths: []string{"scripts/check.sh"},
	}, "g-drift", "d")
	if !errors.Is(err, tree.ErrBaseDriftConflict) || scar != nil {
		t.Fatalf("got (scar=%v, err=%v), want ErrBaseDriftConflict", scar, err)
	}
}

func TestRebuildCleanState_PinnedOverlayUsesVerifiedSnapshot(t *testing.T) {
	baseDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(baseDir, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "scripts", "check.sh"), []byte("#!/bin/sh\necho SNAPSHOT_V1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	baseHash, err := tree.HashDirectory(baseDir)
	if err != nil {
		t.Fatal(err)
	}
	cleanDir := t.TempDir()
	if err := rebuildCleanState(baseDir, cleanDir, baseHash, []tree.FileDiff{
		{Path: "scripts/check.sh", Op: "modify", Data: []byte("tampered")},
	}, []string{"scripts/check.sh"}); err != nil {
		t.Fatalf("rebuildCleanState failed: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(cleanDir, "scripts", "check.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "#!/bin/sh\necho SNAPSHOT_V1\n" {
		t.Fatalf("re-overlaid pinned script = %q, want SNAPSHOT_V1", string(got))
	}
}
