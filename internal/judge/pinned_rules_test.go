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

func TestRebuildCleanState_RejectsBaseDirSymlinkEscapeAndLoop(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	baseEscape := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(baseEscape, "leak.txt")); err != nil {
		t.Fatal(err)
	}
	if err := rebuildCleanState(baseEscape, t.TempDir(), "", nil, nil); !errors.Is(err, tree.ErrUnsafeDiffPath) {
		t.Fatalf("rebuildCleanState symlink escape err = %v, want ErrUnsafeDiffPath", err)
	}

	baseLoop := t.TempDir()
	if err := os.MkdirAll(filepath.Join(baseLoop, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..", filepath.Join(baseLoop, "sub", "loop")); err != nil {
		t.Fatal(err)
	}
	if err := rebuildCleanState(baseLoop, t.TempDir(), "", nil, nil); !errors.Is(err, tree.ErrUnsafeDiffPath) {
		t.Fatalf("rebuildCleanState symlink loop err = %v, want ErrUnsafeDiffPath", err)
	}
}

func TestPinnedBaseDir_SkipsNullspaceEntries(t *testing.T) {
	baseDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(baseDir, "scripts", "tmp"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "scripts", "verify.sh"), []byte("#!/bin/sh\ntest ! -e scripts/tmp/payload.sh && echo CLEAN\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "scripts", "tmp", "payload.sh"), []byte("#!/bin/sh\necho BAD\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	baseHash, err := tree.HashDirectory(baseDir)
	if err != nil {
		t.Fatal(err)
	}
	cleanDir := t.TempDir()
	validated, err := validatePinnedBasePaths(baseDir, []string{"scripts"})
	if err != nil {
		t.Fatalf("validatePinnedBasePaths(scripts): %v", err)
	}
	if err := rebuildCleanState(baseDir, cleanDir, baseHash, nil, validated); err != nil {
		t.Fatalf("rebuildCleanState: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cleanDir, "scripts", "tmp", "payload.sh")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("nullspace file copied into cleanDir: err=%v", err)
	}
	v, err := New(HostTestRunner)
	if err != nil {
		t.Fatal(err)
	}
	p, sc, err := v.Verify(context.Background(), baseDir, baseHash, nil, nil, 0, RuleSuite{
		ID:              "r-pin-dir",
		Command:         "./scripts/verify.sh",
		PinnedBasePaths: []string{"scripts"},
	})
	if err != nil || sc != nil || p == nil || !strings.Contains(p.ProbeOutput, "CLEAN") {
		t.Fatalf("pinned dir verify = (proof=%v, scar=%v, err=%v), want CLEAN", p, sc, err)
	}
}

func TestProtectedRuleMatching_DoubleStarBadPatternNestedAndBackslash(t *testing.T) {
	baseDir := t.TempDir()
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

	cases := []struct {
		name      string
		protected []string
		relPath   string
		want      bool
	}{
		{"doublestar_nested", []string{"scripts/**"}, "scripts/a/b/check.sh", true},
		{"doublestar_direct", []string{"scripts/**"}, "scripts/check.sh", true},
		{"doublestar_dir", []string{"scripts/**"}, "scripts", true},
		{"doublestar_sibling", []string{"scripts/**"}, "scripts2/check.sh", false},
		{"doublestar_test_deep", []string{"**/*_test.go"}, "internal/pkg/foo_test.go", true},
		{"doublestar_test_root", []string{"**/*_test.go"}, "foo_test.go", true},
		{"nested_workflow_glob", []string{".github/workflows/*"}, ".github/workflows/sub/evil.yml", true},
		{"bad_pattern_fails_closed", []string{"scripts/[unclosed"}, "app.txt", true},
		{"backslash_normalized", []string{"scripts/verify.sh"}, `scripts\verify.sh`, true},
		{"backslash_pattern", []string{`scripts\verify.sh`}, "scripts/verify.sh", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isProtectedRule(tc.relPath, tc.protected); got != tc.want {
				t.Fatalf("isProtectedRule(%q, %v) = %v, want %v", tc.relPath, tc.protected, got, tc.want)
			}
		})
	}

	// Verify malformed glob fails closed via Verify -> Scar(ErrRuleTampered).
	proof, scar, err := v.Verify(context.Background(), baseDir, baseHash, []tree.FileDiff{
		{Path: "app.txt", Op: "modify", Data: []byte("v2\n")},
	}, nil, 0, RuleSuite{
		ID:             "r-bad-glob",
		ExplicitNA:     true,
		ProtectedPaths: []string{"scripts/[unclosed"},
	})
	if err != nil || proof != nil || scar == nil || !strings.Contains(scar.Reason, ErrRuleTampered.Error()) {
		t.Fatalf("bad glob Verify = (proof=%v, scar=%v, err=%v), want Scar(ErrRuleTampered)", proof, scar, err)
	}
}

func TestRebuildCleanState_DirectoryToFileReplacement(t *testing.T) {
	baseDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(baseDir, "foo"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "foo", "bar.txt"), []byte("v1\n"), 0o644); err != nil {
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
	diffs := []tree.FileDiff{
		{Path: "foo", Op: "add", Data: []byte("v2")},
		{Path: "foo/bar.txt", Op: "delete"},
	}
	proof, scar, err := v.Verify(context.Background(), baseDir, baseHash, diffs, nil, 0, RuleSuite{
		ID:      "r-dir-to-file",
		Command: "test -f foo && test \"$(cat foo)\" = v2",
	})
	if err != nil || scar != nil || proof == nil {
		t.Fatalf("Judge dir->file failed: proof=%v scar=%v err=%v", proof, scar, err)
	}
}

func TestVerifyWithContract_DirectoryToFileWithEmptySubdirsAndNullspace(t *testing.T) {
	ctx := context.Background()
	baseDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(baseDir, "foo", "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "foo", "bar.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "foo", ".tmp"), []byte("debris\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(baseDir, "emptyonly"), 0o755); err != nil {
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

	// Replace foo/ (containing bar.txt, empty/, and nullspace .tmp) and emptyonly/ with regular files.
	diffs := []tree.FileDiff{
		{Path: "foo", Op: "add", Data: []byte("v2")},
		{Path: "foo/bar.txt", Op: "delete"},
		{Path: "emptyonly", Op: "add", Data: []byte("flat")},
	}
	proof, scar, err := v.VerifyWithContract(ctx, baseDir, "r0", baseHash, diffs, nil, 0, RuleSuite{
		ID:      "r-dir-empty-to-file",
		Command: `test -f foo && test "$(cat foo)" = v2 && test -f emptyonly && test "$(cat emptyonly)" = flat`,
	}, "g-dir-empty", "digest-1")
	if err != nil || scar != nil || proof == nil {
		t.Fatalf("VerifyWithContract dir->file with empty subdirs failed: proof=%v scar=%v err=%v", proof, scar, err)
	}

	// Negative case: replacing a directory that still contains a non-nullspace file fails closed.
	keepBase := t.TempDir()
	if err := os.MkdirAll(filepath.Join(keepBase, "keep"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keepBase, "keep", "stay.txt"), []byte("stay\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	keepHash, err := tree.HashDirectory(keepBase)
	if err != nil {
		t.Fatal(err)
	}
	proof, scar, err = v.VerifyWithContract(ctx, keepBase, "r0", keepHash, []tree.FileDiff{
		{Path: "keep", Op: "add", Data: []byte("clobber")},
	}, nil, 0, RuleSuite{ID: "r-dir-keep", ExplicitNA: true}, "g-dir-keep", "digest-2")
	if !errors.Is(err, tree.ErrUnsafeDiffPath) || proof != nil || scar != nil {
		t.Fatalf("VerifyWithContract clobbering non-empty dir = (proof=%v, scar=%v, err=%v), want ErrUnsafeDiffPath", proof, scar, err)
	}
}
