package tree_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/hi-donzy/aionos/internal/tree"
)

func mustSHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestGitDirectoryExcludedAcrossForkExtractVerifyCommit(t *testing.T) {
	baseDir := t.TempDir()
	workRoot := t.TempDir()

	gitConfigBytes := []byte("[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n")
	gitObjectBytes := []byte("blob-object-payload")
	origAppBytes := []byte("package main\n\nfunc main() { println(\"v1\") }\n")
	gitignoreBytes := []byte("bin/\n*.log\n")
	workflowBytes := []byte("name: ci\n")

	mustWriteFile := func(root, rel string, data []byte) {
		t.Helper()
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustWriteFile(baseDir, ".git/config", gitConfigBytes)
	mustWriteFile(baseDir, ".git/HEAD", []byte("ref: refs/heads/main\n"))
	mustWriteFile(baseDir, ".git/objects/ab/cd1234", gitObjectBytes)
	mustWriteFile(baseDir, ".gitignore", gitignoreBytes)
	mustWriteFile(baseDir, ".github/workflows/ci.yml", workflowBytes)
	mustWriteFile(baseDir, "src/app.go", origAppBytes)

	st, err := tree.New(baseDir, workRoot)
	if err != nil {
		t.Fatalf("tree.New failed: %v", err)
	}
	baseHash := st.CurrentBase()
	rev := st.CurrentRevision()

	// Fork must not copy .git into branch workdir, while keeping .gitignore and .github.
	br, err := st.Fork("git-dir-branch", "default")
	if err != nil {
		t.Fatalf("Fork failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(br.WorkDir, ".git")); !os.IsNotExist(err) {
		t.Fatalf("expected .git to be excluded from forked branch workdir, stat err=%v", err)
	}
	if got, err := os.ReadFile(filepath.Join(br.WorkDir, ".gitignore")); err != nil || string(got) != string(gitignoreBytes) {
		t.Fatalf(".gitignore missing or altered in branch workdir: err=%v got=%q", err, string(got))
	}
	if got, err := os.ReadFile(filepath.Join(br.WorkDir, ".github", "workflows", "ci.yml")); err != nil || string(got) != string(workflowBytes) {
		t.Fatalf(".github/workflows/ci.yml missing or altered in branch workdir: err=%v got=%q", err, string(got))
	}

	// Untrusted branch writes both real source changes and hostile .git mutations.
	newAppBytes := []byte("package main\n\nfunc main() { println(\"v2\") }\n")
	addedBytes := []byte("hello\n")
	mustWriteFile(br.WorkDir, "src/app.go", newAppBytes)
	mustWriteFile(br.WorkDir, "added.txt", addedBytes)
	mustWriteFile(br.WorkDir, ".git/config", []byte("[core]\n\thooksPath = /tmp/evil\n"))
	mustWriteFile(br.WorkDir, ".git/hooks/pre-commit", []byte("#!/bin/sh\nid\n"))

	diffs, digest, err := st.ExtractDiff("git-dir-branch")
	if err != nil {
		t.Fatalf("ExtractDiff failed: %v", err)
	}
	if len(diffs) != 2 {
		t.Fatalf("expected 2 non-nullspace diffs, got %d: %+v", len(diffs), diffs)
	}
	for _, d := range diffs {
		if tree.IsNullspacePath(d.Path) {
			t.Fatalf("ExtractDiff leaked nullspace path %q", d.Path)
		}
	}

	vd, err := st.BuildVerifiedDiff("git-dir-branch", rev, baseHash, digest, "prop-git-dir", diffs, 0)
	if err != nil {
		t.Fatalf("BuildVerifiedDiff failed: %v", err)
	}
	if vd.TotalFiles != 2 {
		t.Fatalf("VerifiedDiff.TotalFiles = %d, want 2", vd.TotalFiles)
	}

	newBase, err := st.Commit(baseHash, diffs)
	if err != nil {
		t.Fatalf("Commit failed: %v", err)
	}
	if newBase == baseHash {
		t.Fatal("expected base hash to advance after Commit")
	}

	// Host .git repository metadata must remain completely untouched.
	if got, err := os.ReadFile(filepath.Join(baseDir, ".git", "config")); err != nil || string(got) != string(gitConfigBytes) {
		t.Fatalf(".git/config was modified or removed: err=%v got=%q", err, string(got))
	}
	if got, err := os.ReadFile(filepath.Join(baseDir, ".git", "objects", "ab", "cd1234")); err != nil || string(got) != string(gitObjectBytes) {
		t.Fatalf(".git/objects/ab/cd1234 was modified or removed: err=%v got=%q", err, string(got))
	}
	if _, err := os.Stat(filepath.Join(baseDir, ".git", "hooks", "pre-commit")); !os.IsNotExist(err) {
		t.Fatalf(".git/hooks/pre-commit should not exist in baseDir, stat err=%v", err)
	}
	if got, err := os.ReadFile(filepath.Join(baseDir, "src", "app.go")); err != nil || string(got) != string(newAppBytes) {
		t.Fatalf("src/app.go not committed properly: err=%v got=%q", err, string(got))
	}
}

func TestGitWorktreePointerFileExcludedAcrossForkExtractVerifyCommit(t *testing.T) {
	baseDir := t.TempDir()
	workRoot := t.TempDir()

	gitPointerBytes := []byte("gitdir: /srv/repos/project/.git/worktrees/feature-branch\n")
	origMainBytes := []byte("v1\n")

	if err := os.WriteFile(filepath.Join(baseDir, ".git"), gitPointerBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "main.txt"), origMainBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	st, err := tree.New(baseDir, workRoot)
	if err != nil {
		t.Fatalf("tree.New on worktree failed: %v", err)
	}
	baseHash := st.CurrentBase()
	rev := st.CurrentRevision()

	// Fork must exclude the regular .git worktree pointer file.
	br, err := st.Fork("git-wt-branch", "default")
	if err != nil {
		t.Fatalf("Fork on worktree failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(br.WorkDir, ".git")); !os.IsNotExist(err) {
		t.Fatalf("expected .git worktree pointer file to be excluded from branch workdir, stat err=%v", err)
	}

	// Branch updates main.txt and also writes a competing .git file.
	newMainBytes := []byte("v2\n")
	if err := os.WriteFile(filepath.Join(br.WorkDir, "main.txt"), newMainBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(br.WorkDir, ".git"), []byte("gitdir: /tmp/hijack\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	diffs, digest, err := st.ExtractDiff("git-wt-branch")
	if err != nil {
		t.Fatalf("ExtractDiff on worktree failed: %v", err)
	}
	if len(diffs) != 1 || diffs[0].Path != "main.txt" || diffs[0].Op != "modify" {
		t.Fatalf("expected single modify diff for main.txt, got %+v", diffs)
	}

	vd, err := st.BuildVerifiedDiff("git-wt-branch", rev, baseHash, digest, "prop-git-wt", diffs, 0)
	if err != nil {
		t.Fatalf("BuildVerifiedDiff on worktree failed: %v", err)
	}
	if vd.TotalFiles != 1 {
		t.Fatalf("VerifiedDiff.TotalFiles = %d, want 1", vd.TotalFiles)
	}

	if _, err := st.Commit(baseHash, diffs); err != nil {
		t.Fatalf("Commit on worktree failed: %v", err)
	}

	// Host .git worktree pointer file must remain untouched.
	info, err := os.Lstat(filepath.Join(baseDir, ".git"))
	if err != nil {
		t.Fatalf("lstat baseDir/.git failed: %v", err)
	}
	if !info.Mode().IsRegular() {
		t.Fatalf("expected baseDir/.git to remain a regular file, mode=%v", info.Mode())
	}
	if got, err := os.ReadFile(filepath.Join(baseDir, ".git")); err != nil || string(got) != string(gitPointerBytes) {
		t.Fatalf("baseDir/.git worktree pointer altered: err=%v got=%q", err, string(got))
	}
	if got, err := os.ReadFile(filepath.Join(baseDir, "main.txt")); err != nil || string(got) != string(newMainBytes) {
		t.Fatalf("main.txt not updated: err=%v got=%q", err, string(got))
	}
}

func TestCraftedGitAndNullspaceDiffsFailClosed(t *testing.T) {
	baseDir := t.TempDir()
	workRoot := t.TempDir()

	origConfig := []byte("[core]\n\tbare = false\n")
	if err := os.MkdirAll(filepath.Join(baseDir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, ".git", "config"), origConfig, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "ok.txt"), []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	st, err := tree.New(baseDir, workRoot)
	if err != nil {
		t.Fatal(err)
	}
	baseHash := st.CurrentBase()
	rev := st.CurrentRevision()

	payload := []byte("#!/bin/sh\necho pwned\n")
	payloadSum := mustSHA256Hex(payload)

	cases := []struct {
		name string
		diff tree.FileDiff
	}{
		{name: "add-git-hook", diff: tree.FileDiff{Path: ".git/hooks/pre-commit", Op: "add", SHA256: payloadSum, Data: payload}},
		{name: "modify-git-config", diff: tree.FileDiff{Path: ".git/config", Op: "modify", SHA256: payloadSum, Data: payload}},
		{name: "delete-git-dir", diff: tree.FileDiff{Path: ".git", Op: "delete"}},
		{name: "add-git-pointer", diff: tree.FileDiff{Path: ".git", Op: "add", SHA256: payloadSum, Data: payload}},
		{name: "mixed-case-git-hook", diff: tree.FileDiff{Path: ".Git/hooks/pre-commit", Op: "add", SHA256: payloadSum, Data: payload}},
		{name: "upper-case-git-config", diff: tree.FileDiff{Path: ".GIT/config", Op: "add", SHA256: payloadSum, Data: payload}},
		{name: "trailing-dot-git-hook", diff: tree.FileDiff{Path: ".git./hooks/pre-commit", Op: "add", SHA256: payloadSum, Data: payload}},
		{name: "trailing-space-git-config", diff: tree.FileDiff{Path: ".git /config", Op: "add", SHA256: payloadSum, Data: payload}},
		{name: "windows-short-name-git-hook", diff: tree.FileDiff{Path: "git~1/hooks/pre-commit", Op: "add", SHA256: payloadSum, Data: payload}},
		{name: "windows-short-name-upper-git", diff: tree.FileDiff{Path: "GIT~1./config", Op: "add", SHA256: payloadSum, Data: payload}},
		{name: "nested-submodule-git", diff: tree.FileDiff{Path: "vendor/sub/.git/config", Op: "add", SHA256: payloadSum, Data: payload}},
		{name: "nested-mixed-case-git", diff: tree.FileDiff{Path: "vendor/sub/.Git/config", Op: "add", SHA256: payloadSum, Data: payload}},
		{name: "aios-nullspace", diff: tree.FileDiff{Path: ".aios/state.json", Op: "add", SHA256: payloadSum, Data: payload}},
	}

	for _, allowed := range []string{".gitignore", ".github/workflows/ci.yml", ".gitattributes", "git_helper.go"} {
		if tree.IsNullspacePath(allowed) {
			t.Fatalf("IsNullspacePath(%q) = true, want false", allowed)
		}
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			diffs := []tree.FileDiff{tc.diff}
			digest := tree.ComputeDiffDigest(baseHash, diffs)

			if _, err := tree.VerifyDiffIntegrity(baseHash, digest, diffs); !errors.Is(err, tree.ErrUnsafeDiffPath) {
				t.Fatalf("VerifyDiffIntegrity(%q) err = %v, want ErrUnsafeDiffPath", tc.diff.Path, err)
			}
			if _, err := st.BuildVerifiedDiff("crafted", rev, baseHash, digest, "prop-bad", diffs, 0); !errors.Is(err, tree.ErrUnsafeDiffPath) {
				t.Fatalf("BuildVerifiedDiff(%q) err = %v, want ErrUnsafeDiffPath", tc.diff.Path, err)
			}
			if _, err := st.StageRevision(rev, baseHash, diffs); !errors.Is(err, tree.ErrUnsafeDiffPath) {
				t.Fatalf("StageRevision(%q) err = %v, want ErrUnsafeDiffPath", tc.diff.Path, err)
			}
			if _, err := st.Commit(baseHash, diffs); !errors.Is(err, tree.ErrUnsafeDiffPath) {
				t.Fatalf("Commit(%q) err = %v, want ErrUnsafeDiffPath", tc.diff.Path, err)
			}
		})
	}

	// Verify .git/config is untouched and no hook was written.
	if got, err := os.ReadFile(filepath.Join(baseDir, ".git", "config")); err != nil || string(got) != string(origConfig) {
		t.Fatalf(".git/config altered after rejected crafted diffs: err=%v got=%q", err, string(got))
	}
	if _, err := os.Stat(filepath.Join(baseDir, ".git", "hooks", "pre-commit")); !os.IsNotExist(err) {
		t.Fatalf(".git/hooks/pre-commit must not exist, stat err=%v", err)
	}
	if st.CurrentBase() != baseHash || st.CurrentRevision() != rev {
		t.Fatalf("store state changed after rejected commits: base=%s rev=%s", st.CurrentBase(), st.CurrentRevision())
	}
}
