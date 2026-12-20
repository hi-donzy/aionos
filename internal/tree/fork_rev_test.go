package tree

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestForkRevisionBindingAndExtractDiffAtBase(t *testing.T) {
	baseDir := t.TempDir()
	workRoot := t.TempDir()
	origBytes := []byte("v1\n")
	if err := os.WriteFile(filepath.Join(baseDir, "app.txt"), origBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := New(baseDir, workRoot)
	if err != nil {
		t.Fatal(err)
	}
	r0Base := st.CurrentBase()

	b1, err := st.Fork("b1", "dev")
	if err != nil {
		t.Fatal(err)
	}
	b2, err := st.Fork("b2", "dev")
	if err != nil {
		t.Fatal(err)
	}
	if b1.ParentRevision != "r0" || b2.ParentRevision != "r0" {
		t.Fatalf("ParentRevision = (%q, %q), want (r0, r0)", b1.ParentRevision, b2.ParentRevision)
	}
	if b1.ParentBase != r0Base || b2.ParentBase != r0Base {
		t.Fatalf("ParentBase mismatch")
	}

	// Extracting b2 while base is still r0 succeeds and returns (r0, r0Base).
	diffs, _, rev, base, err := st.ExtractDiffAtBase("b2")
	if err != nil || rev != "r0" || base != r0Base || len(diffs) != 0 {
		t.Fatalf("ExtractDiffAtBase(b2) = (%d diffs, rev=%q, base=%q, err=%v)", len(diffs), rev, base, err)
	}

	// Advance Base r0 -> r1 by adding new.txt.
	newData := []byte("hello\n")
	newSum := sha256.Sum256(newData)
	newRev, _, err := st.CommitRevision("r0", r0Base, []FileDiff{
		{Path: "new.txt", Op: "add", SHA256: hex.EncodeToString(newSum[:]), Data: newData},
	})
	if err != nil || newRev != "r1" {
		t.Fatalf("CommitRevision r0->r1 failed: rev=%q err=%v", newRev, err)
	}

	// b2 (forked at r0) MUST fail ExtractDiff and ExtractDiffAtBase with ErrRevisionConflict.
	if _, _, err := st.ExtractDiff("b2"); !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("ExtractDiff(b2) err = %v, want ErrRevisionConflict", err)
	}
	if _, _, _, _, err := st.ExtractDiffAtBase("b2"); !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("ExtractDiffAtBase(b2) err = %v, want ErrRevisionConflict", err)
	}

	// ABA cycle back to identical bytes (r1 -> r2) MUST still reject b2.
	r1Base := st.CurrentBase()
	r2, r2Base, err := st.CommitRevision("r1", r1Base, []FileDiff{
		{Path: "new.txt", Op: "delete"},
	})
	if err != nil || r2 != "r2" || r2Base != r0Base {
		t.Fatalf("CommitRevision r1->r2 failed: rev=%q base=%q want=%q err=%v", r2, r2Base, r0Base, err)
	}
	if _, _, err := st.ExtractDiff("b2"); !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("ABA ExtractDiff(b2) err = %v, want ErrRevisionConflict", err)
	}
}

func TestExtractDiff_RejectsBranchSymlinkAndBaseDrift(t *testing.T) {
	baseDir := t.TempDir()
	workRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(baseDir, "app.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := New(baseDir, workRoot)
	if err != nil {
		t.Fatal(err)
	}
	b, err := st.Fork("sym-branch", "dev")
	if err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(b.WorkDir, "link.txt")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.ExtractDiff("sym-branch"); !errors.Is(err, ErrUnsafeDiffPath) {
		t.Fatalf("symlink in branchDir err = %v, want ErrUnsafeDiffPath", err)
	}
	if err := os.Remove(filepath.Join(b.WorkDir, "link.txt")); err != nil {
		t.Fatal(err)
	}

	// Out-of-band mutation to baseDir must fail ExtractDiffAtBase with ErrBaseDriftConflict.
	if err := os.WriteFile(filepath.Join(baseDir, "app.txt"), []byte("drifted\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := st.ExtractDiffAtBase("sym-branch"); !errors.Is(err, ErrBaseDriftConflict) {
		t.Fatalf("out-of-band baseDir drift err = %v, want ErrBaseDriftConflict", err)
	}
}

func TestFork_RejectsBaseDirSymlinkEscapeAndLoop(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Symlink file escape in baseDir.
	baseEscape := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(baseEscape, "leak.txt")); err != nil {
		t.Fatal(err)
	}
	stEscape, err := New(baseEscape, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stEscape.Fork("b-escape", "dev"); !errors.Is(err, ErrUnsafeDiffPath) {
		t.Fatalf("Fork symlink escape err = %v, want ErrUnsafeDiffPath", err)
	}

	// Symlink directory loop in baseDir.
	baseLoop := t.TempDir()
	if err := os.MkdirAll(filepath.Join(baseLoop, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..", filepath.Join(baseLoop, "sub", "loop")); err != nil {
		t.Fatal(err)
	}
	stLoop := &Store{
		baseDir:  baseLoop,
		workRoot: t.TempDir(),
		images:   make(map[string]Image),
		branches: make(map[string]*Branch),
	}
	if _, err := stLoop.Fork("b-loop", "dev"); !errors.Is(err, ErrUnsafeDiffPath) {
		t.Fatalf("Fork symlink loop err = %v, want ErrUnsafeDiffPath", err)
	}
}

func TestCommitRevision_DirectoryToFileReplacement(t *testing.T) {
	baseDir := t.TempDir()
	workRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(baseDir, "foo"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "foo", "bar.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := New(baseDir, workRoot)
	if err != nil {
		t.Fatal(err)
	}
	// Pass add BEFORE delete to ensure stageRevisionLocked applies deletes first.
	diffs := []FileDiff{
		{Path: "foo", Op: "add", Data: []byte("v2")},
		{Path: "foo/bar.txt", Op: "delete"},
	}
	rev, _, err := st.CommitRevision("r0", st.CurrentBase(), diffs)
	if err != nil || rev != "r1" {
		t.Fatalf("CommitRevision dir->file failed: rev=%q err=%v", rev, err)
	}
	got, err := os.ReadFile(filepath.Join(baseDir, "foo"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "v2" {
		t.Fatalf("foo content = %q, want v2", string(got))
	}
}

func TestExtractDiff_RejectsNonRegularFilesWithoutBlocking(t *testing.T) {
	baseDir := t.TempDir()
	workRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(baseDir, "app.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := New(baseDir, workRoot)
	if err != nil {
		t.Fatal(err)
	}
	b, err := st.Fork("nonreg-branch", "dev")
	if err != nil {
		t.Fatal(err)
	}

	assertExtractUnsafe := func(label string) {
		t.Helper()
		errCh := make(chan error, 1)
		go func() {
			_, _, err := st.ExtractDiff("nonreg-branch")
			errCh <- err
		}()
		select {
		case err := <-errCh:
			if !errors.Is(err, ErrUnsafeDiffPath) {
				t.Fatalf("%s: ExtractDiff err = %v, want ErrUnsafeDiffPath", label, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: ExtractDiff blocked/hung instead of rejecting non-regular file", label)
		}
	}

	// 1. Named pipe (mkfifo) must fail closed immediately without blocking.
	fifoPath := filepath.Join(b.WorkDir, "pipe")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	assertExtractUnsafe("mkfifo")
	if err := os.Remove(fifoPath); err != nil {
		t.Fatal(err)
	}

	// 2. AF_UNIX socket must fail closed immediately with ErrUnsafeDiffPath.
	sockDir, err := os.MkdirTemp("/tmp", "aios-sock-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)
	sockPath := filepath.Join(sockDir, "s.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("unix listen: %v", err)
	}
	defer ln.Close()
	// Move socket into branch workDir (handles long t.TempDir paths safely).
	branchSock := filepath.Join(b.WorkDir, "s.sock")
	if err := os.Rename(sockPath, branchSock); err != nil {
		t.Fatalf("rename unix socket: %v", err)
	}
	assertExtractUnsafe("unix-socket")
}

func TestCommitRevision_DirectoryToFileWithEmptySubdirAndNullspace(t *testing.T) {
	baseDir := t.TempDir()
	workRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(baseDir, "tool", "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "tool", "run.sh"), []byte("#!/bin/sh\necho old\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "tool", ".tmp"), []byte("debris\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := New(baseDir, workRoot)
	if err != nil {
		t.Fatal(err)
	}

	// Pass add BEFORE delete; tool/.tmp (nullspace) and tool/empty/ remain after Pass 1.
	rev, _, err := st.CommitRevision("r0", st.CurrentBase(), []FileDiff{
		{Path: "tool", Op: "add", Data: []byte("script\n")},
		{Path: "tool/run.sh", Op: "delete"},
	})
	if err != nil || rev != "r1" {
		t.Fatalf("CommitRevision dir->file with empty/nullspace failed: rev=%q err=%v", rev, err)
	}
	got, err := os.ReadFile(filepath.Join(baseDir, "tool"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "script\n" {
		t.Fatalf("tool content = %q, want %q", string(got), "script\n")
	}

	// Negative case: replacing a directory that still holds a non-nullspace file must fail closed.
	keepDir := filepath.Join(baseDir, "keep")
	if err := os.MkdirAll(keepDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keepDir, "stay.txt"), []byte("keep\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Re-open store so baseHash reflects keep/stay.txt.
	st2, err := New(baseDir, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st2.CommitRevision("r0", st2.CurrentBase(), []FileDiff{
		{Path: "keep", Op: "add", Data: []byte("clobber")},
	}); !errors.Is(err, ErrUnsafeDiffPath) {
		t.Fatalf("CommitRevision clobbering non-empty dir err = %v, want ErrUnsafeDiffPath", err)
	}
	if _, err := os.ReadFile(filepath.Join(keepDir, "stay.txt")); err != nil {
		t.Fatalf("keep/stay.txt was lost after failed commit: %v", err)
	}
}

func TestCommitRevision_FileToDirectoryReplacement(t *testing.T) {
	baseDir := t.TempDir()
	workRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(baseDir, "a"), []byte("old-file\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "keep"), []byte("preserve-me\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := New(baseDir, workRoot)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Valid file-to-directory replacement: delete "a" + add "a/b" (pass add before delete).
	childData := []byte("nested-child\n")
	childSum := sha256.Sum256(childData)
	rev, _, err := st.CommitRevision("r0", st.CurrentBase(), []FileDiff{
		{Path: "a/b", Op: "add", SHA256: hex.EncodeToString(childSum[:]), Data: childData},
		{Path: "a", Op: "delete"},
	})
	if err != nil || rev != "r1" {
		t.Fatalf("CommitRevision file->dir failed: rev=%q err=%v", rev, err)
	}
	got, err := os.ReadFile(filepath.Join(baseDir, "a", "b"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(childData) {
		t.Fatalf("a/b content = %q, want %q", string(got), string(childData))
	}

	// 2. Undeleted regular file ancestor "keep" + add "keep/child.txt" must fail closed with ErrUnsafeDiffPath
	// without modifying or deleting baseDir/keep.
	if _, _, err := st.CommitRevision("r1", st.CurrentBase(), []FileDiff{
		{Path: "keep/child.txt", Op: "add", SHA256: hex.EncodeToString(childSum[:]), Data: childData},
	}); !errors.Is(err, ErrUnsafeDiffPath) {
		t.Fatalf("CommitRevision with undeleted file ancestor err = %v, want ErrUnsafeDiffPath", err)
	}
	keepBytes, err := os.ReadFile(filepath.Join(baseDir, "keep"))
	if err != nil {
		t.Fatalf("baseDir/keep lost after failed commit: %v", err)
	}
	if string(keepBytes) != "preserve-me\n" {
		t.Fatalf("baseDir/keep content = %q, want %q", string(keepBytes), "preserve-me\n")
	}
}
