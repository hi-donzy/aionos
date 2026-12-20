package tree

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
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
