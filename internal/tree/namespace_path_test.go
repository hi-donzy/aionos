package tree_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/hi-donzy/aionos/internal/tree"
)

func TestFork_RejectsReservedAndTraversalBranchIDsAndPreservesWAL(t *testing.T) {
	tmp := t.TempDir()
	baseDir := filepath.Join(tmp, "base")
	workRoot := filepath.Join(tmp, "work")
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "f.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	st, err := tree.New(baseDir, workRoot)
	if err != nil {
		t.Fatal(err)
	}

	// Place a sentinel file inside commit-wal to verify Fork("commit-wal") never touches it.
	walSentinel := filepath.Join(workRoot, "commit-wal", "sentinel.json")
	if err := os.WriteFile(walSentinel, []byte(`{"sentinel":true}`), 0o600); err != nil {
		t.Fatal(err)
	}

	invalidIDs := []string{
		"",
		" ",
		".",
		"..",
		"commit-wal",
		"branches",
		"../commit-wal",
		"a/b",
		`a\b`,
		"bad\x00id",
		"bad\nid",
		" padded",
	}
	for _, id := range invalidIDs {
		if _, err := st.Fork(id, "default"); !errors.Is(err, tree.ErrInvalidBranchID) {
			t.Fatalf("expected ErrInvalidBranchID for %q, got %v", id, err)
		}
	}

	// WAL sentinel must remain completely intact.
	data, err := os.ReadFile(walSentinel)
	if err != nil || string(data) != `{"sentinel":true}` {
		t.Fatalf("commit-wal sentinel corrupted or missing: err=%v data=%q", err, string(data))
	}

	// Valid branch must live under workRoot/branches/<id>.
	br, err := st.Fork("feature-1", "default")
	if err != nil {
		t.Fatalf("valid Fork failed: %v", err)
	}
	wantDir := filepath.Join(workRoot, "branches", "feature-1")
	if br.WorkDir != wantDir {
		t.Fatalf("expected branch under %q, got %q", wantDir, br.WorkDir)
	}
	if err := st.Rewind("feature-1"); err != nil {
		t.Fatalf("Rewind failed: %v", err)
	}
}

func TestCommitAndExtractDiff_RejectsBackslashPathsWithoutCorruptingBase(t *testing.T) {
	tmp := t.TempDir()
	baseDir := filepath.Join(tmp, "base")
	workRoot := filepath.Join(tmp, "work")
	if err := os.MkdirAll(filepath.Join(baseDir, "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	origAB := filepath.Join(baseDir, "a", "b")
	if err := os.WriteFile(origAB, []byte("original-a-slash-b\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	st, err := tree.New(baseDir, workRoot)
	if err != nil {
		t.Fatal(err)
	}
	origBase := st.CurrentBase()

	// Attempting to commit literal `a\b` must be rejected without touching Base or `a/b`.
	badData := []byte("corrupted\n")
	if _, err := st.Commit(origBase, []tree.FileDiff{
		{Path: `a\b`, Op: "add", SHA256: shaHex(badData), Data: badData},
	}); err == nil {
		t.Fatal(`expected Commit to reject backslash path "a\b"`)
	}
	if st.CurrentBase() != origBase {
		t.Fatalf("Base hash changed after rejected backslash commit: got %s want %s", st.CurrentBase(), origBase)
	}
	gotAB, err := os.ReadFile(origAB)
	if err != nil || string(gotAB) != "original-a-slash-b\n" {
		t.Fatalf("existing a/b was corrupted: err=%v content=%q", err, string(gotAB))
	}
	if _, err := os.Stat(filepath.Join(baseDir, `a\b`)); !os.IsNotExist(err) {
		t.Fatalf(`literal a\b must not exist in baseDir, stat err=%v`, err)
	}

	// Creating literal `a\b` inside a branch must fail ExtractDiff cleanly.
	br, err := st.Fork("bs-branch", "default")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(br.WorkDir, `a\b`), []byte("bad"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.ExtractDiff("bs-branch"); err == nil {
		t.Fatal(`expected ExtractDiff to reject literal backslash filename "a\b"`)
	}
}
