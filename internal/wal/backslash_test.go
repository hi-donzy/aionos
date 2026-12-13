package wal_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hi-donzy/aionos/internal/wal"
)

func TestWAL_RejectsBackslashRelativePaths(t *testing.T) {
	tmp := t.TempDir()
	repoDir := filepath.Join(tmp, "repo")
	walDir := filepath.Join(tmp, "wal")
	if err := os.MkdirAll(filepath.Join(repoDir, "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(repoDir, "a", "b")
	if err := os.WriteFile(target, []byte("intact\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	st, err := wal.NewStore(walDir)
	if err != nil {
		t.Fatal(err)
	}
	st.AllowedRepoDir = repoDir

	if _, err := st.Begin("tx-bs-1", "sess", repoDir, "base0", "dig0", []wal.FileChange{
		{Path: `a\b`, Operation: "add", SHA256: "deadbeef"},
	}, nil); err == nil {
		t.Fatal(`expected WAL Begin to reject backslash path "a\b"`)
	}

	// RollbackFS must also reject a transaction carrying a backslash path without touching a/b.
	badTx := &wal.Transaction{
		TxID:    "tx-bs-rb",
		RepoDir: repoDir,
		State:   wal.StateApplyingFS,
		Files: []wal.FileBackupRecord{
			{Path: `a\b`, Operation: "add", HadOriginal: false},
		},
	}
	if err := st.RollbackFS(badTx, "test"); err == nil {
		t.Fatal(`expected WAL RollbackFS to reject backslash path "a\b"`)
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != "intact\n" {
		t.Fatalf("repoDir/a/b was modified by rejected backslash rollback: err=%v data=%q", err, string(data))
	}
}
