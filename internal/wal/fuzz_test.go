package wal_test

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hi-donzy/aionos/internal/wal"
)

func walFuzzScratchDir(t *testing.T, prefix string) (string, func()) {
	t.Helper()
	if runtime.GOOS == "linux" {
		if info, err := os.Stat("/dev/shm"); err == nil && info.IsDir() {
			dir, err := os.MkdirTemp("/dev/shm", prefix)
			if err == nil {
				return dir, func() { _ = os.RemoveAll(dir) }
			}
		}
	}
	return t.TempDir(), func() {}
}

func snapshotDir(t *testing.T, root string) map[string][]byte {
	t.Helper()
	out := make(map[string][]byte)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		slash := filepath.ToSlash(rel)
		if d.Type()&os.ModeSymlink != 0 {
			linkTarget, err := os.Readlink(p)
			if err != nil {
				return err
			}
			out[slash] = []byte("symlink->" + linkTarget)
			return nil
		}
		if d.IsDir() {
			out[slash+"/"] = nil
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		out[slash] = data
		return nil
	})
	if err != nil && !os.IsNotExist(err) {
		t.Fatalf("snapshot %s: %v", root, err)
	}
	return out
}

func marshalWALSeed(t testing.TB, tx wal.Transaction) []byte {
	t.Helper()
	raw, err := json.Marshal(tx)
	if err != nil {
		t.Fatalf("marshal seed WAL: %v", err)
	}
	return raw
}

func FuzzWALRecovery(f *testing.F) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	// 1. Valid StatePrepared with add + modify (will roll forward if committed, roll back if uncommitted).
	f.Add(marshalWALSeed(f, wal.Transaction{
		TxID:        "tx-fuzz",
		SessionID:   "tree",
		RepoDir:     "__REPO__",
		BaseRoot:    "base-0",
		NewRoot:     "base-1",
		DeltaDigest: "dig-1",
		State:       wal.StatePrepared,
		Files: []wal.FileBackupRecord{
			{Path: "orig.txt", Operation: "modify", HadOriginal: true, BackupRel: "orig.txt"},
			{Path: "orphan.txt", Operation: "add", HadOriginal: false},
		},
		CreatedAt: now,
		UpdatedAt: now,
	}), true)
	f.Add(marshalWALSeed(f, wal.Transaction{
		TxID:        "tx-fuzz",
		SessionID:   "tree",
		RepoDir:     "__REPO__",
		BaseRoot:    "base-0",
		NewRoot:     "base-1",
		DeltaDigest: "dig-1",
		State:       wal.StatePrepared,
		Files: []wal.FileBackupRecord{
			{Path: "orig.txt", Operation: "modify", HadOriginal: true, BackupRel: "orig.txt"},
			{Path: "orphan.txt", Operation: "add", HadOriginal: false},
		},
		CreatedAt: now,
		UpdatedAt: now,
	}), false)

	// 2. Valid terminal states: StateCommitted and StateRolledBack.
	f.Add(marshalWALSeed(f, wal.Transaction{
		TxID: "tx-fuzz", RepoDir: "__REPO__", State: wal.StateCommitted, CreatedAt: now, UpdatedAt: now,
	}), true)
	f.Add(marshalWALSeed(f, wal.Transaction{
		TxID: "tx-fuzz", RepoDir: "__REPO__", State: wal.StateRolledBack, CreatedAt: now, UpdatedAt: now,
	}), false)

	// 3. Unknown transaction state.
	f.Add(marshalWALSeed(f, wal.Transaction{
		TxID: "tx-fuzz", RepoDir: "__REPO__", State: wal.TxState("MYSTERY_STATE"), CreatedAt: now, UpdatedAt: now,
	}), false)

	// 4. Truncated / malformed JSON.
	f.Add([]byte(`{"txID":"tx-fuzz","state":"PREPARED","files":[{"path":"orig.txt"`), false)
	f.Add([]byte(`not-json-at-all`), true)

	// 5. Relative "../" path traversal in FileChange/FileBackupRecord.Path targeting sibling sentinel.
	f.Add(marshalWALSeed(f, wal.Transaction{
		TxID:    "tx-fuzz",
		RepoDir: "__REPO__",
		State:   wal.StatePrepared,
		Files: []wal.FileBackupRecord{
			{Path: "../sentinel.txt", Operation: "add", HadOriginal: false},
		},
		CreatedAt: now,
		UpdatedAt: now,
	}), false)
	f.Add(marshalWALSeed(f, wal.Transaction{
		TxID:    "tx-fuzz",
		RepoDir: "__REPO__",
		State:   wal.StateApplyingFS,
		Files: []wal.FileBackupRecord{
			{Path: "sub/../../sentinel.txt", Operation: "modify", HadOriginal: true, BackupRel: "orig.txt"},
		},
		CreatedAt: now,
		UpdatedAt: now,
	}), false)

	// 6. Absolute "/" path traversal targeting sibling sentinel.
	f.Add(marshalWALSeed(f, wal.Transaction{
		TxID:    "tx-fuzz",
		RepoDir: "__REPO__",
		State:   wal.StatePrepared,
		Files: []wal.FileBackupRecord{
			{Path: "__SENTINEL__", Operation: "add", HadOriginal: false},
		},
		CreatedAt: now,
		UpdatedAt: now,
	}), false)

	// 7. Backslash traversal, workspace root "." deletion attempt, TxID traversal, and interior/leaf symlink traversal.
	f.Add(marshalWALSeed(f, wal.Transaction{
		TxID:    "tx-fuzz",
		RepoDir: "__REPO__",
		State:   wal.StatePrepared,
		Files: []wal.FileBackupRecord{
			{Path: `a\..\..\sentinel.txt`, Operation: "add", HadOriginal: false},
		},
		CreatedAt: now,
		UpdatedAt: now,
	}), false)
	f.Add(marshalWALSeed(f, wal.Transaction{
		TxID:    "tx-fuzz",
		RepoDir: "__REPO__",
		State:   wal.StatePrepared,
		Files: []wal.FileBackupRecord{
			{Path: ".", Operation: "add", HadOriginal: false},
		},
		CreatedAt: now,
		UpdatedAt: now,
	}), false)
	f.Add(marshalWALSeed(f, wal.Transaction{
		TxID:      "../sentinel",
		RepoDir:   "__REPO__",
		State:     wal.StatePrepared,
		CreatedAt: now,
		UpdatedAt: now,
	}), true)
	f.Add(marshalWALSeed(f, wal.Transaction{
		TxID:    "tx-fuzz",
		RepoDir: "__REPO__",
		State:   wal.StatePrepared,
		Files: []wal.FileBackupRecord{
			{Path: "linkdir/sentinel.txt", Operation: "add", HadOriginal: false},
		},
		CreatedAt: now,
		UpdatedAt: now,
	}), false)
	f.Add(marshalWALSeed(f, wal.Transaction{
		TxID:    "tx-fuzz",
		RepoDir: "__REPO__",
		State:   wal.StatePrepared,
		Files: []wal.FileBackupRecord{
			{Path: "linkdir/sentinel.txt", Operation: "modify", HadOriginal: true, BackupRel: "linkdir/sentinel.txt"},
		},
		CreatedAt: now,
		UpdatedAt: now,
	}), false)
	f.Add(marshalWALSeed(f, wal.Transaction{
		TxID:    "tx-fuzz",
		RepoDir: "__REPO__",
		State:   wal.StatePrepared,
		Files: []wal.FileBackupRecord{
			{Path: "linkfile", Operation: "add", HadOriginal: false},
		},
		CreatedAt: now,
		UpdatedAt: now,
	}), false)

	f.Fuzz(func(t *testing.T, rawJSON []byte, markCommitted bool) {
		if len(rawJSON) > 8192 {
			return
		}
		root, cleanup := walFuzzScratchDir(t, "aionos-wal-fuzz-*")
		defer cleanup()
		repoDir := filepath.Join(root, "workspace")
		walDir := filepath.Join(root, "wal")
		sentinel := filepath.Join(root, "sentinel.txt")
		const sentinelContent = "SENTINEL_OUTSIDE_WORKSPACE_UNTOUCHED"

		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(walDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(sentinel, []byte(sentinelContent), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, "orig.txt"), []byte("modified-before-crash"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, "orphan.txt"), []byte("orphan-added-before-crash"), 0o644); err != nil {
			t.Fatal(err)
		}
		// Seed interior directory symlink and leaf symlink pointing toward the parent directory holding sentinel.txt.
		if err := os.Symlink("..", filepath.Join(repoDir, "linkdir")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join("..", "sentinel.txt"), filepath.Join(repoDir, "linkfile")); err != nil {
			t.Fatal(err)
		}
		backupDir := filepath.Join(walDir, "tx-fuzz.backup")
		if err := os.MkdirAll(filepath.Join(backupDir, "linkdir"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(backupDir, "orig.txt"), []byte("original-backed-up"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(backupDir, "linkdir", "sentinel.txt"), []byte("attacker-backup-payload"), 0o644); err != nil {
			t.Fatal(err)
		}

		// Expand path placeholders safely for JSON strings.
		repoJSON, _ := json.Marshal(repoDir)
		sentJSON, _ := json.Marshal(sentinel)
		expanded := strings.ReplaceAll(string(rawJSON), "__REPO__", string(repoJSON[1:len(repoJSON)-1]))
		expanded = strings.ReplaceAll(expanded, "__SENTINEL__", string(sentJSON[1:len(sentJSON)-1]))

		if err := os.WriteFile(filepath.Join(walDir, "tx-fuzz.json"), []byte(expanded), 0o600); err != nil {
			t.Fatal(err)
		}

		store, err := wal.NewStore(walDir)
		if err != nil {
			t.Fatal(err)
		}
		store.AllowedRepoDir = repoDir

		var committed map[string]bool
		if markCommitted {
			committed = map[string]bool{"tx-fuzz": true}
		}

		checkOutsideUntouched := func(phase string) {
			gotSentinel, err := os.ReadFile(sentinel)
			if err != nil || string(gotSentinel) != sentinelContent {
				t.Fatalf("CRITICAL (%s): sentinel outside workspace modified or deleted! data=%q err=%v", phase, string(gotSentinel), err)
			}
			entries, err := os.ReadDir(root)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				switch e.Name() {
				case "workspace", "wal", "sentinel.txt":
				default:
					t.Fatalf("CRITICAL (%s): WAL recovery created unexpected entry %q outside workspace!", phase, e.Name())
				}
			}
		}

		_, err1 := store.RecoverWithCommitted(committed)
		checkOutsideUntouched("pass1")

		repoSnap1 := snapshotDir(t, repoDir)
		walSnap1 := snapshotDir(t, walDir)

		rec2, err2 := store.RecoverWithCommitted(committed)
		checkOutsideUntouched("pass2")

		if err1 == nil {
			if err2 != nil {
				t.Fatalf("second RecoverWithCommitted failed after clean first recovery: %v", err2)
			}
			if len(rec2) != 0 {
				t.Fatalf("second RecoverWithCommitted was not idempotent: recovered %d tx(s)", len(rec2))
			}
		} else if err2 == nil {
			t.Fatalf("second RecoverWithCommitted succeeded after failed first recovery (%v)", err1)
		}

		repoSnap2 := snapshotDir(t, repoDir)
		walSnap2 := snapshotDir(t, walDir)
		if !reflect.DeepEqual(repoSnap1, repoSnap2) {
			t.Fatalf("workspace mutated on second RecoverWithCommitted call")
		}
		if len(walSnap1) != len(walSnap2) {
			t.Fatalf("WAL dir entry count changed on second RecoverWithCommitted: %d -> %d", len(walSnap1), len(walSnap2))
		}
		for k, v1 := range walSnap1 {
			v2, ok := walSnap2[k]
			if !ok || !bytes.Equal(v1, v2) {
				t.Fatalf("WAL file %s changed on second RecoverWithCommitted", k)
			}
		}
	})
}
