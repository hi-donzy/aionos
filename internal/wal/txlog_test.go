package wal

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRecoverRestoresPartialMultiFileCrash(t *testing.T) {
	walDir := t.TempDir()
	repoDir := t.TempDir()

	// Original host repo state: a.txt="orig-a", b.txt="orig-b"
	_ = os.WriteFile(filepath.Join(repoDir, "a.txt"), []byte("orig-a"), 0o644)
	_ = os.WriteFile(filepath.Join(repoDir, "b.txt"), []byte("orig-b"), 0o644)

	store, err := NewStore(walDir)
	if err != nil {
		t.Fatal(err)
	}

	changes := []FileChange{
		{Path: "a.txt", Operation: "modify"},
		{Path: "b.txt", Operation: "delete"},
		{Path: "c.txt", Operation: "add"},
	}
	tx, err := store.Begin("tx-crash-fs", "sess-1", repoDir, "root-1", "dig-1", changes, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate crash mid-apply: a.txt modified, b.txt deleted, c.txt added, then process dies in APPLYING_FS!
	tx.State = StateApplyingFS
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(repoDir, "a.txt"), []byte("CORRUPTED-HALF-APPLY"), 0o644)
	_ = os.Remove(filepath.Join(repoDir, "b.txt"))
	_ = os.WriteFile(filepath.Join(repoDir, "c.txt"), []byte("ORPHAN-NEW-FILE"), 0o644)

	// Re-open WAL on fresh startup and run RecoverAll.
	store2, _ := NewStore(walDir)
	recovered, err := store2.RecoverAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(recovered) != 1 || recovered[0].State != StateRolledBack {
		t.Fatalf("expected 1 ROLLED_BACK tx, got %+v", recovered)
	}

	// Verify RepoDir is byte-for-byte identical to pre-crash original!
	gotA, err := os.ReadFile(filepath.Join(repoDir, "a.txt"))
	if err != nil || string(gotA) != "orig-a" {
		t.Fatalf("expected a.txt restored to orig-a, got %q err=%v", string(gotA), err)
	}
	gotB, err := os.ReadFile(filepath.Join(repoDir, "b.txt"))
	if err != nil || string(gotB) != "orig-b" {
		t.Fatalf("expected b.txt restored to orig-b, got %q err=%v", string(gotB), err)
	}
	if _, err := os.Stat(filepath.Join(repoDir, "c.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected orphan c.txt removed on rollback")
	}
}

func TestRecoverMarksPointACrashAsUnknownMaybeSent(t *testing.T) {
	walDir := t.TempDir()
	repoDir := t.TempDir()

	store, _ := NewStore(walDir)
	actions := []StagedAction{
		{ID: "outbox-1", Method: "POST", TargetHost: "api.github.com", TargetPath: "/issues", PayloadSum: "abc", CreatedAt: time.Now().UTC()},
	}
	tx, err := store.Begin("tx-point-a", "sess-2", repoDir, "root-1", "dig-2", nil, actions)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate crash AFTER Point A (IN_FLIGHT persisted) and BEFORE upstream receipt arrives.
	tx.State = StateDispatchingOutbox
	tx.Outbox[0].State = OutboxInFlight
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}

	store2, _ := NewStore(walDir)
	recovered, err := store2.RecoverAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(recovered) != 1 || recovered[0].State != StatePartialOutboxUnknown {
		t.Fatalf("expected PARTIAL_OUTBOX_UNKNOWN, got %+v", recovered)
	}
	if recovered[0].Outbox[0].State != OutboxUnknownMaybeSent {
		t.Fatalf("expected action state UNKNOWN_MAYBE_SENT (no auto-retry), got %s", recovered[0].Outbox[0].State)
	}
}

func TestWALRejectsSymlinkTraversalOnBeginAndRollback(t *testing.T) {
	root := t.TempDir()
	repoDir := filepath.Join(root, "workspace")
	walDir := filepath.Join(root, "wal")
	sentinel := filepath.Join(root, "sentinel.txt")
	const sentinelBody = "EXTERNAL_SENTINEL_SAFE"

	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sentinel, []byte(sentinelBody), 0o600); err != nil {
		t.Fatal(err)
	}
	// Interior directory symlink and leaf file symlink pointing outside workspace root.
	if err := os.Symlink("..", filepath.Join(repoDir, "linkdir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "sentinel.txt"), filepath.Join(repoDir, "linkfile")); err != nil {
		t.Fatal(err)
	}

	store, err := NewStore(walDir)
	if err != nil {
		t.Fatal(err)
	}
	store.AllowedRepoDir = repoDir

	// 1. Begin MUST fail closed on both interior directory symlink and leaf symlink.
	for _, badPath := range []string{"linkdir/sentinel.txt", "linkfile"} {
		if _, err := store.Begin("tx-begin-sym", "tree", repoDir, "r0", "d", []FileChange{
			{Path: badPath, Operation: "modify"},
		}, nil); err == nil {
			t.Fatalf("Begin unexpectedly accepted symlink path %q", badPath)
		}
	}

	// 2. Rollback via RecoverWithCommitted MUST fail closed on both add (RemoveAll) and modify (restore copy)
	// through interior directory symlink and leaf symlink without touching sentinel.txt.
	cases := []struct {
		name string
		rec  FileBackupRecord
	}{
		{name: "dir_symlink_remove", rec: FileBackupRecord{Path: "linkdir/sentinel.txt", Operation: "add", HadOriginal: false}},
		{name: "leaf_symlink_remove", rec: FileBackupRecord{Path: "linkfile", Operation: "add", HadOriginal: false}},
		{name: "dir_symlink_overwrite", rec: FileBackupRecord{Path: "linkdir/sentinel.txt", Operation: "modify", HadOriginal: true, BackupRel: "linkdir/sentinel.txt"}},
		{name: "leaf_symlink_overwrite", rec: FileBackupRecord{Path: "linkfile", Operation: "modify", HadOriginal: true, BackupRel: "linkfile"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			caseWalDir := filepath.Join(root, "wal-"+tc.name)
			st, err := NewStore(caseWalDir)
			if err != nil {
				t.Fatal(err)
			}
			st.AllowedRepoDir = repoDir

			txID := "tx-" + tc.name
			backupPath := filepath.Join(caseWalDir, txID+".backup", filepath.FromSlash(tc.rec.Path))
			if tc.rec.HadOriginal {
				if err := os.MkdirAll(filepath.Dir(backupPath), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(backupPath, []byte("OVERWRITTEN_BY_ATTACKER"), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			tx := Transaction{
				TxID:      txID,
				RepoDir:   repoDir,
				State:     StatePrepared,
				Files:     []FileBackupRecord{tc.rec},
				CreatedAt: time.Now().UTC(),
				UpdatedAt: time.Now().UTC(),
			}
			raw, err := json.Marshal(tx)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(caseWalDir, txID+".json"), raw, 0o600); err != nil {
				t.Fatal(err)
			}

			if _, err := st.RecoverWithCommitted(nil); err == nil {
				t.Fatalf("RecoverWithCommitted unexpectedly succeeded on symlink case %s", tc.name)
			}
			got, err := os.ReadFile(sentinel)
			if err != nil || string(got) != sentinelBody {
				t.Fatalf("sentinel.txt corrupted or deleted in case %s: data=%q err=%v", tc.name, string(got), err)
			}
		})
	}
}

func TestWALCanonicalizesSymlinkedAndRelativeRepoPath(t *testing.T) {
	root := t.TempDir()
	realRepo := filepath.Join(root, "real-workspace")
	linkRepo := filepath.Join(root, "link-workspace")
	walDir := filepath.Join(root, "wal")

	if err := os.MkdirAll(realRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realRepo, "a.txt"), []byte("orig-v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realRepo, linkRepo); err != nil {
		t.Fatal(err)
	}

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	// Stage WAL using a relative path traversing a symlinked workspace directory.
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	st1, err := NewStore(walDir)
	if err != nil {
		t.Fatal(err)
	}
	st1.AllowedRepoDir = "./link-workspace"

	tx, err := st1.Begin("tx-canon", "tree", "./link-workspace", "r0", "dig", []FileChange{
		{Path: "a.txt", Operation: "modify"},
		{Path: "new.txt", Operation: "add"},
	}, nil)
	if err != nil {
		t.Fatalf("Begin via symlinked relative repo path failed: %v", err)
	}
	wantCanon, err := filepath.EvalSymlinks(realRepo)
	if err != nil {
		t.Fatal(err)
	}
	if tx.RepoDir != wantCanon {
		t.Fatalf("persisted tx.RepoDir = %q, want canonical %q", tx.RepoDir, wantCanon)
	}

	// Simulate staged mutations + StatePrepared before crash.
	if err := os.WriteFile(filepath.Join(realRepo, "a.txt"), []byte("staged-v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realRepo, "new.txt"), []byte("orphan"), 0o644); err != nil {
		t.Fatal(err)
	}
	tx.State = StatePrepared
	if err := st1.Save(tx); err != nil {
		t.Fatal(err)
	}

	// Change CWD to an unrelated temp dir and recover via the canonical absolute path.
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	st2, err := NewStore(walDir)
	if err != nil {
		t.Fatal(err)
	}
	st2.AllowedRepoDir = wantCanon

	recovered, err := st2.RecoverWithCommitted(nil)
	if err != nil {
		t.Fatalf("RecoverWithCommitted after CWD change failed: %v", err)
	}
	if len(recovered) != 1 || recovered[0].State != StateRolledBack {
		t.Fatalf("expected 1 ROLLED_BACK tx, got %+v", recovered)
	}
	gotA, err := os.ReadFile(filepath.Join(realRepo, "a.txt"))
	if err != nil || string(gotA) != "orig-v1" {
		t.Fatalf("a.txt = %q (err=%v), want orig-v1", string(gotA), err)
	}
	if _, err := os.Stat(filepath.Join(realRepo, "new.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected orphan new.txt removed after canonical rollback")
	}
}
