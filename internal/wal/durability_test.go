package wal

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestBegin_SyncsBackupDirectoryAncestryBeforePersist(t *testing.T) {
	root := t.TempDir()
	walDir := filepath.Join(root, "wal")
	repoDir := filepath.Join(root, "repo")
	origPath := filepath.Join(repoDir, "a", "b", "c", "file.txt")
	if err := os.MkdirAll(filepath.Dir(origPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(origPath, []byte("nested-original"), 0o644); err != nil {
		t.Fatal(err)
	}

	store, err := NewStore(walDir)
	if err != nil {
		t.Fatal(err)
	}

	txID := "tx-nested-backup"
	txFile := store.txPath(txID)
	backupDir := store.backupDir(txID)

	var syncedBeforePersist []string
	var syncedAfterPersist []string
	store.syncDirFn = func(dir string) error {
		clean := filepath.Clean(dir)
		if _, err := os.Stat(txFile); os.IsNotExist(err) {
			syncedBeforePersist = append(syncedBeforePersist, clean)
		} else {
			syncedAfterPersist = append(syncedAfterPersist, clean)
		}
		return syncDir(dir)
	}

	tx, err := store.Begin(txID, "sess-1", repoDir, "root-1", "dig-1", []FileChange{
		{Path: "a/b/c/file.txt", Operation: "modify"},
	}, nil)
	if err != nil {
		t.Fatalf("Begin failed: %v", err)
	}
	if tx.State != StatePreparing {
		t.Fatalf("tx.State = %s, want %s", tx.State, StatePreparing)
	}

	requiredBefore := []string{
		filepath.Clean(walDir),
		filepath.Clean(backupDir),
		filepath.Clean(filepath.Join(backupDir, "a")),
		filepath.Clean(filepath.Join(backupDir, "a", "b")),
		filepath.Clean(filepath.Join(backupDir, "a", "b", "c")),
	}
	beforeSet := make(map[string]bool, len(syncedBeforePersist))
	for _, d := range syncedBeforePersist {
		beforeSet[d] = true
	}
	for _, want := range requiredBefore {
		if !beforeSet[want] {
			t.Fatalf("expected dir %q synced before StatePreparing persisted; syncedBefore=%v", want, syncedBeforePersist)
		}
	}
	if len(syncedAfterPersist) == 0 || syncedAfterPersist[len(syncedAfterPersist)-1] != filepath.Clean(walDir) {
		t.Fatalf("expected walDir %q synced after tx rename; syncedAfter=%v", walDir, syncedAfterPersist)
	}

	// Inject syncDir failure on an intermediate backup directory: Begin MUST abort with zero tx.json persisted.
	failTxID := "tx-fail-sync"
	failBackupDir := store.backupDir(failTxID)
	failTarget := filepath.Clean(filepath.Join(failBackupDir, "a", "b"))
	injectedErr := errors.New("injected backup dir fsync failure")
	store.syncDirFn = func(dir string) error {
		if filepath.Clean(dir) == failTarget {
			return injectedErr
		}
		return syncDir(dir)
	}

	if _, err := store.Begin(failTxID, "sess-1", repoDir, "root-1", "dig-1", []FileChange{
		{Path: "a/b/c/file.txt", Operation: "modify"},
	}, nil); !errors.Is(err, injectedErr) {
		t.Fatalf("Begin with failing intermediate dir sync = %v, want %v", err, injectedErr)
	}
	if _, err := os.Stat(store.txPath(failTxID)); !os.IsNotExist(err) {
		t.Fatalf("expected no tx.json persisted on Begin sync failure, stat err=%v", err)
	}
	if _, err := os.Stat(failBackupDir); !os.IsNotExist(err) {
		t.Fatalf("expected partial backupDir cleaned up on Begin failure, stat err=%v", err)
	}
}

func TestRollbackFS_RemovesNestedAddedFileAndSyncsParentBeforePersist(t *testing.T) {
	root := t.TempDir()
	walDir := filepath.Join(root, "wal")
	repoDir := filepath.Join(root, "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}

	store, err := NewStore(walDir)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := store.Begin("tx-nested-add", "sess-1", repoDir, "root-1", "dig-1", []FileChange{
		{Path: "x/y/new.txt", Operation: "add"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	tx.State = StateApplyingFS
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}

	newFile := filepath.Join(repoDir, "x", "y", "new.txt")
	if err := os.MkdirAll(filepath.Dir(newFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newFile, []byte("orphan"), 0o644); err != nil {
		t.Fatal(err)
	}

	canonRepo, err := canonicalizePath(repoDir)
	if err != nil {
		t.Fatal(err)
	}
	txFile := store.txPath(tx.TxID)

	syncedRepoBeforeRolledBack := false
	store.syncDirFn = func(dir string) error {
		if filepath.Clean(dir) == canonRepo {
			raw, readErr := os.ReadFile(txFile)
			if readErr != nil {
				return readErr
			}
			var persisted Transaction
			if unmarshalErr := json.Unmarshal(raw, &persisted); unmarshalErr != nil {
				return unmarshalErr
			}
			if persisted.State != StateRolledBack {
				syncedRepoBeforeRolledBack = true
			}
		}
		return syncDir(dir)
	}

	if err := store.RollbackFS(tx, "interrupted apply"); err != nil {
		t.Fatalf("RollbackFS failed: %v", err)
	}
	if !syncedRepoBeforeRolledBack {
		t.Fatalf("expected repoDir %q synced before StateRolledBack persisted", canonRepo)
	}
	if _, err := os.Stat(filepath.Join(repoDir, "x")); !os.IsNotExist(err) {
		t.Fatalf("expected empty ancestor directories x/y and x pruned, stat err=%v", err)
	}
	if tx.State != StateRolledBack {
		t.Fatalf("tx.State = %s, want %s", tx.State, StateRolledBack)
	}
}

func TestRollbackFS_FailsClosedOnRemovalError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX directory permissions required")
	}
	if os.Geteuid() == 0 {
		t.Skip("running as root bypasses read-only directory permission checks")
	}

	root := t.TempDir()
	walDir := filepath.Join(root, "wal")
	repoDir := filepath.Join(root, "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}

	store, err := NewStore(walDir)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := store.Begin("tx-rm-fail", "sess-1", repoDir, "root-1", "dig-1", []FileChange{
		{Path: "locked/new.txt", Operation: "add"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	tx.State = StateApplyingFS
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}

	lockedDir := filepath.Join(repoDir, "locked")
	if err := os.MkdirAll(lockedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lockedDir, "new.txt"), []byte("stuck"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(lockedDir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(lockedDir, 0o755) })

	if err := store.RollbackFS(tx, "must fail"); err == nil {
		t.Fatalf("expected RollbackFS to fail when removing added file fails")
	}
	if tx.State != StateApplyingFS {
		t.Fatalf("tx.State mutated to %s on failed rollback, want %s", tx.State, StateApplyingFS)
	}
	raw, err := os.ReadFile(store.txPath(tx.TxID))
	if err != nil {
		t.Fatal(err)
	}
	var persisted Transaction
	if err := json.Unmarshal(raw, &persisted); err != nil {
		t.Fatal(err)
	}
	if persisted.State != StateApplyingFS {
		t.Fatalf("persisted state = %s, want %s", persisted.State, StateApplyingFS)
	}
	if _, err := os.Stat(store.backupDir(tx.TxID)); err != nil {
		t.Fatalf("backupDir must be preserved when rollback fails: %v", err)
	}
}

func TestRollbackFS_FailsClosedOnDirtyDirSyncError(t *testing.T) {
	root := t.TempDir()
	walDir := filepath.Join(root, "wal")
	repoDir := filepath.Join(root, "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}

	store, err := NewStore(walDir)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := store.Begin("tx-sync-fail", "sess-1", repoDir, "root-1", "dig-1", []FileChange{
		{Path: "orphan.txt", Operation: "add"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	tx.State = StateApplyingFS
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "orphan.txt"), []byte("orphan"), 0o644); err != nil {
		t.Fatal(err)
	}

	canonRepo, err := canonicalizePath(repoDir)
	if err != nil {
		t.Fatal(err)
	}
	injectedErr := errors.New("injected rollback dir sync failure")
	store.syncDirFn = func(dir string) error {
		if filepath.Clean(dir) == canonRepo {
			return injectedErr
		}
		return syncDir(dir)
	}

	if err := store.RollbackFS(tx, "must fail"); !errors.Is(err, injectedErr) {
		t.Fatalf("RollbackFS err = %v, want %v", err, injectedErr)
	}
	if tx.State != StateApplyingFS {
		t.Fatalf("tx.State mutated to %s on sync failure, want %s", tx.State, StateApplyingFS)
	}
	raw, err := os.ReadFile(store.txPath(tx.TxID))
	if err != nil {
		t.Fatal(err)
	}
	var persisted Transaction
	if err := json.Unmarshal(raw, &persisted); err != nil {
		t.Fatal(err)
	}
	if persisted.State != StateApplyingFS {
		t.Fatalf("persisted state = %s, want %s", persisted.State, StateApplyingFS)
	}
	if _, err := os.Stat(store.backupDir(tx.TxID)); err != nil {
		t.Fatalf("backupDir must be preserved when rollback dir sync fails: %v", err)
	}
}

func TestRollbackFS_RestoresDeletedNestedOriginalAndSyncsAncestry(t *testing.T) {
	root := t.TempDir()
	walDir := filepath.Join(root, "wal")
	repoDir := filepath.Join(root, "repo")
	origFile := filepath.Join(repoDir, "d1", "d2", "orig.txt")
	if err := os.MkdirAll(filepath.Dir(origFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(origFile, []byte("deep-original-v1"), 0o644); err != nil {
		t.Fatal(err)
	}

	store, err := NewStore(walDir)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := store.Begin("tx-restore-nested", "sess-1", repoDir, "root-1", "dig-1", []FileChange{
		{Path: "d1/d2/orig.txt", Operation: "delete"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	tx.State = StateApplyingFS
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}

	// Simulate delete of the nested file and removal of its parent directories.
	if err := os.RemoveAll(filepath.Join(repoDir, "d1")); err != nil {
		t.Fatal(err)
	}

	canonRepo, err := canonicalizePath(repoDir)
	if err != nil {
		t.Fatal(err)
	}
	synced := make(map[string]bool)
	store.syncDirFn = func(dir string) error {
		synced[filepath.Clean(dir)] = true
		return syncDir(dir)
	}

	if err := store.RollbackFS(tx, "restore deleted nested file"); err != nil {
		t.Fatalf("RollbackFS failed: %v", err)
	}
	got, err := os.ReadFile(origFile)
	if err != nil || string(got) != "deep-original-v1" {
		t.Fatalf("restored file = %q (err=%v), want deep-original-v1", string(got), err)
	}
	for _, want := range []string{
		canonRepo,
		filepath.Join(canonRepo, "d1"),
		filepath.Join(canonRepo, "d1", "d2"),
	} {
		if !synced[want] {
			t.Fatalf("expected dir %q synced during nested restore; synced=%v", want, synced)
		}
	}
}
