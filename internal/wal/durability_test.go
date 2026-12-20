package wal

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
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

func TestRollbackFS_FileToDirTransitionWithLeftoverTempFile(t *testing.T) {
	root := t.TempDir()
	walDir := filepath.Join(root, "wal")
	repoDir := filepath.Join(root, "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	origA := filepath.Join(repoDir, "a")
	if err := os.WriteFile(origA, []byte("original-file-a"), 0o644); err != nil {
		t.Fatal(err)
	}

	store, err := NewStore(walDir)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := store.Begin("tx-file-to-dir", "sess-1", repoDir, "root-1", "dig-1", []FileChange{
		{Path: "a", Operation: "delete"},
		{Path: "a/sub/b", Operation: "add"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	tx.State = StateApplyingFS
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}

	// Simulate an interrupted file-to-directory apply leaving a stray temp file inside a/sub.
	if err := os.Remove(origA); err != nil {
		t.Fatal(err)
	}
	subDir := filepath.Join(repoDir, "a", "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "b"), []byte("new-b"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "c.aios-tmp"), []byte("leftover-tmp"), 0o644); err != nil {
		t.Fatal(err)
	}

	canonRepo, err := canonicalizePath(repoDir)
	if err != nil {
		t.Fatal(err)
	}
	canonSub := filepath.Join(canonRepo, "a", "sub")
	synced := make(map[string]bool)
	store.syncDirFn = func(dir string) error {
		synced[filepath.Clean(dir)] = true
		return syncDir(dir)
	}

	if err := store.RollbackFS(tx, "file-to-dir crash recovery"); err != nil {
		t.Fatalf("RollbackFS failed: %v", err)
	}
	if tx.State != StateRolledBack {
		t.Fatalf("tx.State = %s, want %s", tx.State, StateRolledBack)
	}
	info, err := os.Lstat(origA)
	if err != nil {
		t.Fatalf("stat restored file a: %v", err)
	}
	if info.IsDir() {
		t.Fatalf("expected %s restored as regular file, got directory", origA)
	}
	got, err := os.ReadFile(origA)
	if err != nil || string(got) != "original-file-a" {
		t.Fatalf("restored a = %q (err=%v), want original-file-a", string(got), err)
	}
	if synced[canonSub] {
		t.Fatalf("removed subtree dir %q must be purged from dirtyDirs before sync", canonSub)
	}
	if !synced[canonRepo] {
		t.Fatalf("expected repoDir %q synced during rollback; synced=%v", canonRepo, synced)
	}
}

func TestRollbackFS_PrunesPartialAncestors(t *testing.T) {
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
	tx, err := store.Begin("tx-partial-ancestor", "sess-1", repoDir, "root-1", "dig-1", []FileChange{
		{Path: "x/y/new.txt", Operation: "add"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	tx.State = StateApplyingFS
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}

	// Only intermediate ancestor x/ was created before crash (x/y and x/y/new.txt never existed).
	xDir := filepath.Join(repoDir, "x")
	if err := os.Mkdir(xDir, 0o755); err != nil {
		t.Fatal(err)
	}

	canonRepo, err := canonicalizePath(repoDir)
	if err != nil {
		t.Fatal(err)
	}
	syncedRepo := false
	store.syncDirFn = func(dir string) error {
		if filepath.Clean(dir) == canonRepo {
			syncedRepo = true
		}
		return syncDir(dir)
	}

	if err := store.RollbackFS(tx, "partial ancestor crash"); err != nil {
		t.Fatalf("RollbackFS failed: %v", err)
	}
	if _, err := os.Stat(xDir); !os.IsNotExist(err) {
		t.Fatalf("expected partial ancestor %s pruned, stat err=%v", xDir, err)
	}
	if !syncedRepo {
		t.Fatalf("expected repoDir %q synced after pruning partial ancestor", canonRepo)
	}
	if tx.State != StateRolledBack {
		t.Fatalf("tx.State = %s, want %s", tx.State, StateRolledBack)
	}
}

func TestRollbackFS_RetryAfterFailedSyncDirStillSyncsSurvivingParent(t *testing.T) {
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
	tx, err := store.Begin("tx-retry-sync", "sess-1", repoDir, "root-1", "dig-1", []FileChange{
		{Path: "orphan.txt", Operation: "add"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	tx.State = StateApplyingFS
	if err := store.Save(tx); err != nil {
		t.Fatal(err)
	}
	orphan := filepath.Join(repoDir, "orphan.txt")
	if err := os.WriteFile(orphan, []byte("orphan"), 0o644); err != nil {
		t.Fatal(err)
	}

	canonRepo, err := canonicalizePath(repoDir)
	if err != nil {
		t.Fatal(err)
	}
	injectedErr := errors.New("injected first rollback syncDir failure")
	store.syncDirFn = func(dir string) error {
		if filepath.Clean(dir) == canonRepo {
			return injectedErr
		}
		return syncDir(dir)
	}

	// Call 1: unlinks orphan.txt, then fails on syncDir(repoDir).
	if err := store.RollbackFS(tx, "first attempt"); !errors.Is(err, injectedErr) {
		t.Fatalf("Call 1 RollbackFS err = %v, want %v", err, injectedErr)
	}
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatalf("expected orphan.txt unlinked during Call 1, stat err=%v", err)
	}
	if tx.State != StateApplyingFS {
		t.Fatalf("tx.State after Call 1 = %s, want %s", tx.State, StateApplyingFS)
	}

	// Call 2: orphan.txt is already absent on disk, yet repoDir MUST still be synced before StateRolledBack.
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

	if err := store.RollbackFS(tx, "retry attempt"); err != nil {
		t.Fatalf("Call 2 RollbackFS failed: %v", err)
	}
	if !syncedRepoBeforeRolledBack {
		t.Fatalf("expected Call 2 to sync repoDir %q before persisting StateRolledBack", canonRepo)
	}
	if tx.State != StateRolledBack {
		t.Fatalf("tx.State after Call 2 = %s, want %s", tx.State, StateRolledBack)
	}
}

func TestMkdirAllSynced_RacesWithPreExistingIntermediateDir(t *testing.T) {
	root := t.TempDir()
	for iter := 0; iter < 32; iter++ {
		iterRoot := filepath.Join(root, fmt.Sprintf("iter-%d", iter))
		if err := os.Mkdir(iterRoot, 0o755); err != nil {
			t.Fatal(err)
		}
		midDir := filepath.Join(iterRoot, "a")
		leafDir := filepath.Join(midDir, "b", "c")

		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)

		var racerErr error
		go func() {
			defer wg.Done()
			<-start
			if err := os.Mkdir(midDir, 0o755); err != nil && !os.IsExist(err) {
				racerErr = err
			}
		}()

		var synced []string
		var mkdirErr error
		go func() {
			defer wg.Done()
			<-start
			mkdirErr = mkdirAllSynced(leafDir, 0o755, func(dir string) error {
				synced = append(synced, filepath.Clean(dir))
				return syncDir(dir)
			})
		}()

		close(start)
		wg.Wait()

		if racerErr != nil {
			t.Fatalf("iter %d racer Mkdir failed: %v", iter, racerErr)
		}
		if mkdirErr != nil {
			t.Fatalf("iter %d mkdirAllSynced failed: %v", iter, mkdirErr)
		}

		// leafDir and its parent b were always missing, so mkdirAllSynced must always sync
		// every discovered missing segment leaf-to-root plus the existing parent (either a or iterRoot).
		wantFull := []string{
			filepath.Clean(leafDir),
			filepath.Clean(filepath.Join(midDir, "b")),
			filepath.Clean(midDir),
			filepath.Clean(iterRoot),
		}
		wantMidExisting := wantFull[:3]

		matchFull := len(synced) == len(wantFull)
		if matchFull {
			for i := range wantFull {
				if synced[i] != wantFull[i] {
					matchFull = false
					break
				}
			}
		}
		matchMid := len(synced) == len(wantMidExisting)
		if matchMid {
			for i := range wantMidExisting {
				if synced[i] != wantMidExisting[i] {
					matchMid = false
					break
				}
			}
		}
		if !matchFull && !matchMid {
			t.Fatalf("iter %d synced = %v, want %v or %v", iter, synced, wantFull, wantMidExisting)
		}
	}
}

func TestRollbackFS_RetryAfterPass2MkdirSyncFailureSyncsRestoredAncestry(t *testing.T) {
	for _, tc := range []struct {
		name       string
		failSuffix string
	}{
		{name: "intermediate_d1", failSuffix: "d1"},
		{name: "repo_root", failSuffix: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			walDir := filepath.Join(root, "wal")
			repoDir := filepath.Join(root, "repo")
			origFile := filepath.Join(repoDir, "d1", "d2", "orig.txt")
			if err := os.MkdirAll(filepath.Dir(origFile), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(origFile, []byte("deep-original-retry"), 0o644); err != nil {
				t.Fatal(err)
			}

			store, err := NewStore(walDir)
			if err != nil {
				t.Fatal(err)
			}
			tx, err := store.Begin("tx-pass2-retry-"+tc.name, "sess-1", repoDir, "root-1", "dig-1", []FileChange{
				{Path: "d1/d2/orig.txt", Operation: "delete"},
			}, nil)
			if err != nil {
				t.Fatal(err)
			}
			tx.State = StateApplyingFS
			if err := store.Save(tx); err != nil {
				t.Fatal(err)
			}
			if err := os.RemoveAll(filepath.Join(repoDir, "d1")); err != nil {
				t.Fatal(err)
			}

			canonRepo, err := canonicalizePath(repoDir)
			if err != nil {
				t.Fatal(err)
			}
			failTarget := canonRepo
			if tc.failSuffix != "" {
				failTarget = filepath.Join(canonRepo, tc.failSuffix)
			}
			injectedErr := errors.New("injected pass2 mkdir syncDir failure")
			store.syncDirFn = func(dir string) error {
				if filepath.Clean(dir) == failTarget {
					return injectedErr
				}
				return syncDir(dir)
			}

			// Call 1: Pass 2 mkdirAllSynced creates repo/d1/d2 and fails on syncDir(failTarget).
			if err := store.RollbackFS(tx, "pass2 attempt 1"); !errors.Is(err, injectedErr) {
				t.Fatalf("Call 1 RollbackFS err = %v, want %v", err, injectedErr)
			}
			if _, err := os.Stat(filepath.Join(repoDir, "d1", "d2")); err != nil {
				t.Fatalf("expected repo/d1/d2 created during Call 1: %v", err)
			}
			if tx.State != StateApplyingFS {
				t.Fatalf("tx.State after Call 1 = %s, want %s", tx.State, StateApplyingFS)
			}
			if _, err := os.Stat(store.backupDir(tx.TxID)); err != nil {
				t.Fatalf("expected backupDir preserved after Call 1 failure: %v", err)
			}

			// Call 2: repo/d1/d2 already exists; RollbackFS MUST still sync repo/d1/d2, repo/d1, and repo
			// before persisting StateRolledBack.
			txFile := store.txPath(tx.TxID)
			syncedBeforeRolledBack := make(map[string]bool)
			store.syncDirFn = func(dir string) error {
				clean := filepath.Clean(dir)
				raw, readErr := os.ReadFile(txFile)
				if readErr != nil {
					return readErr
				}
				var persisted Transaction
				if unmarshalErr := json.Unmarshal(raw, &persisted); unmarshalErr != nil {
					return unmarshalErr
				}
				if persisted.State != StateRolledBack {
					syncedBeforeRolledBack[clean] = true
				}
				return syncDir(dir)
			}

			if err := store.RollbackFS(tx, "pass2 attempt 2"); err != nil {
				t.Fatalf("Call 2 RollbackFS failed: %v", err)
			}
			for _, want := range []string{
				filepath.Join(canonRepo, "d1", "d2"),
				filepath.Join(canonRepo, "d1"),
				canonRepo,
			} {
				if !syncedBeforeRolledBack[want] {
					t.Fatalf("Call 2 did not sync %q before StateRolledBack; synced=%v", want, syncedBeforeRolledBack)
				}
			}
			got, err := os.ReadFile(origFile)
			if err != nil || string(got) != "deep-original-retry" {
				t.Fatalf("restored file = %q (err=%v), want deep-original-retry", string(got), err)
			}
			if tx.State != StateRolledBack {
				t.Fatalf("tx.State after Call 2 = %s, want %s", tx.State, StateRolledBack)
			}
		})
	}
}

func TestNewStore_RetryAfterIntermediateDirSyncFailureSyncsAncestry(t *testing.T) {
	for _, tc := range []struct {
		name       string
		failSuffix string
	}{
		{name: "intermediate_a", failSuffix: "a"},
		{name: "parent_root", failSuffix: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Clean(t.TempDir())
			walDir := filepath.Join(root, "a", "b", "wal")
			failTarget := root
			if tc.failSuffix != "" {
				failTarget = filepath.Join(root, tc.failSuffix)
			}

			injectedErr := errors.New("injected NewStore dir fsync failure")
			// Call 1: creates root/a/b/wal, then fails syncing failTarget.
			if _, err := newStoreWithSync(walDir, func(dir string) error {
				if filepath.Clean(dir) == failTarget {
					return injectedErr
				}
				return syncDir(dir)
			}); !errors.Is(err, injectedErr) {
				t.Fatalf("Call 1 newStoreWithSync err = %v, want %v", err, injectedErr)
			}
			if _, err := os.Stat(walDir); err != nil {
				t.Fatalf("expected walDir %q created during Call 1: %v", walDir, err)
			}

			// Call 2: directories already exist, so syncDirAncestry MUST still sync every
			// intermediate directory and parent before succeeding.
			synced := make(map[string]bool)
			store, err := newStoreWithSync(walDir, func(dir string) error {
				synced[filepath.Clean(dir)] = true
				return syncDir(dir)
			})
			if err != nil {
				t.Fatalf("Call 2 newStoreWithSync failed: %v", err)
			}
			if store == nil || store.Dir != walDir {
				t.Fatalf("unexpected store: %+v", store)
			}
			for _, want := range []string{
				walDir,
				filepath.Join(root, "a", "b"),
				filepath.Join(root, "a"),
				root,
			} {
				if !synced[want] {
					t.Fatalf("Call 2 newStoreWithSync did not sync %q; synced=%v", want, synced)
				}
			}
		})
	}
}
