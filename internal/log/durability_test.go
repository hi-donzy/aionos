package log

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf8"
)

type failCloseFile struct {
	*os.File
	closeErr error
}

func (f *failCloseFile) Close() error {
	_ = f.File.Close()
	return f.closeErr
}

func TestAppend_PostSyncCloseErrorPreservesDurableEntry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	lg, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}

	origOpen := lg.openAppend
	injected := true
	lg.openAppend = func(p string) (appendFile, error) {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, err
		}
		if injected {
			injected = false
			return &failCloseFile{File: f, closeErr: errors.New("injected close EIO")}, nil
		}
		return f, nil
	}

	e1, err := lg.Append(Entry{
		Kind:      KindCommitted,
		TaskID:    "goal-1",
		TxID:      "tx-1",
		Revision:  "r1",
		BaseState: "abc123",
		Status:    "COMMITTED",
		Summary:   "durable commit despite close error",
	})
	if err != nil {
		t.Fatalf("expected Append to succeed after Write+Sync despite Close error, got: %v", err)
	}
	if e1.Seq != 1 {
		t.Fatalf("expected seq 1, got %d", e1.Seq)
	}
	if lg.Len() != 1 {
		t.Fatalf("expected in-memory len 1, got %d", lg.Len())
	}

	// Restore normal open and append a second entry to verify hash chain continuity.
	lg.openAppend = origOpen
	e2, err := lg.RecordFact("goal-1", "abc123", "follow-up fact", "prov-1", 0)
	if err != nil {
		t.Fatalf("follow-up Append failed: %v", err)
	}
	if e2.Seq != 2 || e2.PrevHash != e1.EntryHash {
		t.Fatalf("broken chain after close error: e2.Seq=%d e2.PrevHash=%s want %s", e2.Seq, e2.PrevHash, e1.EntryHash)
	}
	if err := lg.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("Open replay failed: %v", err)
	}
	defer reopened.Close()
	if reopened.Len() != 2 {
		t.Fatalf("expected 2 replayed entries, got %d", reopened.Len())
	}
}

func TestAppend_NonUTF8SummaryReplaysCleanly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	lg, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}

	rawSummary := string([]byte{'o', 'u', 't', '=', 0xff, 0xfe, 0x80, '-', 'o', 'k', 0xc3, 0x28})
	e1, err := lg.Append(Entry{
		Kind:    KindWAL,
		TaskID:  "goal-" + string([]byte{0xff}),
		Status:  "CRON_verified",
		Summary: rawSummary,
		Obligations: []CommittedObligation{
			{
				ActionID: "act-1",
				Target:   "host-" + string([]byte{0xfe}),
			},
		},
	})
	if err != nil {
		t.Fatalf("Append with non-UTF-8 bytes failed: %v", err)
	}
	if !utf8.ValidString(e1.Summary) {
		t.Fatalf("expected normalized valid UTF-8 summary, got %q", e1.Summary)
	}
	if err := lg.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("Open replay failed for non-UTF-8 entry: %v", err)
	}
	defer reopened.Close()
	entries := reopened.List()
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	if entries[0].EntryHash != e1.EntryHash {
		t.Fatalf("hash mismatch on replay: got %s want %s", entries[0].EntryHash, e1.EntryHash)
	}
}

type partialWriteFile struct {
	*os.File
	limit int
	err   error
}

func (f *partialWriteFile) Write(p []byte) (int, error) {
	n := f.limit
	if n > len(p) {
		n = len(p)
	}
	written, _ := f.File.Write(p[:n])
	return written, f.err
}

type failSyncFile struct {
	*os.File
	syncErr error
}

func (f *failSyncFile) Sync() error {
	return f.syncErr
}

func TestOpen_DurablyCreatesEmptyLedgerAndSyncsNestedAncestry(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "a", "b", "log", "ledger.jsonl")

	var synced []string
	lg, err := openWithSync(path, func(dir string) error {
		synced = append(synced, filepath.Clean(dir))
		return syncDir(dir)
	})
	if err != nil {
		t.Fatalf("openWithSync failed: %v", err)
	}
	defer lg.Close()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("expected empty ledger file created immediately on disk: %v", err)
	}
	if info.Size() != 0 {
		t.Fatalf("expected initial ledger size 0, got %d", info.Size())
	}

	syncedSet := make(map[string]bool, len(synced))
	for _, d := range synced {
		syncedSet[d] = true
	}
	for _, want := range []string{
		filepath.Clean(root),
		filepath.Clean(filepath.Join(root, "a")),
		filepath.Clean(filepath.Join(root, "a", "b")),
		filepath.Clean(filepath.Join(root, "a", "b", "log")),
	} {
		if !syncedSet[want] {
			t.Fatalf("expected dir %q synced on initial Open; synced=%v", want, synced)
		}
	}
	if len(synced) == 0 || synced[len(synced)-1] != filepath.Clean(filepath.Join(root, "a", "b", "log")) {
		t.Fatalf("expected final sync on ledger parent dir after file creation; synced=%v", synced)
	}

	// Inject syncDir failure on initial ledger creation: must fail closed and release lock.
	failPath := filepath.Join(t.TempDir(), "nested", "ledger.jsonl")
	failDir := filepath.Clean(filepath.Dir(failPath))
	injectedErr := errors.New("injected initial dir fsync error")
	if _, err := openWithSync(failPath, func(dir string) error {
		if filepath.Clean(dir) == failDir {
			if _, statErr := os.Stat(failPath); statErr == nil {
				return injectedErr
			}
		}
		return syncDir(dir)
	}); !errors.Is(err, injectedErr) {
		t.Fatalf("openWithSync on initial creation dir sync failure = %v, want %v", err, injectedErr)
	}

	// Lock must have been released on error so a clean Open succeeds.
	cleanLg, err := Open(failPath)
	if err != nil {
		t.Fatalf("subsequent Open after failed initial sync failed: %v", err)
	}
	if err := cleanLg.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestAppend_PartialWriteFencesUntilReconciledOrReopened(t *testing.T) {
	t.Run("reconcile_in_process", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "ledger.jsonl")
		lg, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		e1, err := lg.RecordFact("t1", "b1", "clean entry 1", "p1", 0)
		if err != nil {
			t.Fatal(err)
		}

		origOpen := lg.openAppend
		openCalls := 0
		writeErr := errors.New("injected EIO partial write")
		lg.openAppend = func(p string) (appendFile, error) {
			openCalls++
			f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
			if err != nil {
				return nil, err
			}
			return &partialWriteFile{File: f, limit: 16, err: writeErr}, nil
		}

		if _, err := lg.RecordFact("t1", "b1", "torn entry", "p2", 0); !errors.Is(err, writeErr) {
			t.Fatalf("partial write Append err = %v, want %v", err, writeErr)
		}
		if lg.Len() != 1 {
			t.Fatalf("Len() after failed partial write = %d, want 1", lg.Len())
		}
		afterPartialBytes, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}

		// Subsequent Append MUST fail closed immediately with ErrLedgerAppendFenced without opening/writing.
		if _, err := lg.RecordFact("t1", "b1", "must be fenced", "p3", 0); !errors.Is(err, ErrLedgerAppendFenced) {
			t.Fatalf("fenced Append err = %v, want %v", err, ErrLedgerAppendFenced)
		}
		if openCalls != 1 {
			t.Fatalf("expected fenced Append not to call openAppend; openCalls=%d", openCalls)
		}
		stillPartialBytes, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(afterPartialBytes, stillPartialBytes) {
			t.Fatalf("fenced Append modified ledger on disk")
		}

		// Reconcile truncates back to validBytes and clears fence.
		lg.openAppend = origOpen
		if err := lg.Reconcile(); err != nil {
			t.Fatalf("Reconcile failed: %v", err)
		}
		e2, err := lg.RecordFact("t1", "b2", "clean entry 2", "p2", 0)
		if err != nil {
			t.Fatalf("post-reconcile Append failed: %v", err)
		}
		if e2.Seq != 2 || e2.PrevHash != e1.EntryHash {
			t.Fatalf("post-reconcile chain mismatch: seq=%d prev=%s want %s", e2.Seq, e2.PrevHash, e1.EntryHash)
		}
		if err := lg.Close(); err != nil {
			t.Fatal(err)
		}

		reopened, err := Open(path)
		if err != nil {
			t.Fatalf("Open replay after Reconcile failed: %v", err)
		}
		defer reopened.Close()
		if reopened.Len() != 2 {
			t.Fatalf("reopened Len() = %d, want 2", reopened.Len())
		}
	})

	t.Run("close_and_reopen_recovery", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "ledger.jsonl")
		lg, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := lg.RecordFact("t1", "b1", "clean entry 1", "p1", 0); err != nil {
			t.Fatal(err)
		}
		writeErr := errors.New("injected EIO partial write")
		lg.openAppend = func(p string) (appendFile, error) {
			f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
			if err != nil {
				return nil, err
			}
			return &partialWriteFile{File: f, limit: 12, err: writeErr}, nil
		}
		if _, err := lg.RecordFact("t1", "b1", "torn entry", "p2", 0); !errors.Is(err, writeErr) {
			t.Fatalf("partial write Append err = %v, want %v", err, writeErr)
		}
		if _, err := lg.RecordFact("t1", "b1", "fenced entry", "p3", 0); !errors.Is(err, ErrLedgerAppendFenced) {
			t.Fatalf("fenced Append err = %v, want %v", err, ErrLedgerAppendFenced)
		}
		if err := lg.Close(); err != nil {
			t.Fatal(err)
		}

		reopened, err := Open(path)
		if err != nil {
			t.Fatalf("Open recovery after partial write failed: %v", err)
		}
		defer reopened.Close()
		if reopened.Len() != 1 {
			t.Fatalf("reopened Len() = %d, want 1", reopened.Len())
		}
		e2, err := reopened.RecordFact("t1", "b2", "clean after reopen", "p2", 0)
		if err != nil || e2.Seq != 2 {
			t.Fatalf("Append after reopen failed: seq=%d err=%v", e2.Seq, err)
		}
	})
}

func TestAppend_SyncFailureFencesUntilReconciled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	lg, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	e1, err := lg.RecordFact("t1", "b1", "clean entry 1", "p1", 0)
	if err != nil {
		t.Fatal(err)
	}

	origOpen := lg.openAppend
	syncErr := errors.New("injected fsync EIO")
	lg.openAppend = func(p string) (appendFile, error) {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, err
		}
		return &failSyncFile{File: f, syncErr: syncErr}, nil
	}

	if _, err := lg.RecordFact("t1", "b1", "unacked entry", "p2", 0); !errors.Is(err, syncErr) {
		t.Fatalf("Sync failure Append err = %v, want %v", err, syncErr)
	}
	if lg.Len() != 1 {
		t.Fatalf("Len() after Sync failure = %d, want 1", lg.Len())
	}
	if _, err := lg.RecordFact("t1", "b1", "must be fenced", "p3", 0); !errors.Is(err, ErrLedgerAppendFenced) {
		t.Fatalf("fenced Append after Sync failure err = %v, want %v", err, ErrLedgerAppendFenced)
	}

	lg.openAppend = origOpen
	if err := lg.Reconcile(); err != nil {
		t.Fatalf("Reconcile after Sync failure failed: %v", err)
	}
	e2, err := lg.RecordFact("t1", "b2", "clean entry 2", "p2", 0)
	if err != nil {
		t.Fatalf("post-reconcile Append failed: %v", err)
	}
	if e2.Seq != 2 || e2.PrevHash != e1.EntryHash {
		t.Fatalf("broken hash chain after Sync failure reconcile: seq=%d prev=%s want %s", e2.Seq, e2.PrevHash, e1.EntryHash)
	}
	if err := lg.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("Open replay after Sync failure reconcile failed: %v", err)
	}
	defer reopened.Close()
	if reopened.Len() != 2 {
		t.Fatalf("reopened Len() = %d, want 2", reopened.Len())
	}
}

func TestOpen_TrailingNewlineRepairTracksValidBytesForReconcile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	lg, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	e1, err := lg.RecordFact("t1", "b1", "entry without trailing nl", "p1", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := lg.Close(); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		t.Fatalf("expected trailing newline in initial ledger")
	}
	// Strip the trailing newline to trigger Open's needsTrailingNL repair path.
	if err := os.WriteFile(path, raw[:len(raw)-1], 0o600); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("Open with missing trailing newline failed: %v", err)
	}
	if reopened.validBytes != int64(len(raw)) {
		t.Fatalf("validBytes after newline repair = %d, want %d", reopened.validBytes, len(raw))
	}

	origOpen := reopened.openAppend
	writeErr := errors.New("injected partial write after nl repair")
	reopened.openAppend = func(p string) (appendFile, error) {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, err
		}
		return &partialWriteFile{File: f, limit: 10, err: writeErr}, nil
	}
	if _, err := reopened.RecordFact("t1", "b2", "torn after nl repair", "p2", 0); !errors.Is(err, writeErr) {
		t.Fatalf("partial write err = %v, want %v", err, writeErr)
	}

	reopened.openAppend = origOpen
	if err := reopened.Reconcile(); err != nil {
		t.Fatalf("Reconcile after newline repair failed: %v", err)
	}

	afterReconcile, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(afterReconcile, raw) {
		t.Fatalf("Reconcile chopped repaired trailing newline: got %q, want %q", string(afterReconcile), string(raw))
	}

	e2, err := reopened.RecordFact("t1", "b2", "clean after nl repair reconcile", "p2", 0)
	if err != nil {
		t.Fatalf("Append after nl repair reconcile failed: %v", err)
	}
	if e2.Seq != 2 || e2.PrevHash != e1.EntryHash {
		t.Fatalf("chain mismatch: seq=%d prev=%s want %s", e2.Seq, e2.PrevHash, e1.EntryHash)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}

	finalLg, err := Open(path)
	if err != nil {
		t.Fatalf("final Open replay failed: %v", err)
	}
	defer finalLg.Close()
	if finalLg.Len() != 2 {
		t.Fatalf("final Len() = %d, want 2", finalLg.Len())
	}
}

func TestOpen_RetryAfterFailedInitialDirSyncStillSyncsDir(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "ledger.jsonl")
	dir := filepath.Clean(filepath.Dir(path))
	injectedErr := errors.New("injected initial dir fsync error")

	// Call 1: creates 0-byte ledger.jsonl, then fails on post-create syncFn(dir).
	if _, err := openWithSync(path, func(d string) error {
		if filepath.Clean(d) == dir {
			if _, statErr := os.Stat(path); statErr == nil {
				return injectedErr
			}
		}
		return syncDir(d)
	}); !errors.Is(err, injectedErr) {
		t.Fatalf("Call 1 openWithSync err = %v, want %v", err, injectedErr)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("expected 0-byte ledger.jsonl on disk after Call 1: %v", err)
	}
	if info.Size() != 0 {
		t.Fatalf("ledger size after Call 1 = %d, want 0", info.Size())
	}

	// Call 2: existing-file path MUST fail closed if syncFn(dir) still fails, releasing the lock.
	retryErr := errors.New("injected retry dir fsync error")
	if _, err := openWithSync(path, func(d string) error {
		if filepath.Clean(d) == dir {
			return retryErr
		}
		return syncDir(d)
	}); !errors.Is(err, retryErr) {
		t.Fatalf("Call 2 failing openWithSync err = %v, want %v", err, retryErr)
	}

	// Call 3: existing-file path MUST invoke syncFn(dir) before returning Open.
	syncedDir := false
	lg, err := openWithSync(path, func(d string) error {
		if filepath.Clean(d) == dir {
			syncedDir = true
		}
		return syncDir(d)
	})
	if err != nil {
		t.Fatalf("Call 3 openWithSync failed: %v", err)
	}
	defer lg.Close()
	if !syncedDir {
		t.Fatalf("expected retry openWithSync on existing ledger to sync dir %q", dir)
	}
}

func TestOpen_RetryAfterMkdirIntermediateSyncFailureSyncsAncestry(t *testing.T) {
	for _, tc := range []struct {
		name       string
		failSuffix string
	}{
		{name: "intermediate_a", failSuffix: "a"},
		{name: "parent_root", failSuffix: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Clean(t.TempDir())
			path := filepath.Join(root, "a", "b", "ledger.jsonl")
			leafDir := filepath.Dir(path)
			failTarget := root
			if tc.failSuffix != "" {
				failTarget = filepath.Join(root, tc.failSuffix)
			}

			injectedErr := errors.New("injected mkdir intermediate sync failure")
			// Call 1: creates root/a/b and fails syncing failTarget.
			if _, err := openWithSync(path, func(dir string) error {
				if filepath.Clean(dir) == failTarget {
					return injectedErr
				}
				return syncDir(dir)
			}); !errors.Is(err, injectedErr) {
				t.Fatalf("Call 1 openWithSync err = %v, want %v", err, injectedErr)
			}
			if _, err := os.Stat(leafDir); err != nil {
				t.Fatalf("expected leafDir %q created during Call 1: %v", leafDir, err)
			}

			// Call 2: root/a/b already exists; openWithSync MUST still sync root/a/b, root/a, and root.
			synced := make(map[string]bool)
			lg, err := openWithSync(path, func(dir string) error {
				synced[filepath.Clean(dir)] = true
				return syncDir(dir)
			})
			if err != nil {
				t.Fatalf("Call 2 openWithSync failed: %v", err)
			}
			defer lg.Close()

			for _, want := range []string{
				leafDir,
				filepath.Join(root, "a"),
				root,
			} {
				if !synced[want] {
					t.Fatalf("Call 2 openWithSync did not sync %q; synced=%v", want, synced)
				}
			}
		})
	}
}

func TestOpen_ExistingFileSyncsLedgerFileAndFailsClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	lg, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lg.RecordFact("t1", "b1", "durable entry 1", "p1", 0); err != nil {
		t.Fatal(err)
	}

	// Simulate an Append that writes a complete line into OS page cache and fails Sync().
	appendSyncErr := errors.New("injected append fsync failure")
	lg.openAppend = func(p string) (appendFile, error) {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, err
		}
		return &failSyncFile{File: f, syncErr: appendSyncErr}, nil
	}
	if _, err := lg.RecordFact("t1", "b2", "page-cache entry 2", "p2", 0); !errors.Is(err, appendSyncErr) {
		t.Fatalf("Append with failing Sync err = %v, want %v", err, appendSyncErr)
	}
	if err := lg.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopening MUST fail closed if syncing the existing ledger file fails, and MUST release lock.
	reopenSyncErr := errors.New("injected existing-file fsync failure")
	if _, err := openWithSyncFuncs(path, nil, func(f *os.File) error {
		return reopenSyncErr
	}); !errors.Is(err, reopenSyncErr) {
		t.Fatalf("openWithSyncFuncs on failing file sync = %v, want %v", err, reopenSyncErr)
	}

	// Clean reopen MUST call Sync() on the existing ledger file itself before returning *Ledger.
	var syncedFiles []string
	reopened, err := openWithSyncFuncs(path, nil, func(f *os.File) error {
		syncedFiles = append(syncedFiles, filepath.Clean(f.Name()))
		return f.Sync()
	})
	if err != nil {
		t.Fatalf("clean reopen openWithSyncFuncs failed: %v", err)
	}
	defer reopened.Close()

	wantPath := filepath.Clean(path)
	found := false
	for _, p := range syncedFiles {
		if p == wantPath {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected existing ledger file %q to be fsynced on Open; syncedFiles=%v", wantPath, syncedFiles)
	}
	if reopened.Len() != 2 {
		t.Fatalf("reopened Len() = %d, want 2", reopened.Len())
	}
}
