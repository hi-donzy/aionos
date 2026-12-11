package wal

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hi-donzy/aionos/internal/kernel"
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

	changes := []kernel.FileChange{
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
	actions := []kernel.StagedAction{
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
