package tree_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/hi-donzy/aionos/internal/tree"
)

func shaHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestFinalizeStagedRevision_WALFailureBlocksAdmissionsUntilReconciled(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0500 does not prevent writes as root")
	}
	tmp := t.TempDir()
	baseDir := filepath.Join(tmp, "base")
	workRoot := filepath.Join(tmp, "work")
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "a.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	st, err := tree.New(baseDir, workRoot)
	if err != nil {
		t.Fatal(err)
	}

	d1 := []byte("v2\n")
	staged1, err := st.StageRevision(st.CurrentRevision(), st.CurrentBase(), []tree.FileDiff{
		{Path: "a.txt", Op: "modify", SHA256: shaHex(d1), Data: d1},
	})
	if err != nil {
		t.Fatalf("StageRevision M1 failed: %v", err)
	}

	walDir := filepath.Join(workRoot, "commit-wal")
	if err := os.Chmod(walDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(walDir, 0o755) })

	if err := st.FinalizeStagedRevision(staged1); !errors.Is(err, tree.ErrWALFinalizationBlocked) {
		t.Fatalf("expected ErrWALFinalizationBlocked when WAL save fails, got %v", err)
	}

	// Restore directory permissions; M2 must STILL be blocked until explicit reconciliation succeeds.
	if err := os.Chmod(walDir, 0o755); err != nil {
		t.Fatal(err)
	}
	d2 := []byte("v3\n")
	if _, err := st.StageRevision(st.CurrentRevision(), st.CurrentBase(), []tree.FileDiff{
		{Path: "a.txt", Op: "modify", SHA256: shaHex(d2), Data: d2},
	}); !errors.Is(err, tree.ErrWALFinalizationBlocked) {
		t.Fatalf("expected M2 admission blocked with ErrWALFinalizationBlocked, got %v", err)
	}

	// Crash-recovery path: because M2 was blocked, disk still matches M1.NewRoot and startup recovery succeeds.
	recoveredStore, err := tree.NewWithCommittedWAL(baseDir, workRoot, map[string]bool{staged1.WalTxID: true})
	if err != nil {
		t.Fatalf("startup WAL roll-forward recovery failed: %v", err)
	}
	if recoveredStore.CurrentBase() != staged1.NewHash {
		t.Fatalf("recovered base mismatch: got %s want %s", recoveredStore.CurrentBase(), staged1.NewHash)
	}

	// In-process reconciliation unblocks M2.
	if err := st.ReconcilePendingWAL(); err != nil {
		t.Fatalf("ReconcilePendingWAL failed: %v", err)
	}
	if _, _, err := st.CommitRevision(st.CurrentRevision(), st.CurrentBase(), []tree.FileDiff{
		{Path: "a.txt", Op: "modify", SHA256: shaHex(d2), Data: d2},
	}); err != nil {
		t.Fatalf("M2 CommitRevision after reconciliation failed: %v", err)
	}
}
