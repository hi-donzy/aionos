package tree

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStore_ABARevisionGuardAndDraftOnlyAdvance(t *testing.T) {
	baseDir := t.TempDir()
	workRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(baseDir, "state.txt"), []byte("A\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	st, err := New(baseDir, workRoot)
	if err != nil {
		t.Fatal(err)
	}
	r0 := st.CurrentRevision()
	hA := st.CurrentBase()
	if r0 != "r0" || st.CurrentRevisionNum() != 0 {
		t.Fatalf("initial revision = (%q, %d), want (r0, 0)", r0, st.CurrentRevisionNum())
	}

	// Transition A -> B (r0 -> r1).
	r1, hB, err := st.CommitRevision(r0, hA, []FileDiff{
		{Path: "state.txt", Op: "modify", Data: []byte("B\n"), SHA256: "hb"},
	})
	if err != nil {
		t.Fatalf("CommitRevision r0->r1 failed: %v", err)
	}
	if r1 != "r1" || hB == hA {
		t.Fatalf("after A->B: rev=%q hash=%q (hA=%q)", r1, hB, hA)
	}

	// Transition B -> A (r1 -> r2): content hash returns to hA, but revision is r2 != r0.
	r2, hA2, err := st.CommitRevision(r1, hB, []FileDiff{
		{Path: "state.txt", Op: "modify", Data: []byte("A\n"), SHA256: "ha"},
	})
	if err != nil {
		t.Fatalf("CommitRevision r1->r2 failed: %v", err)
	}
	if r2 != "r2" || hA2 != hA {
		t.Fatalf("after B->A: rev=%q hash=%q, want (r2, %q)", r2, hA2, hA)
	}

	// Stale commit bound to (r0, hA) MUST be rejected despite hA matching current content digest!
	if _, _, err := st.CommitRevision(r0, hA, []FileDiff{
		{Path: "extra.txt", Op: "add", Data: []byte("stale\n"), SHA256: "s"},
	}); !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("ABA stale commit expected ErrRevisionConflict, got %v", err)
	}

	// Draft-only commit (0 file diffs) advances r2 -> r3 while preserving hA.
	r3, h3, err := st.CommitRevision(r2, hA, nil)
	if err != nil {
		t.Fatalf("Draft-only CommitRevision failed: %v", err)
	}
	if r3 != "r3" || h3 != hA || st.CurrentRevisionNum() != 3 {
		t.Fatalf("after empty-diff commit: rev=%q num=%d hash=%q", r3, st.CurrentRevisionNum(), h3)
	}

	// RestoreRevision advances monotonically and ignores stale lower numbers.
	st.RestoreRevision(10)
	if st.CurrentRevision() != "r10" {
		t.Fatalf("RestoreRevision(10) got %q", st.CurrentRevision())
	}
	st.RestoreRevision(4)
	if st.CurrentRevision() != "r10" {
		t.Fatalf("RestoreRevision(4) regressed revision to %q", st.CurrentRevision())
	}
}

func TestCheckOrthogonal_RejectsUnknownReadFootprint(t *testing.T) {
	base := "base-abc"
	p1 := PatchFootprint{
		Base:         base,
		ReadSet:      []string{},
		ReadSetKnown: true,
		FileDiffs:    []FileDiff{{Path: "a.txt", Op: "add", Data: []byte("1")}},
	}
	p2Unknown := PatchFootprint{
		Base:         base,
		ReadSetKnown: false,
		FileDiffs:    []FileDiff{{Path: "b.txt", Op: "add", Data: []byte("2")}},
	}

	if _, err := CheckOrthogonal(p1, p2Unknown); !errors.Is(err, ErrUnknownFootprint) {
		t.Fatalf("expected ErrUnknownFootprint when p2 ReadSetKnown=false, got %v", err)
	}
	if _, err := CheckOrthogonal(p2Unknown, p1); !errors.Is(err, ErrUnknownFootprint) {
		t.Fatalf("expected ErrUnknownFootprint when p1 ReadSetKnown=false, got %v", err)
	}

	p2Known := p2Unknown
	p2Known.ReadSetKnown = true
	p2Known.ReadSet = []string{}
	merged, err := CheckOrthogonal(p1, p2Known)
	if err != nil || len(merged) != 2 {
		t.Fatalf("expected disjoint known footprints to pass, got len=%d err=%v", len(merged), err)
	}
}

func TestCheckOrthogonal_DirectoryReadConflicts(t *testing.T) {
	base := "base-dir-check"

	// 1. Directory listing "sub/" conflicts with add/delete under "sub/".
	pListSub := PatchFootprint{
		Base:         base,
		ReadSet:      []string{"sub/"},
		ReadSetKnown: true,
		FileDiffs:    []FileDiff{{Path: "out1.txt", Op: "add", Data: []byte("1")}},
	}
	pAddSub := PatchFootprint{
		Base:         base,
		ReadSet:      []string{},
		ReadSetKnown: true,
		FileDiffs:    []FileDiff{{Path: "sub/new.txt", Op: "add", Data: []byte("n")}},
	}
	if _, err := CheckOrthogonal(pListSub, pAddSub); !errors.Is(err, ErrNonOrthogonal) || !strings.Contains(err.Error(), "directory-read conflict") {
		t.Fatalf("expected directory-read ErrNonOrthogonal for sub/ vs add sub/new.txt, got %v", err)
	}
	// Symmetric check (R2 vs p1.FileDiffs).
	if _, err := CheckOrthogonal(pAddSub, pListSub); !errors.Is(err, ErrNonOrthogonal) || !strings.Contains(err.Error(), "directory-read conflict") {
		t.Fatalf("expected symmetric directory-read ErrNonOrthogonal, got %v", err)
	}

	pDelSub := PatchFootprint{
		Base:         base,
		ReadSet:      []string{},
		ReadSetKnown: true,
		FileDiffs:    []FileDiff{{Path: "sub/old.txt", Op: "delete"}},
	}
	if _, err := CheckOrthogonal(pListSub, pDelSub); !errors.Is(err, ErrNonOrthogonal) {
		t.Fatalf("expected directory-read ErrNonOrthogonal for sub/ vs delete sub/old.txt, got %v", err)
	}

	// 2. Root listing "." conflicts with add/delete anywhere in workspace.
	pListRoot := PatchFootprint{
		Base:         base,
		ReadSet:      []string{"."},
		ReadSetKnown: true,
		FileDiffs:    []FileDiff{{Path: "out1.txt", Op: "add", Data: []byte("1")}},
	}
	if _, err := CheckOrthogonal(pListRoot, pAddSub); !errors.Is(err, ErrNonOrthogonal) {
		t.Fatalf("expected directory-read ErrNonOrthogonal for '.' vs add sub/new.txt, got %v", err)
	}

	// 3. Modify on an unread sibling under "sub/" does NOT alter directory membership of "sub/".
	pModSibling := PatchFootprint{
		Base:         base,
		ReadSet:      []string{"sub/other.txt"},
		ReadSetKnown: true,
		FileDiffs:    []FileDiff{{Path: "sub/other.txt", Op: "modify", Data: []byte("v2")}},
	}
	if merged, err := CheckOrthogonal(pListSub, pModSibling); err != nil || len(merged) != 2 {
		t.Fatalf("expected sub/ vs modify unread sibling to pass, got len=%d err=%v", len(merged), err)
	}

	// 4. Add in sibling prefix "sub2/" does NOT conflict with "sub/".
	pAddOtherDir := PatchFootprint{
		Base:         base,
		ReadSet:      []string{},
		ReadSetKnown: true,
		FileDiffs:    []FileDiff{{Path: "sub2/new.txt", Op: "add", Data: []byte("x")}},
	}
	if merged, err := CheckOrthogonal(pListSub, pAddOtherDir); err != nil || len(merged) != 2 {
		t.Fatalf("expected sub/ vs add sub2/new.txt to pass, got len=%d err=%v", len(merged), err)
	}
}

func TestNewWithCommittedWAL_RejectsCorruptedRollForwardPostImage(t *testing.T) {
	baseDir := t.TempDir()
	workRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(baseDir, "state.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	st, err := New(baseDir, workRoot)
	if err != nil {
		t.Fatal(err)
	}
	staged, err := st.StageRevision("r0", st.CurrentBase(), []FileDiff{
		{Path: "state.txt", Op: "modify", Data: []byte("v2\n"), SHA256: "h2"},
		{Path: "nested/added.txt", Op: "add", Data: []byte("added\n"), SHA256: "ha"},
	})
	if err != nil {
		t.Fatalf("StageRevision failed: %v", err)
	}

	// Corrupt/delete staged post-image bytes on disk before post-COMMITTED roll-forward recovery.
	if err := os.Remove(filepath.Join(baseDir, "nested", "added.txt")); err != nil {
		t.Fatal(err)
	}

	committed := map[string]bool{staged.WalTxID: true}
	if _, err := NewWithCommittedWAL(baseDir, workRoot, committed); err == nil || !strings.Contains(err.Error(), "NewRoot") {
		t.Fatalf("expected fail-closed NewRoot mismatch on corrupted roll-forward, got %v", err)
	}
	// Second restart MUST still fail closed (WAL must not be prematurely marked COMMITTED or backup deleted).
	if _, err := NewWithCommittedWAL(baseDir, workRoot, committed); err == nil || !strings.Contains(err.Error(), "NewRoot") {
		t.Fatalf("expected second restart to remain fail-closed, got %v", err)
	}
	backupDir := filepath.Join(workRoot, "commit-wal", staged.WalTxID+".backup")
	if _, err := os.Stat(backupDir); err != nil {
		t.Fatalf("expected backup dir preserved on failed roll-forward verify: %v", err)
	}

	// Restoring the exact post-image bytes allows clean roll-forward recovery.
	if err := os.WriteFile(filepath.Join(baseDir, "nested", "added.txt"), []byte("added\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	recovered, err := NewWithCommittedWAL(baseDir, workRoot, committed)
	if err != nil {
		t.Fatalf("roll-forward after restoring post-image failed: %v", err)
	}
	if recovered.CurrentBase() != staged.NewHash {
		t.Fatalf("recovered base = %s, want %s", recovered.CurrentBase(), staged.NewHash)
	}

	// Quiescent workspace edits while stopped (zero StatePrepared WALs) MUST still open cleanly.
	if err := os.WriteFile(filepath.Join(baseDir, "state.txt"), []byte("user-offline-edit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewWithCommittedWAL(baseDir, workRoot, committed); err != nil {
		t.Fatalf("quiescent offline user edit rejected unexpectedly: %v", err)
	}
}
