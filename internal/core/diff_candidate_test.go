package core

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/ring"
	"github.com/hi-donzy/aionos/internal/tree"
)

func setupDiffTestSpine(t *testing.T) (*Spine, *ring.Device, string) {
	t.Helper()
	tmp := t.TempDir()
	baseDir := filepath.Join(tmp, "repo")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(filepath.Join(baseDir, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "src", "main.go"), []byte("package main\n\nfunc main() {\n\tprintln(\"v1\")\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "old.txt"), []byte("remove-me-1\nremove-me-2\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	sp, err := New(Config{
		BaseDir:         baseDir,
		WorkDir:         workDir,
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sp.Close() })

	dev, err := ring.Generate("diff-test-ring")
	if err != nil {
		t.Fatal(err)
	}
	sp.EnrollRing(dev.Identity())
	return sp, dev, baseDir
}

func TestSpine_DiffCandidate_TamperDriftAndValidation(t *testing.T) {
	sp, dev, baseDir := setupDiffTestSpine(t)

	goal := ring.Goal{
		ID:           "g-diff-1",
		Objective:    "modify add delete",
		IssuedByRing: dev.RingID,
		Quota:        box.Quota{MaxSteps: 8, MaxTokens: 4000, MaxCostMicros: 4000, MaxWallTime: 30 * time.Second, MaxDiskBytes: 8 << 20},
		Rules:        judge.RuleSuite{ID: "r-diff", Command: "true"},
	}
	if err := sp.Bind(goal); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.ForkBox(goal.ID, "branch-1", "dev-alpine"); err != nil {
		t.Fatal(err)
	}
	cmd := "printf 'package main\n\nfunc main() {\n\tprintln(\"v2\")\n\tprintln(\"ok\")\n}\n' > src/main.go && printf 'added1\nadded2\n' > new.txt && rm -f old.txt"
	if _, err := sp.StepBox(context.Background(), "branch-1", cmd, 100, 10); err != nil {
		t.Fatal(err)
	}
	proof, scar, err := sp.VerifyBranch(context.Background(), "branch-1")
	if err != nil || scar != nil || proof == nil {
		t.Fatalf("VerifyBranch failed: proof=%v scar=%v err=%v", proof, scar, err)
	}

	// 1. Valid DiffCandidate succeeds with accurate counts and verified digests.
	vd, err := sp.DiffCandidate("branch-1", 0)
	if err != nil {
		t.Fatalf("DiffCandidate failed: %v", err)
	}
	if vd.BranchID != "branch-1" || vd.Revision != "r0" || vd.Base != proof.Base || vd.DiffDigest != proof.DiffDigest || vd.ProposalDigest != proof.ProposalDigest {
		t.Fatalf("unexpected verified diff metadata: %+v", vd)
	}
	if vd.TotalFiles != 3 || vd.TotalAdditions != 4 || vd.TotalDeletions != 3 || vd.Truncated {
		t.Fatalf("unexpected counts: total=%d +%d/-%d trunc=%v", vd.TotalFiles, vd.TotalAdditions, vd.TotalDeletions, vd.Truncated)
	}

	// 2. Invalid branch ID -> ErrInvalidBranchID
	if _, err := sp.DiffCandidate("../evil", 0); !errors.Is(err, tree.ErrInvalidBranchID) {
		t.Fatalf("invalid branch err = %v, want ErrInvalidBranchID", err)
	}

	// 3. Unknown branch -> ErrUnknownCandidate
	if _, err := sp.DiffCandidate("no-such-branch", 0); !errors.Is(err, ErrUnknownCandidate) {
		t.Fatalf("unknown branch err = %v, want ErrUnknownCandidate", err)
	}

	// 4. Tampered candidate FileDiff.Data -> ErrDiffDigestMismatch
	sp.mu.Lock()
	origCand := cloneCandidate(sp.candidates["branch-1"])
	tampered := cloneCandidate(origCand)
	for i := range tampered.Diffs {
		if tampered.Diffs[i].Op == "add" {
			tampered.Diffs[i].Data = []byte("tampered-payload\n")
		}
	}
	sp.candidates["branch-1"] = tampered
	sp.mu.Unlock()

	if _, err := sp.DiffCandidate("branch-1", 0); !errors.Is(err, ErrDiffDigestMismatch) {
		t.Fatalf("tampered cand.Diffs.Data err = %v, want ErrDiffDigestMismatch", err)
	}

	// 5. Tampered Proof.DiffDigest -> ErrDiffDigestMismatch
	sp.mu.Lock()
	tamperedDigest := cloneCandidate(origCand)
	tamperedDigest.Proof.DiffDigest = strings.Repeat("0", 64)
	sp.candidates["branch-1"] = tamperedDigest
	sp.mu.Unlock()

	if _, err := sp.DiffCandidate("branch-1", 0); !errors.Is(err, ErrDiffDigestMismatch) {
		t.Fatalf("tampered Proof.DiffDigest err = %v, want ErrDiffDigestMismatch", err)
	}

	// Restore valid candidate before testing out-of-band baseDir drift.
	sp.mu.Lock()
	sp.candidates["branch-1"] = origCand
	sp.mu.Unlock()

	// 6. Out-of-band edit to baseDir -> ErrBaseDriftConflict
	if err := os.WriteFile(filepath.Join(baseDir, "src", "main.go"), []byte("package main\n// out-of-band edit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.DiffCandidate("branch-1", 0); !errors.Is(err, tree.ErrBaseDriftConflict) {
		t.Fatalf("out-of-band baseDir edit err = %v, want ErrBaseDriftConflict", err)
	}
}

func TestSpine_DiffCandidate_ConcurrentWithCollapseAndDiscard(t *testing.T) {
	sp, dev, _ := setupDiffTestSpine(t)

	goal := ring.Goal{
		ID:           "g-race-diff",
		Objective:    "concurrent diff vs collapse/discard",
		IssuedByRing: dev.RingID,
		Quota:        box.Quota{MaxSteps: 16, MaxTokens: 8000, MaxCostMicros: 8000, MaxWallTime: 30 * time.Second, MaxDiskBytes: 8 << 20},
		Rules:        judge.RuleSuite{ID: "r-race", Command: "true"},
	}
	if err := sp.Bind(goal); err != nil {
		t.Fatal(err)
	}

	evolve := func(branchID, cmd string) *judge.Proof {
		t.Helper()
		if _, err := sp.ForkBox(goal.ID, branchID, "dev-alpine"); err != nil {
			t.Fatal(err)
		}
		if _, err := sp.StepBox(context.Background(), branchID, cmd, 50, 5); err != nil {
			t.Fatal(err)
		}
		p, sc, err := sp.VerifyBranch(context.Background(), branchID)
		if err != nil || sc != nil || p == nil {
			t.Fatalf("VerifyBranch(%s): p=%v sc=%v err=%v", branchID, p, sc, err)
		}
		return p
	}

	pCollapse := evolve("b-collapse", "printf 'v2\n' > src/main.go")
	_ = evolve("b-discard", "printf 'discard-me\n' > extra.txt")

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for _, bID := range []string{"b-collapse", "b-discard"} {
		branchID := bID
		for w := 0; w < 4; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					vd, err := sp.DiffCandidate(branchID, 0)
					if err == nil {
						if vd.BranchID != branchID || vd.DiffDigest == "" {
							t.Errorf("invalid diff snapshot for %s: %+v", branchID, vd)
						}
						continue
					}
					if !errors.Is(err, ErrUnknownCandidate) && !errors.Is(err, tree.ErrBaseDriftConflict) {
						t.Errorf("unexpected concurrent DiffCandidate(%s) err: %v", branchID, err)
					}
				}
			}()
		}
	}

	time.Sleep(15 * time.Millisecond)
	if err := sp.DiscardBranch("b-discard", "superseded"); err != nil {
		t.Fatalf("DiscardBranch failed: %v", err)
	}
	if _, err := sp.CollapseTx("tx-concurrent-diff", "b-collapse", dev.SignSeal(*pCollapse)); err != nil {
		t.Fatalf("CollapseTx failed: %v", err)
	}
	time.Sleep(15 * time.Millisecond)
	close(stop)
	wg.Wait()

	// After collapse and discard, both candidates must report ErrUnknownCandidate.
	if _, err := sp.DiffCandidate("b-collapse", 0); !errors.Is(err, ErrUnknownCandidate) {
		t.Fatalf("post-collapse DiffCandidate err = %v, want ErrUnknownCandidate", err)
	}
	if _, err := sp.DiffCandidate("b-discard", 0); !errors.Is(err, ErrUnknownCandidate) {
		t.Fatalf("post-discard DiffCandidate err = %v, want ErrUnknownCandidate", err)
	}
}
