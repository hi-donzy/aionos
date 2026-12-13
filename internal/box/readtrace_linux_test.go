//go:build linux

package box

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
)

func setupReadTraceWorkspace(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "tmp"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "a.txt"), []byte("alpha\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "b.txt"), []byte("beta\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tmp", "ignore.txt"), []byte("noise\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestReadTrace_FileReadNoDirPollution(t *testing.T) {
	workDir := setupReadTraceWorkspace(t)
	inst := NewInstance(
		Spec{ID: "rt-file", WorkDir: workDir, Quota: DefaultQuota()},
		&ContainerDriver{AllowHostFS: true, TrackReads: true},
	)

	if _, err := inst.Step(context.Background(), "cat sub/a.txt > out.txt && cat tmp/ignore.txt > /dev/null", 10, 1); err != nil {
		t.Fatalf("Step failed: %v", err)
	}

	reads, known := inst.ReadFootprint()
	if !known {
		t.Fatalf("expected known=true, got false")
	}
	if !slices.Contains(reads, "sub/a.txt") {
		t.Fatalf("expected sub/a.txt in ReadFootprint, got %v", reads)
	}
	for _, forbidden := range []string{".", "sub/", "sub/b.txt", "tmp/ignore.txt"} {
		if slices.Contains(reads, forbidden) {
			t.Fatalf("did not expect %q in ReadFootprint, got %v", forbidden, reads)
		}
	}
}

func TestReadTrace_DirectoryListingRecorded(t *testing.T) {
	workDir := setupReadTraceWorkspace(t)
	inst := NewInstance(
		Spec{ID: "rt-dir", WorkDir: workDir, Quota: DefaultQuota()},
		&ContainerDriver{AllowHostFS: true, TrackReads: true},
	)

	if _, err := inst.Step(context.Background(), "ls sub > out.txt", 10, 1); err != nil {
		t.Fatalf("Step ls sub failed: %v", err)
	}
	reads, known := inst.ReadFootprint()
	if !known {
		t.Fatalf("expected known=true, got false")
	}
	if !slices.Contains(reads, "sub/") {
		t.Fatalf("expected sub/ in ReadFootprint after ls sub, got %v", reads)
	}
	if slices.Contains(reads, ".") {
		t.Fatalf("did not expect workspace root '.' after ls sub, got %v", reads)
	}

	if _, err := inst.Step(context.Background(), "ls . > out_root.txt", 10, 1); err != nil {
		t.Fatalf("Step ls . failed: %v", err)
	}
	reads, known = inst.ReadFootprint()
	if !known {
		t.Fatalf("expected known=true after ls ., got false")
	}
	if !slices.Contains(reads, ".") || !slices.Contains(reads, "sub/") {
		t.Fatalf("expected both '.' and 'sub/' in unioned ReadFootprint, got %v", reads)
	}
}

func TestReadTrace_MultiStepUnionAndDynamicSubdir(t *testing.T) {
	workDir := setupReadTraceWorkspace(t)
	inst := NewInstance(
		Spec{ID: "rt-multi", WorkDir: workDir, Quota: DefaultQuota()},
		&ContainerDriver{AllowHostFS: true, TrackReads: true},
	)

	if _, err := inst.Step(context.Background(), "cat sub/a.txt > /dev/null", 10, 1); err != nil {
		t.Fatalf("step 1 failed: %v", err)
	}
	if _, err := inst.Step(context.Background(), "mkdir dyn && mkdir dyn/nested && echo hi > dyn/nested/x.txt && cat dyn/nested/x.txt > /dev/null", 10, 1); err != nil {
		t.Fatalf("step 2 failed: %v", err)
	}
	if _, err := inst.Step(context.Background(), "cat sub/b.txt > /dev/null", 10, 1); err != nil {
		t.Fatalf("step 3 failed: %v", err)
	}

	reads, known := inst.ReadFootprint()
	if !known {
		t.Fatalf("expected known=true across multi-step union, got false")
	}
	for _, want := range []string{"sub/a.txt", "sub/b.txt", "dyn/nested/x.txt"} {
		if !slices.Contains(reads, want) {
			t.Fatalf("expected %q in multi-step ReadFootprint, got %v", want, reads)
		}
	}
	for _, forbidden := range []string{".", "sub/", "dyn/", "dyn/nested/"} {
		if slices.Contains(reads, forbidden) {
			t.Fatalf("unexpected directory marker %q in ReadFootprint (no dir listing ran): %v", forbidden, reads)
		}
	}
}

func TestReadTrace_PoisoningAndOverflowAreIrreversible(t *testing.T) {
	workDir := setupReadTraceWorkspace(t)

	// 1. Direct IN_Q_OVERFLOW event poisons the tracker immediately.
	tr := &workspaceReadTracker{
		wdToRel: map[int32]string{1: ""},
		relToWD: map[string]int32{"": 1},
		reads:   map[string]struct{}{"sub/a.txt": {}},
		known:   true,
	}
	tr.handleEvent(-1, syscall.IN_Q_OVERFLOW, "", "", nil)
	if tr.known {
		t.Fatalf("expected IN_Q_OVERFLOW to poison tracker known=false")
	}
	if paths, ok := tr.Stop(); ok || paths != nil {
		t.Fatalf("expected poisoned tracker Stop() -> (nil, false), got (%v, %v)", paths, ok)
	}

	// 2. Instance poisoning persists across subsequent clean steps.
	inst := NewInstance(
		Spec{ID: "rt-poison", WorkDir: workDir, Quota: DefaultQuota()},
		&ContainerDriver{AllowHostFS: true, TrackReads: true},
	)
	if _, err := inst.Step(context.Background(), "cat sub/a.txt > /dev/null", 10, 1); err != nil {
		t.Fatalf("initial step failed: %v", err)
	}
	if _, known := inst.ReadFootprint(); !known {
		t.Fatalf("expected known=true before poisoning")
	}

	inst.PoisonReadFootprint()
	if reads, known := inst.ReadFootprint(); known || reads != nil {
		t.Fatalf("expected (nil, false) after PoisonReadFootprint, got (%v, %v)", reads, known)
	}

	if _, err := inst.Step(context.Background(), "cat sub/b.txt > /dev/null", 10, 1); err != nil {
		t.Fatalf("post-poison step failed: %v", err)
	}
	if reads, known := inst.ReadFootprint(); known || reads != nil {
		t.Fatalf("expected poisoning to remain irreversible after clean step, got (%v, %v)", reads, known)
	}
}

func TestReadTrace_UnisolatedHostFSDefaultsToUnknown(t *testing.T) {
	workDir := setupReadTraceWorkspace(t)
	inst := NewInstance(
		Spec{ID: "rt-untracked", WorkDir: workDir, Quota: DefaultQuota()},
		&ContainerDriver{AllowHostFS: true}, // TrackReads: false
	)

	if _, err := inst.Step(context.Background(), "cat sub/a.txt > out.txt", 10, 1); err != nil {
		t.Fatalf("Step failed: %v", err)
	}
	reads, known := inst.ReadFootprint()
	if known || reads != nil {
		t.Fatalf("expected unisolated AllowHostFS without TrackReads to report (nil, false), got (%v, %v)", reads, known)
	}
}

func TestReadTrace_PivotRootContainerTracksAutomatically(t *testing.T) {
	homeDir, _ := os.UserHomeDir()
	rootFS := os.Getenv("BOLE_CONTAINER_ROOTFS")
	if rootFS == "" {
		for _, candidate := range []string{
			"/usr/share/aionos/container-rootfs",
			filepath.Join(homeDir, "aionos-images", "container-rootfs"),
		} {
			if _, err := os.Stat(filepath.Join(candidate, "bin", "sh")); err == nil {
				rootFS = candidate
				break
			}
		}
	}
	if rootFS == "" {
		t.Skip("skipping pivot_root read-trace test: container-rootfs not present")
	}

	workDir := setupReadTraceWorkspace(t)
	// Note: TrackReads is NOT set; isolated pivot_root mode MUST track automatically.
	drv := &ContainerDriver{RootFSPath: rootFS, MemoryBytes: 128 << 20, MaxPIDs: 32}
	inst := NewInstance(Spec{ID: "rt-pivot", WorkDir: workDir, Quota: DefaultQuota()}, drv)

	if _, err := inst.Step(context.Background(), "cat /workspace/sub/a.txt > /workspace/out.txt", 10, 1); err != nil {
		t.Fatalf("pivot_root Step failed: %v", err)
	}
	reads, known := inst.ReadFootprint()
	if !known {
		t.Fatalf("expected pivot_root ContainerDriver to report known=true automatically")
	}
	if !slices.Contains(reads, "sub/a.txt") {
		t.Fatalf("expected sub/a.txt in pivot_root ReadFootprint, got %v", reads)
	}
	for _, forbidden := range []string{".", "sub/", "sub/b.txt"} {
		if slices.Contains(reads, forbidden) {
			t.Fatalf("did not expect %q in pivot_root ReadFootprint, got %v", forbidden, reads)
		}
	}
}
