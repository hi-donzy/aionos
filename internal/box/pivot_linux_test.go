//go:build linux

package box

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestContainerDriver_PivotRootBlocksHostFSAndEnforcesWallTimeout(t *testing.T) {
	// 1. Default zero-config ContainerDriver MUST still fail closed (Axiom 3).
	var buf bytes.Buffer
	if err := (&ContainerDriver{}).Exec(context.Background(), Spec{ID: "fc", WorkDir: t.TempDir()}, "echo hi", &buf); !errors.Is(err, ErrUnisolatedFS) {
		t.Fatalf("expected ErrUnisolatedFS without RootFSPath, got %v", err)
	}

	homeDir, _ := os.UserHomeDir()
	rootFS := os.Getenv("BOLE_CONTAINER_ROOTFS")
	if rootFS == "" {
		for _, candidate := range []string{
			"/usr/share/aionos/container-rootfs",
			filepath.Join(homeDir, "agentvm-images", "container-rootfs"),
		} {
			if _, err := os.Stat(filepath.Join(candidate, "bin", "sh")); err == nil {
				rootFS = candidate
				break
			}
		}
	}
	if rootFS == "" {
		t.Skip("skipping pivot_root integration test: BOLE_CONTAINER_ROOTFS not present")
	}

	// 2. Place a host-only credential file outside the branch workspace.
	hostSecretDir := t.TempDir()
	hostSecretFile := filepath.Join(hostSecretDir, "secret.token")
	if err := os.WriteFile(hostSecretFile, []byte("REAL_HOST_SECRET_XYZ"), 0o600); err != nil {
		t.Fatal(err)
	}

	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workDir, "input.txt"), []byte("hello-bole"), 0o644); err != nil {
		t.Fatal(err)
	}

	drv := &ContainerDriver{RootFSPath: rootFS, MemoryBytes: 128 << 20, MaxPIDs: 32}
	cmd := fmt.Sprintf(`
		echo "IN=$(cat /workspace/input.txt)"
		echo "HOST_SEEN=$(test -e %s && echo LEAK || echo ZERO_LEAK)"
		echo "OLD_ROOT=$(test -e /.old_root && echo PRESENT || echo DETACHED)"
		echo "HOST_HOME=$(test -e %s && echo LEAK || echo ZERO_LEAK)"
		echo "HOSTNAME=$(hostname)"
		echo "PID=$$"
		echo "done-ctr" > /workspace/output.txt
	`, hostSecretFile, homeDir)

	t0 := time.Now()
	var out bytes.Buffer
	err := drv.Exec(context.Background(), Spec{ID: "ctr-iso", WorkDir: workDir}, cmd, &out)
	dur := time.Since(t0)
	if err != nil {
		t.Fatalf("pivot_root container Exec failed: %v\noutput:\n%s", err, out.String())
	}
	got := out.String()
	t.Logf("pivot_root container completed in %s:\n%s", dur, got)

	for _, want := range []string{
		"IN=hello-bole",
		"HOST_SEEN=ZERO_LEAK",
		"OLD_ROOT=DETACHED",
		"HOST_HOME=ZERO_LEAK",
		"HOSTNAME=bole-box",
		"PID=1",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected %q in container output, got:\n%s", want, got)
		}
	}
	if strings.Contains(got, "REAL_HOST_SECRET_XYZ") {
		t.Fatalf("CRITICAL: host secret leaked into container!")
	}
	written, err := os.ReadFile(filepath.Join(workDir, "output.txt"))
	if err != nil || strings.TrimSpace(string(written)) != "done-ctr" {
		t.Fatalf("expected /workspace/output.txt='done-ctr', got %q err=%v", string(written), err)
	}

	// 3. Wall-clock timeout MUST interrupt in-flight container sleep promptly.
	ctxTimeout, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	t1 := time.Now()
	var tOut bytes.Buffer
	err = drv.Exec(ctxTimeout, Spec{ID: "ctr-timeout", WorkDir: workDir}, "sleep 3", &tOut)
	elapsed := time.Since(t1)
	if err == nil {
		t.Fatalf("expected sleep 3 to abort on 150ms context deadline")
	}
	if elapsed > 1200*time.Millisecond {
		t.Fatalf("pivot_root container did not abort promptly on timeout (elapsed=%s)", elapsed)
	}
}
