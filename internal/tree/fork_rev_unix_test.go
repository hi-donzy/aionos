//go:build unix

package tree

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestExtractDiff_RejectsNonRegularFilesWithoutBlocking(t *testing.T) {
	baseDir := t.TempDir()
	workRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(baseDir, "app.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := New(baseDir, workRoot)
	if err != nil {
		t.Fatal(err)
	}
	b, err := st.Fork("nonreg-branch", "dev")
	if err != nil {
		t.Fatal(err)
	}

	assertExtractUnsafe := func(label string) {
		t.Helper()
		errCh := make(chan error, 1)
		go func() {
			_, _, err := st.ExtractDiff("nonreg-branch")
			errCh <- err
		}()
		select {
		case err := <-errCh:
			if !errors.Is(err, ErrUnsafeDiffPath) {
				t.Fatalf("%s: ExtractDiff err = %v, want ErrUnsafeDiffPath", label, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: ExtractDiff blocked/hung instead of rejecting non-regular file", label)
		}
	}

	// 1. Named pipe (mkfifo) must fail closed immediately without blocking.
	fifoPath := filepath.Join(b.WorkDir, "pipe")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	assertExtractUnsafe("mkfifo")
	if err := os.Remove(fifoPath); err != nil {
		t.Fatal(err)
	}

	// 2. AF_UNIX socket must fail closed immediately with ErrUnsafeDiffPath.
	sockDir, err := os.MkdirTemp("/tmp", "aios-sock-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)
	sockPath := filepath.Join(sockDir, "s.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("unix listen: %v", err)
	}
	defer ln.Close()
	// Move socket into branch workDir (handles long t.TempDir paths safely).
	branchSock := filepath.Join(b.WorkDir, "s.sock")
	if err := os.Rename(sockPath, branchSock); err != nil {
		t.Fatalf("rename unix socket: %v", err)
	}
	assertExtractUnsafe("unix-socket")
}
