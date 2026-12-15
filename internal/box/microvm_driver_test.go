package box

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hi-donzy/aionos/internal/hypervisor"
	"github.com/hi-donzy/aionos/internal/vsock"
)

type mockHypervisorDriver struct {
	handler func(cmd string, conn net.Conn)

	mu        sync.Mutex
	listeners []net.Listener
}

func (m *mockHypervisorDriver) Start(_ context.Context, cfg hypervisor.VMConfig) (*hypervisor.Instance, error) {
	ln, err := net.Listen("unix", cfg.VsockSocket)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.listeners = append(m.listeners, ln)
	m.mu.Unlock()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				line, err := r.ReadString('\n')
				if err != nil || !strings.HasPrefix(line, "CONNECT ") {
					return
				}
				_, _ = fmt.Fprintf(c, "OK 1073741824\n")
				cmdLine, err := r.ReadString('\n')
				if err != nil {
					return
				}
				m.handler(strings.TrimRight(cmdLine, "\r\n"), c)
			}(conn)
		}
	}()

	return &hypervisor.Instance{Config: cfg}, nil
}

func (m *mockHypervisorDriver) WaitReady(_ context.Context, _ *hypervisor.Instance, _ string, _ time.Duration) error {
	return nil
}

func (m *mockHypervisorDriver) PauseAndSnapshot(_ context.Context, _ *hypervisor.Instance, _ string) error {
	return nil
}

func (m *mockHypervisorDriver) Restore(_ context.Context, cfg hypervisor.VMConfig, _ string) (*hypervisor.Instance, error) {
	return &hypervisor.Instance{Config: cfg}, nil
}

func (m *mockHypervisorDriver) Stop(_ context.Context, _ *hypervisor.Instance) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, ln := range m.listeners {
		_ = ln.Close()
	}
	m.listeners = nil
	return nil
}

func TestMicroVMDriverExec_FlushesOutputOnVsockExitError(t *testing.T) {
	hv := &mockHypervisorDriver{
		handler: func(cmd string, conn net.Conn) {
			switch {
			case strings.Contains(cmd, "syntax-err"):
				// Simulate outer /bin/sh failing before printing __AIOS_VMBOX_RC sentinel.
				_, _ = conn.Write([]byte("sh: 1: Syntax error: end of file unexpected\n\n__BOLE_VSOCK_EXIT__=2\n"))
			case strings.Contains(cmd, "sigkill-cmd"):
				_, _ = conn.Write([]byte("partial stdout before oom\n\n__BOLE_VSOCK_EXIT__=137\n"))
			case strings.Contains(cmd, "wrapped-rc7"):
				_, _ = conn.Write([]byte("test failed\n\n__AIOS_VMBOX_RC=7\n\n__BOLE_VSOCK_EXIT__=0\n"))
			default:
				_, _ = conn.Write([]byte("hello microvm\n\n__AIOS_VMBOX_RC=0\n\n__BOLE_VSOCK_EXIT__=0\n"))
			}
		},
	}

	drv := NewMicroVMDriver(hv, "vmlinux", "rootfs.img")
	spec := Spec{ID: "vm-exit-flush", WorkDir: t.TempDir()}
	defer func() { _ = drv.Destroy(context.Background(), spec.ID) }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	t.Run("flushes-output-on-outer-shell-syntax-error", func(t *testing.T) {
		var out bytes.Buffer
		err := drv.Exec(ctx, spec, "syntax-err", &out)
		var exitErr *vsock.ExitError
		if !errors.As(err, &exitErr) || exitErr.Code != 2 {
			t.Fatalf("err = %v, want wrapped *vsock.ExitError{Code: 2}", err)
		}
		want := "sh: 1: Syntax error: end of file unexpected\n"
		if out.String() != want {
			t.Fatalf("captured output = %q, want %q", out.String(), want)
		}
	})

	t.Run("flushes-output-on-sigkill-137", func(t *testing.T) {
		var out bytes.Buffer
		err := drv.Exec(ctx, spec, "sigkill-cmd", &out)
		var exitErr *vsock.ExitError
		if !errors.As(err, &exitErr) || exitErr.Code != 137 {
			t.Fatalf("err = %v, want wrapped *vsock.ExitError{Code: 137}", err)
		}
		want := "partial stdout before oom\n"
		if out.String() != want {
			t.Fatalf("captured output = %q, want %q", out.String(), want)
		}
	})

	t.Run("handles-nil-out-safely-on-exit-error", func(t *testing.T) {
		err := drv.Exec(ctx, spec, "syntax-err", nil)
		var exitErr *vsock.ExitError
		if !errors.As(err, &exitErr) || exitErr.Code != 2 {
			t.Fatalf("err = %v, want wrapped *vsock.ExitError{Code: 2}", err)
		}
	})

	t.Run("normal-wrapped-exit-0-and-nonzero", func(t *testing.T) {
		var okOut bytes.Buffer
		if err := drv.Exec(ctx, spec, "echo ok", &okOut); err != nil {
			t.Fatalf("expected nil err, got %v", err)
		}
		if okOut.String() != "hello microvm\n\n" {
			t.Fatalf("okOut = %q, want %q", okOut.String(), "hello microvm\n\n")
		}

		var rc7Out bytes.Buffer
		err := drv.Exec(ctx, spec, "wrapped-rc7", &rc7Out)
		if err == nil || !strings.Contains(err.Error(), "status 7") {
			t.Fatalf("err = %v, want status 7", err)
		}
		if rc7Out.String() != "test failed\n\n" {
			t.Fatalf("rc7Out = %q, want %q", rc7Out.String(), "test failed\n\n")
		}
	})
}
