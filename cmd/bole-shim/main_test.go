package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func startMockShimVsock(t *testing.T, handler func(cmd string, conn net.Conn)) string {
	t.Helper()
	sockPath := filepath.Join(t.TempDir(), "ch.vsock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix %s: %v", sockPath, err)
	}
	t.Cleanup(func() { _ = ln.Close() })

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
				handler(strings.TrimRight(cmdLine, "\r\n"), c)
			}(conn)
		}
	}()
	return sockPath
}

func TestExecShimCommand_PreservesOutputAndCodeOnVsockExitError(t *testing.T) {
	sockPath := startMockShimVsock(t, func(cmd string, conn net.Conn) {
		switch {
		case strings.Contains(cmd, "syntax-err"):
			_, _ = conn.Write([]byte("sh: 1: Syntax error: unexpected EOF\n\n__BOLE_VSOCK_EXIT__=2\n"))
		case strings.Contains(cmd, "sigkill-cmd"):
			_, _ = conn.Write([]byte("killed mid-run\n\n__BOLE_VSOCK_EXIT__=137\n"))
		case strings.Contains(cmd, "wrapped-rc5"):
			_, _ = conn.Write([]byte("unit test failed\n\n__AIOS_SHIM_RC=5\n\n__BOLE_VSOCK_EXIT__=0\n"))
		default:
			_, _ = conn.Write([]byte("shim ok\n\n__AIOS_SHIM_RC=0\n\n__BOLE_VSOCK_EXIT__=0\n"))
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	t.Run("vsock-exit-error-returns-output-and-code-without-http-500-error", func(t *testing.T) {
		body, code, err := execShimCommand(ctx, sockPath, "syntax-err", nil)
		if err != nil {
			t.Fatalf("expected nil transport error on *vsock.ExitError, got %v", err)
		}
		if code != 2 {
			t.Fatalf("exitCode = %d, want 2", code)
		}
		want := "sh: 1: Syntax error: unexpected EOF\n"
		if body != want {
			t.Fatalf("body = %q, want %q", body, want)
		}
	})

	t.Run("vsock-sigkill-137-preserves-output-and-code", func(t *testing.T) {
		body, code, err := execShimCommand(ctx, sockPath, "sigkill-cmd", nil)
		if err != nil {
			t.Fatalf("expected nil transport error on SIGKILL ExitError, got %v", err)
		}
		if code != 137 || body != "killed mid-run\n" {
			t.Fatalf("got (body=%q, code=%d), want (\"killed mid-run\\n\", 137)", body, code)
		}
	})

	t.Run("normal-wrapped-commands", func(t *testing.T) {
		body, code, err := execShimCommand(ctx, sockPath, "echo ok", nil)
		if err != nil || code != 0 || body != "shim ok\n\n" {
			t.Fatalf("got (body=%q, code=%d, err=%v)", body, code, err)
		}

		body, code, err = execShimCommand(ctx, sockPath, "wrapped-rc5", nil)
		if err != nil || code != 5 || body != "unit test failed\n\n" {
			t.Fatalf("got (body=%q, code=%d, err=%v)", body, code, err)
		}
	})

	t.Run("transport-failure-returns-error", func(t *testing.T) {
		shortCtx, shortCancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer shortCancel()
		if _, _, err := execShimCommand(shortCtx, filepath.Join(t.TempDir(), "missing.sock"), "echo hi", nil); err == nil {
			t.Fatal("expected error for missing vsock socket")
		}
	})
}
