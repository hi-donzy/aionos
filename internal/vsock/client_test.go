package vsock

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func startMockVsockServer(t *testing.T, handler func(cmd string, conn net.Conn)) string {
	t.Helper()
	sockPath := filepath.Join(t.TempDir(), "mock.vsock")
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
				handshake, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if !strings.HasPrefix(handshake, "CONNECT ") {
					_, _ = fmt.Fprintf(c, "ERR bad handshake\n")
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

func TestClientExec_ExitStatusAndTrailerStripping(t *testing.T) {
	sockPath := startMockVsockServer(t, func(cmd string, conn net.Conn) {
		switch cmd {
		case "ok-nl":
			_, _ = conn.Write([]byte("hello world\n\n__BOLE_VSOCK_EXIT__=0\n"))
		case "ok-nonl":
			_, _ = conn.Write([]byte("no-newline\n__BOLE_VSOCK_EXIT__=0\n"))
		case "ok-empty":
			_, _ = conn.Write([]byte("\n__BOLE_VSOCK_EXIT__=0\n"))
		case "exit-42":
			_, _ = conn.Write([]byte("failing step output\n\n__BOLE_VSOCK_EXIT__=42\n"))
		case "sigkill-137":
			_, _ = conn.Write([]byte("killed\n\n__BOLE_VSOCK_EXIT__=137\n"))
		case "chunked-trailer":
			payload := strings.Repeat("A", 8192) + "tail-data\n\n__BOLE_VSOCK_EXIT__=7\n"
			// Split the final 48 bytes into 1-byte writes to exercise chunk boundaries across the trailer.
			splitAt := len(payload) - 48
			_, _ = conn.Write([]byte(payload[:splitAt]))
			for i := splitAt; i < len(payload); i++ {
				_, _ = conn.Write([]byte{payload[i]})
				time.Sleep(time.Millisecond)
			}
		case "legacy-no-trailer":
			_, _ = conn.Write([]byte("legacy guest output\nline 2\n"))
		case "embedded-fake-trailer":
			_, _ = conn.Write([]byte("before\n__BOLE_VSOCK_EXIT__=99\nafter\n\n__BOLE_VSOCK_EXIT__=0\n"))
		case "microvm-wrapper":
			_, _ = conn.Write([]byte("cmd output\n\n__AIOS_VMBOX_RC=7\n\n__BOLE_VSOCK_EXIT__=0\n"))
		}
	})

	client := &Client{SocketPath: sockPath}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	t.Run("exit-0-with-newline", func(t *testing.T) {
		var out bytes.Buffer
		if err := client.Exec(ctx, 5000, "ok-nl", &out); err != nil {
			t.Fatalf("expected nil error for exit 0, got %v", err)
		}
		if out.String() != "hello world\n" {
			t.Fatalf("out = %q, want %q", out.String(), "hello world\n")
		}
		if strings.Contains(out.String(), "__BOLE_VSOCK_EXIT__") {
			t.Fatalf("trailer leaked into output: %q", out.String())
		}
	})

	t.Run("exit-0-without-trailing-newline", func(t *testing.T) {
		var out bytes.Buffer
		if err := client.Exec(ctx, 5000, "ok-nonl", &out); err != nil {
			t.Fatalf("expected nil error, got %v", err)
		}
		if out.String() != "no-newline" {
			t.Fatalf("out = %q, want %q", out.String(), "no-newline")
		}
	})

	t.Run("exit-0-empty-output", func(t *testing.T) {
		var out bytes.Buffer
		if err := client.Exec(ctx, 5000, "ok-empty", &out); err != nil {
			t.Fatalf("expected nil error, got %v", err)
		}
		if out.Len() != 0 {
			t.Fatalf("out = %q, want empty", out.String())
		}
	})

	t.Run("exit-42", func(t *testing.T) {
		var out bytes.Buffer
		err := client.Exec(ctx, 5000, "exit-42", &out)
		var exitErr *ExitError
		if !errors.As(err, &exitErr) || exitErr.Code != 42 {
			t.Fatalf("err = %v, want *ExitError{Code: 42}", err)
		}
		if out.String() != "failing step output\n" {
			t.Fatalf("out = %q, want %q", out.String(), "failing step output\n")
		}
	})

	t.Run("exit-137-sigkill", func(t *testing.T) {
		var out bytes.Buffer
		err := client.Exec(ctx, 5000, "sigkill-137", &out)
		var exitErr *ExitError
		if !errors.As(err, &exitErr) || exitErr.Code != 137 {
			t.Fatalf("err = %v, want *ExitError{Code: 137}", err)
		}
		if out.String() != "killed\n" {
			t.Fatalf("out = %q, want %q", out.String(), "killed\n")
		}
	})

	t.Run("trailer-split-across-chunks", func(t *testing.T) {
		var out bytes.Buffer
		err := client.Exec(ctx, 5000, "chunked-trailer", &out)
		var exitErr *ExitError
		if !errors.As(err, &exitErr) || exitErr.Code != 7 {
			t.Fatalf("err = %v, want *ExitError{Code: 7}", err)
		}
		want := strings.Repeat("A", 8192) + "tail-data\n"
		if out.String() != want {
			t.Fatalf("chunked out len=%d (suffix=%q), want len=%d", out.Len(), out.String()[max(0, out.Len()-32):], len(want))
		}
	})

	t.Run("legacy-output-without-trailer", func(t *testing.T) {
		var out bytes.Buffer
		if err := client.Exec(ctx, 5000, "legacy-no-trailer", &out); err != nil {
			t.Fatalf("legacy guest output should succeed, got %v", err)
		}
		if out.String() != "legacy guest output\nline 2\n" {
			t.Fatalf("out = %q, want %q", out.String(), "legacy guest output\nline 2\n")
		}
	})

	t.Run("embedded-fake-trailer-preserved-real-trailer-stripped", func(t *testing.T) {
		var out bytes.Buffer
		if err := client.Exec(ctx, 5000, "embedded-fake-trailer", &out); err != nil {
			t.Fatalf("expected nil error for real exit 0, got %v", err)
		}
		want := "before\n__BOLE_VSOCK_EXIT__=99\nafter\n"
		if out.String() != want {
			t.Fatalf("out = %q, want %q", out.String(), want)
		}
	})

	t.Run("microvm-wrapper-sentinel-preserved", func(t *testing.T) {
		var out bytes.Buffer
		if err := client.Exec(ctx, 5000, "microvm-wrapper", &out); err != nil {
			t.Fatalf("expected nil error for wrapper exit 0, got %v", err)
		}
		want := "cmd output\n\n__AIOS_VMBOX_RC=7\n"
		if out.String() != want {
			t.Fatalf("out = %q, want %q", out.String(), want)
		}
	})
}
