package vsock

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	exitTrailerPrefix = "\n__BOLE_VSOCK_EXIT__="
	maxExitTrailerLen = len(exitTrailerPrefix) + 16 + 1
)

// ExitError reports a non-zero exit status returned by a guest command over AF_VSOCK.
type ExitError struct {
	Code int
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("vsock guest command exited with status %d", e.Code)
}

// Client dials a guest AF_VSOCK port exposed by Cloud Hypervisor or Firecracker
// via a host Unix domain socket using the standard "CONNECT <port>\n" handshake.
type Client struct {
	SocketPath string
}

// DialGuest connects to the specified guest vsock port and returns a raw bidirectional stream.
// Retries briefly if the guest vsockd daemon is still finishing its listen() call right after boot.
func (c *Client) DialGuest(ctx context.Context, port int) (net.Conn, *bufio.Reader, error) {
	var lastErr error
	for attempt := 0; attempt < 15; attempt++ {
		conn, reader, err := c.dialOnce(ctx, port)
		if err == nil {
			return conn, reader, nil
		}
		lastErr = err
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-time.After(40 * time.Millisecond):
		}
	}
	return nil, nil, lastErr
}

func (c *Client) dialOnce(ctx context.Context, port int) (net.Conn, *bufio.Reader, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", c.SocketPath)
	if err != nil {
		return nil, nil, fmt.Errorf("dial vsock unix socket %s: %w", c.SocketPath, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stopHandshake := make(chan struct{})
	defer close(stopHandshake)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-stopHandshake:
		}
	}()

	if _, err := fmt.Fprintf(conn, "CONNECT %d\n", port); err != nil {
		conn.Close()
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, fmt.Errorf("send vsock CONNECT handshake: %w", err)
	}

	reader := bufio.NewReader(conn)
	ack, err := reader.ReadString('\n')
	if err != nil {
		conn.Close()
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, fmt.Errorf("read vsock handshake ack: %w", err)
	}
	if !strings.HasPrefix(ack, "OK ") {
		conn.Close()
		return nil, nil, fmt.Errorf("unexpected vsock handshake response: %q", strings.TrimSpace(ack))
	}
	return conn, reader, nil
}

// Exec runs a single non-interactive command via guest vsockd (port 5000) and streams output to out.
// Honors ctx cancellation/deadlines so an in-flight VSOCK read aborts promptly on wall-clock quota expiry.
func (c *Client) Exec(ctx context.Context, port int, command string, out io.Writer) error {
	conn, reader, err := c.DialGuest(ctx, port)
	if err != nil {
		return err
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-stopWatch:
		}
	}()

	if _, err := io.WriteString(conn, command+"\n"); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("write command: %w", err)
	}
	if uc, ok := conn.(*net.UnixConn); ok {
		_ = uc.CloseWrite()
	}

	if out == nil {
		out = io.Discard
	}
	exitCode, hasExitCode, err := copyStrippingExitTrailer(out, reader)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	if hasExitCode && exitCode != 0 {
		return &ExitError{Code: exitCode}
	}
	return nil
}

func copyStrippingExitTrailer(out io.Writer, r io.Reader) (int, bool, error) {
	buf := make([]byte, 4096)
	tail := make([]byte, 0, maxExitTrailerLen+len(buf))

	for {
		n, rErr := r.Read(buf)
		if n > 0 {
			tail = append(tail, buf[:n]...)
			if len(tail) > maxExitTrailerLen {
				flushLen := len(tail) - maxExitTrailerLen
				if _, wErr := out.Write(tail[:flushLen]); wErr != nil {
					return 0, false, wErr
				}
				copy(tail, tail[flushLen:])
				tail = tail[:maxExitTrailerLen]
			}
		}
		if rErr == io.EOF {
			trimmed, code, found := parseExitTrailer(tail)
			if len(trimmed) > 0 {
				if _, wErr := out.Write(trimmed); wErr != nil {
					return 0, false, wErr
				}
			}
			return code, found, nil
		}
		if rErr != nil {
			if len(tail) > 0 {
				_, _ = out.Write(tail)
			}
			return 0, false, rErr
		}
	}
}

func parseExitTrailer(tail []byte) ([]byte, int, bool) {
	if len(tail) == 0 || tail[len(tail)-1] != '\n' {
		return tail, 0, false
	}
	withoutNL := tail[:len(tail)-1]
	idx := bytes.LastIndex(withoutNL, []byte(exitTrailerPrefix))
	if idx < 0 {
		return tail, 0, false
	}
	codeBytes := withoutNL[idx+len(exitTrailerPrefix):]
	if len(codeBytes) == 0 {
		return tail, 0, false
	}
	for _, b := range codeBytes {
		if b < '0' || b > '9' {
			return tail, 0, false
		}
	}
	code, err := strconv.Atoi(string(codeBytes))
	if err != nil {
		return tail, 0, false
	}
	return tail[:idx], code, true
}

// ExecInteractive attaches stdin/stdout to a guest POSIX PTY session (port 5001).
func (c *Client) ExecInteractive(ctx context.Context, port int, command string, in io.Reader, out io.Writer) error {
	conn, reader, err := c.DialGuest(ctx, port)
	if err != nil {
		return err
	}
	defer conn.Close()

	if _, err := io.WriteString(conn, command+"\n"); err != nil {
		return fmt.Errorf("write pty command: %w", err)
	}

	// Copy stdin -> guest PTY in background; returns automatically when guest exits and conn closes.
	go func() {
		_, _ = io.Copy(conn, in)
		if uc, ok := conn.(*net.UnixConn); ok {
			_ = uc.CloseWrite()
		}
	}()

	_, err = io.Copy(out, reader)
	return err
}
