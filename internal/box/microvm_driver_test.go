package box

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hi-donzy/aionos/internal/hypervisor"
	"github.com/hi-donzy/aionos/internal/proxy"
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

func TestMicroVMDriver_F31TelemetryTaintOutboxAndDestroyCleanup(t *testing.T) {
	hv := &mockHypervisorDriver{
		handler: func(_ string, conn net.Conn) {
			_, _ = conn.Write([]byte("ok\n\n__AIOS_VMBOX_RC=0\n\n__BOLE_VSOCK_EXIT__=0\n"))
		},
	}

	events := proxy.NewEventRing(64)
	approvals := proxy.NewApprovalBroker(5 * time.Second)
	drv := NewMicroVMDriver(hv, "vmlinux", "rootfs.img")
	drv.Policy = proxy.PolicyFile{
		AllowHosts:        []string{"api.example.com", "safe.internal"},
		TaintAllowedHosts: []string{"safe.internal"},
	}
	drv.Approvals = approvals
	drv.Events = events

	var taintLevel atomic.Int32
	spec := Spec{
		ID:      "vm-f31",
		WorkDir: t.TempDir(),
		TaintWatermark: func(string) int {
			return int(taintLevel.Load())
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var execOut bytes.Buffer
	if err := drv.Exec(ctx, spec, "echo boot", &execOut); err != nil {
		t.Fatalf("Exec boot: %v", err)
	}

	drv.mu.Lock()
	rb := drv.vms[spec.ID]
	drv.mu.Unlock()
	if rb == nil || rb.gw == nil {
		t.Fatalf("expected runningVMBox with attached proxy.Gateway")
	}
	sockPath := rb.cfg.VsockSocket + "_8080"
	unixClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
		Timeout: 5 * time.Second,
	}

	// 1. Stage a write through the MicroVM vsock gateway and verify Events + PendingProxyOutbox.
	resp, err := unixClient.Post("http://unix/https/api.example.com/v1/items", "application/json", strings.NewReader(`{"hello":"vm"}`))
	if err != nil {
		t.Fatalf("POST stage write: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("stage write status = %d, want 202", resp.StatusCode)
	}

	staged := drv.PendingProxyOutbox("")
	if len(staged) != 1 {
		t.Fatalf("PendingProxyOutbox len = %d, want 1", len(staged))
	}
	if staged[0].Driver != "microvm" || staged[0].BoxID != "vm-f31" || staged[0].TargetHost != "api.example.com" || staged[0].TargetPath != "/v1/items" {
		t.Fatalf("unexpected staged item: %+v", staged[0])
	}
	if other := drv.PendingProxyOutbox("other-vm"); other == nil || len(other) != 0 {
		t.Fatalf("PendingProxyOutbox(other-vm) = %#v, want non-nil empty slice", other)
	}

	// 2. Raise live taint and verify TaintAllowedHosts blocks api.example.com and emits TAINT_BLOCK to shared Events ring.
	taintLevel.Store(2)
	taintResp, err := unixClient.Get("http://unix/https/api.example.com/v1/items")
	if err != nil {
		t.Fatalf("GET tainted request: %v", err)
	}
	taintResp.Body.Close()
	if taintResp.StatusCode != http.StatusForbidden {
		t.Fatalf("tainted GET status = %d, want 403", taintResp.StatusCode)
	}

	evList, _, _ := events.Query(0, 64, "vm-f31")
	var sawHold, sawTaintBlock bool
	for _, ev := range evList {
		if ev.Decision == proxy.DecisionApprovalHold {
			sawHold = true
		}
		if ev.Decision == proxy.DecisionTaintBlock {
			sawTaintBlock = true
		}
	}
	if !sawHold || !sawTaintBlock {
		t.Fatalf("expected APPROVAL_HOLD and TAINT_BLOCK events in shared EventRing, got %+v", evList)
	}

	// 3. Cancel staged outbox item via CancelProxyOutbox.
	if !drv.CancelProxyOutbox(staged[0].ID) {
		t.Fatalf("CancelProxyOutbox(%s) = false, want true", staged[0].ID)
	}
	if got := drv.PendingProxyOutbox(""); len(got) != 0 {
		t.Fatalf("PendingProxyOutbox after cancel = %+v, want empty", got)
	}

	// 4. Untaint, stage another write, and hold an unallowlisted GET in ApprovalBroker, then Destroy VM.
	taintLevel.Store(0)
	resp2, err := unixClient.Post("http://unix/https/api.example.com/v1/items2", "application/json", strings.NewReader(`{"hello":"vm2"}`))
	if err != nil {
		t.Fatalf("POST stage write 2: %v", err)
	}
	resp2.Body.Close()

	holdDone := make(chan int, 1)
	go func() {
		r, reqErr := unixClient.Get("http://unix/https/unknown.example.org/hold")
		if reqErr != nil {
			holdDone <- -1
			return
		}
		r.Body.Close()
		holdDone <- r.StatusCode
	}()

	deadline := time.Now().Add(2 * time.Second)
	for len(approvals.Pending()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if len(approvals.Pending()) != 1 {
		t.Fatalf("expected 1 pending approval hold, got %d", len(approvals.Pending()))
	}

	if err := drv.Destroy(context.Background(), spec.ID); err != nil {
		t.Fatalf("Destroy: %v", err)
	}

	select {
	case code := <-holdDone:
		if code != http.StatusForbidden && code != -1 {
			t.Fatalf("blocked approval request returned HTTP %d, want 403 or closed", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("blocked approval request did not unblock on Destroy")
	}

	if len(approvals.Pending()) != 0 {
		t.Fatalf("pending approvals after Destroy = %d, want 0", len(approvals.Pending()))
	}
	if len(rb.gw.Pending(spec.ID)) != 0 {
		t.Fatalf("gw.Pending after Destroy = %d, want 0", len(rb.gw.Pending(spec.ID)))
	}
	if len(drv.PendingProxyOutbox("")) != 0 {
		t.Fatalf("PendingProxyOutbox after Destroy = %d, want 0", len(drv.PendingProxyOutbox("")))
	}
}

func TestMicroVMDriver_CrossRepoApprovalScopeIsolationAndFastDestroy(t *testing.T) {
	newHV := func() *mockHypervisorDriver {
		return &mockHypervisorDriver{
			handler: func(_ string, conn net.Conn) {
				_, _ = conn.Write([]byte("ok\n\n__AIOS_VMBOX_RC=0\n\n__BOLE_VSOCK_EXIT__=0\n"))
			},
		}
	}

	// Shared 60s ApprovalBroker across two distinct repo MicroVMDrivers using the same boxID="branch-a".
	approvals := proxy.NewApprovalBroker(60 * time.Second)
	drvA := NewMicroVMDriver(newHV(), "vmlinux", "rootfs.img")
	drvA.Approvals = approvals
	drvB := NewMicroVMDriver(newHV(), "vmlinux", "rootfs.img")
	drvB.Approvals = approvals

	specA := Spec{ID: "branch-a", WorkDir: t.TempDir()}
	specB := Spec{ID: "branch-a", WorkDir: t.TempDir()}
	defer func() {
		_ = drvA.Destroy(context.Background(), specA.ID)
		_ = drvB.Destroy(context.Background(), specB.ID)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var outA, outB bytes.Buffer
	if err := drvA.Exec(ctx, specA, "echo bootA", &outA); err != nil {
		t.Fatalf("drvA.Exec: %v", err)
	}
	if err := drvB.Exec(ctx, specB, "echo bootB", &outB); err != nil {
		t.Fatalf("drvB.Exec: %v", err)
	}

	drvA.mu.Lock()
	sockA := drvA.vms[specA.ID].cfg.VsockSocket + "_8080"
	drvA.mu.Unlock()
	drvB.mu.Lock()
	sockB := drvB.vms[specB.ID].cfg.VsockSocket + "_8080"
	drvB.mu.Unlock()

	newUnixClient := func(sockPath string) *http.Client {
		return &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "unix", sockPath)
				},
			},
			Timeout: 65 * time.Second,
		}
	}

	// Hold an extra raw open client Unix socket on Repo A to verify Destroy never stalls on open peer fds.
	rawConnA, err := net.Dial("unix", sockA)
	if err != nil {
		t.Fatalf("dial raw unix socket A: %v", err)
	}
	defer rawConnA.Close()

	holdA := make(chan int, 1)
	holdB := make(chan int, 1)
	go func() {
		r, reqErr := newUnixClient(sockA).Get("http://unix/https/repo-a.example.org/hold")
		if reqErr != nil {
			holdA <- -1
			return
		}
		r.Body.Close()
		holdA <- r.StatusCode
	}()
	go func() {
		r, reqErr := newUnixClient(sockB).Get("http://unix/https/repo-b.example.org/hold")
		if reqErr != nil {
			holdB <- -1
			return
		}
		r.Body.Close()
		holdB <- r.StatusCode
	}()

	deadline := time.Now().Add(2 * time.Second)
	for len(approvals.Pending()) < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if len(approvals.Pending()) != 2 {
		t.Fatalf("expected 2 pending holds, got %d", len(approvals.Pending()))
	}

	// Destroy Repo A's MicroVM: must complete well under 1s (no 60s stall), cancel ONLY Repo A's hold,
	// and leave Repo B's hold intact.
	startA := time.Now()
	if err := drvA.Destroy(context.Background(), specA.ID); err != nil {
		t.Fatalf("drvA.Destroy: %v", err)
	}
	if elapsed := time.Since(startA); elapsed >= time.Second {
		t.Fatalf("drvA.Destroy took %v, want < 1s (must cancel baseCtx and bound shutdown)", elapsed)
	}
	select {
	case code := <-holdA:
		if code != http.StatusForbidden && code != -1 {
			t.Fatalf("repoA hold status = %d, want 403 or closed", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("repoA hold did not unblock on drvA.Destroy")
	}

	remaining := approvals.Pending()
	if len(remaining) != 1 || remaining[0].TargetHost != "repo-b.example.org" || remaining[0].SessionID != "branch-a" {
		t.Fatalf("remaining pending after drvA.Destroy = %+v, want only repo-b.example.org (branch-a)", remaining)
	}

	// Destroy Repo B's MicroVM: must also complete well under 1s and leave Pending() empty.
	startB := time.Now()
	if err := drvB.Destroy(context.Background(), specB.ID); err != nil {
		t.Fatalf("drvB.Destroy: %v", err)
	}
	if elapsed := time.Since(startB); elapsed >= time.Second {
		t.Fatalf("drvB.Destroy took %v, want < 1s", elapsed)
	}
	select {
	case code := <-holdB:
		if code != http.StatusForbidden && code != -1 {
			t.Fatalf("repoB hold status = %d, want 403 or closed", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("repoB hold did not unblock on drvB.Destroy")
	}
	if len(approvals.Pending()) != 0 {
		t.Fatalf("pending approvals after drvB.Destroy = %d, want 0", len(approvals.Pending()))
	}
}
