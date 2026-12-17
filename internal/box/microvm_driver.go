package box

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hi-donzy/aionos/internal/hypervisor"
	"github.com/hi-donzy/aionos/internal/proxy"
	"github.com/hi-donzy/aionos/internal/vsock"
)

var vmBoxCIDCounter atomic.Int64

func init() {
	vmBoxCIDCounter.Store(2000)
}

type runningVMBox struct {
	inst     *hypervisor.Instance
	cfg      hypervisor.VMConfig
	runDir   string
	scopeKey string
	gw       *proxy.Gateway
	stopGW   func(context.Context) error
	frozen   bool
}

// MicroVMDriver implements Tier 3 hardware-isolated execution over Cloud Hypervisor + virtiofsd + AF_VSOCK.
// Supports 46ms Freeze (PauseAndSnapshot to 0 CPU / 0 RAM) and 80ms Wake (Restore + virtio-fs remount).
type MicroVMDriver struct {
	HV            hypervisor.Driver
	KernelPath    string
	RootfsPath    string
	ImageResolver  func(name string) string
	TaintWatermark func(boxID string) int // Live Gate watermark checked on every VM egress request
	Policy         proxy.PolicyFile
	Approvals     *proxy.ApprovalBroker
	Events        *proxy.EventRing
	CPUs          int
	MemoryMB      int

	mu  sync.Mutex
	vms map[string]*runningVMBox
}

// NewMicroVMDriver creates a hardware KVM Box driver backed by Cloud Hypervisor.
func NewMicroVMDriver(hv hypervisor.Driver, kernelPath, rootfsPath string) *MicroVMDriver {
	if hv == nil {
		hv = &hypervisor.CloudHypervisorDriver{}
	}
	return &MicroVMDriver{
		HV:         hv,
		KernelPath: kernelPath,
		RootfsPath: rootfsPath,
		CPUs:       2,
		MemoryMB:   512,
		vms:        make(map[string]*runningVMBox),
	}
}

func (d *MicroVMDriver) Kind() Kind { return KindMicroVM }

func (d *MicroVMDriver) ensureStarted(ctx context.Context, spec Spec) (*runningVMBox, error) {
	d.mu.Lock()
	if existing, ok := d.vms[spec.ID]; ok {
		d.mu.Unlock()
		if existing.frozen {
			return nil, ErrBoxFrozen
		}
		return existing, nil
	}
	d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	runDir, err := os.MkdirTemp("", "aios-vmbox-"+spec.ID+"-*")
	if err != nil {
		return nil, fmt.Errorf("create vmbox runtime dir: %w", err)
	}
	rootfs := d.RootfsPath
	if spec.ImageName != "" && d.ImageResolver != nil {
		if resolved := d.ImageResolver(spec.ImageName); resolved != "" {
			rootfs = resolved
		}
	}

	cid := int(vmBoxCIDCounter.Add(1))
	scopeKey := fmt.Sprintf("vm-%d-%s", cid, spec.ID)
	cfg := hypervisor.VMConfig{
		SessionID:      spec.ID,
		KernelPath:     d.KernelPath,
		RootfsPath:     rootfs,
		SharedDir:      spec.WorkDir,
		APISocketPath:  filepath.Join(runDir, "clh-api.sock"),
		VirtioFSSocket: filepath.Join(runDir, "virtiofs.sock"),
		VsockSocket:    filepath.Join(runDir, "ch.vsock"),
		ConsoleLogPath: filepath.Join(runDir, "console.log"),
		CPUs:           d.CPUs,
		MemoryMB:       d.MemoryMB,
		VsockCID:       cid,
	}

	// Start host zero-trust AF_VSOCK:8080 gateway so external agents (Pi/Codex) get phantom-key inference
	// with zero real credentials inside the MicroVM.
	rules, err := d.Policy.ResolveRules()
	if err != nil {
		_ = os.RemoveAll(runDir)
		return nil, fmt.Errorf("resolve vmbox policy secrets: %w", err)
	}
	gw := proxy.NewGateway(d.Policy.AllowHosts, d.Policy.InferenceHosts, rules)
	gw.ConfigureTaint(d.Policy.TaintAllowedHosts)
	gw.Broker = d.Approvals
	gw.ApprovalScopeKey = scopeKey
	if d.Events != nil {
		gw.Events = d.Events
	}
	if spec.TaintWatermark != nil {
		gw.TaintWatermark = spec.TaintWatermark
	} else {
		gw.TaintWatermark = d.TaintWatermark
	}
	if err := gw.ConfigureWorkspaceTaint(spec.ID, spec.WorkDir, d.Policy); err != nil {
		_ = os.RemoveAll(runDir)
		return nil, fmt.Errorf("configure vmbox workspace taint: %w", err)
	}
	stopGW, err := gw.ServeUnixSocket(spec.ID, cfg.VsockSocket+"_8080")
	if err != nil {
		_ = os.RemoveAll(runDir)
		return nil, fmt.Errorf("start vmbox vsock gateway: %w", err)
	}

	// VM child process uses Background so it outlives individual HTTP requests, while boot readiness
	// strictly obeys ctx deadline so cold VM startup never exceeds Goal MaxWallTime.
	inst, err := d.HV.Start(context.Background(), cfg)
	if err != nil {
		_ = stopGW(context.Background())
		_ = os.RemoveAll(runDir)
		return nil, fmt.Errorf("start microvm box %s: %w", spec.ID, err)
	}
	bootTimeout := 15 * time.Second
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem < bootTimeout {
			bootTimeout = rem
		}
	}
	if err := d.HV.WaitReady(ctx, inst, hypervisor.GuestReadyMarker, bootTimeout); err != nil {
		_ = d.HV.Stop(context.Background(), inst)
		_ = stopGW(context.Background())
		if d.Approvals != nil {
			d.Approvals.CancelScope(scopeKey)
		}
		_ = os.RemoveAll(runDir)
		return nil, fmt.Errorf("microvm box %s boot timeout: %w", spec.ID, err)
	}

	rb := &runningVMBox{
		inst:     inst,
		cfg:      cfg,
		runDir:   runDir,
		scopeKey: scopeKey,
		gw:       gw,
		stopGW:   stopGW,
	}
	d.mu.Lock()
	d.vms[spec.ID] = rb
	d.mu.Unlock()
	return rb, nil
}

// MicroVMGuestGateURL is the fixed guest loopback endpoint exposed by guest-vsockd over AF_VSOCK:8080.
const MicroVMGuestGateURL = "http://127.0.0.1:8080"

// MicroVMGuestEnv builds phantom-only guest environment variables pinned strictly to MicroVMGuestGateURL
// so host --gate-listen ports never override guest vsockd routing.
func MicroVMGuestEnv(extra map[string]string) []string {
	return PhantomEnv(MicroVMGuestGateURL, extra)
}

func microVMGuestEnv(spec Spec) []string {
	return MicroVMGuestEnv(spec.ExtraEnv)
}

// Exec runs command inside the hardware-isolated MicroVM over AF_VSOCK with phantom-only environment variables.
func (d *MicroVMDriver) Exec(ctx context.Context, spec Spec, command string, out io.Writer) error {
	rb, err := d.ensureStarted(ctx, spec)
	if err != nil {
		return err
	}

	var envExports strings.Builder
	for _, kv := range microVMGuestEnv(spec) {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		fmt.Fprintf(&envExports, "export %s=%s; ", k, shellSingleQuote(v))
	}

	const sentinel = "__AIOS_VMBOX_RC="
	wrapped := fmt.Sprintf("%scd /workspace && ( %s ) 2>&1; rc=$?; printf '\\n%s%%d\\n' \"$rc\"", envExports.String(), command, sentinel)

	var buf strings.Builder
	client := &vsock.Client{SocketPath: rb.cfg.VsockSocket}
	if err := client.Exec(ctx, 5000, wrapped, &buf); err != nil {
		if out != nil && buf.Len() > 0 {
			_, _ = io.WriteString(out, buf.String())
		}
		return fmt.Errorf("microvm vsock exec: %w", err)
	}

	raw := buf.String()
	idx := strings.LastIndex(raw, sentinel)
	if idx < 0 {
		if out != nil {
			_, _ = io.WriteString(out, raw)
		}
		return fmt.Errorf("microvm exec did not report exit status")
	}
	if out != nil {
		_, _ = io.WriteString(out, raw[:idx])
	}

	rcLine := strings.TrimSpace(raw[idx+len(sentinel):])
	if nl := strings.IndexByte(rcLine, '\n'); nl >= 0 {
		rcLine = strings.TrimSpace(rcLine[:nl])
	}
	rc, err := strconv.Atoi(rcLine)
	if err != nil {
		return fmt.Errorf("parse microvm exit code %q: %w", rcLine, err)
	}
	if rc != 0 {
		return fmt.Errorf("microvm command exited with status %d", rc)
	}
	return nil
}

// Freeze pauses the running MicroVM and dumps guest RAM + CPU state to snapDir (~46ms, 0 CPU / 0 RAM).
func (d *MicroVMDriver) Freeze(ctx context.Context, boxID, snapDir string) error {
	d.mu.Lock()
	rb, ok := d.vms[boxID]
	d.mu.Unlock()
	if !ok || rb.frozen {
		return nil
	}
	if err := d.HV.PauseAndSnapshot(ctx, rb.inst, snapDir); err != nil {
		return err
	}
	d.mu.Lock()
	rb.frozen = true
	rb.inst = nil
	d.mu.Unlock()
	return nil
}

// Wake restores the MicroVM from snapDir (~80ms) and immediately remounts virtio-fs /workspace.
func (d *MicroVMDriver) Wake(ctx context.Context, boxID, snapDir string) error {
	d.mu.Lock()
	rb, ok := d.vms[boxID]
	d.mu.Unlock()
	if !ok || !rb.frozen {
		return nil
	}
	inst, err := d.HV.Restore(context.Background(), rb.cfg, snapDir)
	if err != nil {
		return err
	}
	remount := "umount -l /workspace 2>/dev/null || true; mount -t virtiofs workspace /workspace"
	client := &vsock.Client{SocketPath: rb.cfg.VsockSocket}
	var discard strings.Builder
	_ = client.Exec(ctx, 5000, remount, &discard)

	d.mu.Lock()
	rb.inst = inst
	rb.frozen = false
	d.mu.Unlock()
	return nil
}

// PendingProxyOutbox returns redacted staged HTTP writes across active MicroVMs,
// optionally filtered by boxID, tagged with Driver="microvm" and sorted oldest-first.
func (d *MicroVMDriver) PendingProxyOutbox(boxID string) []proxy.StagedOutboxItem {
	d.mu.Lock()
	gws := make([]*proxy.Gateway, 0, len(d.vms))
	for _, rb := range d.vms {
		if rb != nil && rb.gw != nil {
			gws = append(gws, rb.gw)
		}
	}
	d.mu.Unlock()

	out := make([]proxy.StagedOutboxItem, 0)
	for _, gw := range gws {
		items := gw.PendingOutbox(nil, boxID)
		for i := range items {
			items[i].Driver = "microvm"
		}
		out = append(out, items...)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

// CancelProxyOutbox removes a staged HTTP write by actionID from any active MicroVM gateway.
func (d *MicroVMDriver) CancelProxyOutbox(actionID string) bool {
	if actionID == "" {
		return false
	}
	d.mu.Lock()
	gws := make([]*proxy.Gateway, 0, len(d.vms))
	for _, rb := range d.vms {
		if rb != nil && rb.gw != nil {
			gws = append(gws, rb.gw)
		}
	}
	d.mu.Unlock()

	for _, gw := range gws {
		if gw.CancelOutboxAction(nil, actionID) {
			return true
		}
	}
	return false
}

// Destroy terminates the MicroVM and cleans up its runtime sockets.
func (d *MicroVMDriver) Destroy(_ context.Context, boxID string) error {
	d.mu.Lock()
	rb, ok := d.vms[boxID]
	delete(d.vms, boxID)
	d.mu.Unlock()
	if !ok {
		return nil
	}
	if rb.inst != nil {
		_ = d.HV.Stop(context.Background(), rb.inst)
	}
	if rb.stopGW != nil {
		_ = rb.stopGW(context.Background())
	}
	if d.Approvals != nil {
		d.Approvals.CancelScope(rb.scopeKey)
	}
	if rb.gw != nil {
		rb.gw.Drop(boxID)
	}
	return os.RemoveAll(rb.runDir)
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}
