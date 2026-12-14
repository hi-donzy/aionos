package hypervisor

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// GuestReadyMarker is printed by guest /init once filesystems and loopback are mounted,
// immediately before exec-ing /sbin/guest-vsockd.
const GuestReadyMarker = "BOLE_GUEST_READY"

// VMConfig defines the minimal hardware parameters for an isolated MicroVM session.
type VMConfig struct {
	SessionID      string
	KernelPath     string
	RootfsPath     string
	SharedDir      string // Host OverlayFS merged workspace exposed via virtio-fs
	APISocketPath  string
	VirtioFSSocket string
	VsockSocket    string
	ConsoleLogPath string
	CPUs           int
	MemoryMB       int
	VsockCID       int
}

// Instance represents a running MicroVM handle.
type Instance struct {
	Config    VMConfig
	VirtioCmd *exec.Cmd
	VMMCmd    *exec.Cmd
}

// Driver abstracts the underlying virtualization backend (Cloud Hypervisor on Linux, libkrun later).
type Driver interface {
	Start(ctx context.Context, cfg VMConfig) (*Instance, error)
	WaitReady(ctx context.Context, inst *Instance, marker string, timeout time.Duration) error
	PauseAndSnapshot(ctx context.Context, inst *Instance, snapshotDir string) error
	Restore(ctx context.Context, cfg VMConfig, snapshotDir string) (*Instance, error)
	Stop(ctx context.Context, inst *Instance) error
}

// CloudHypervisorDriver runs Linux KVM MicroVMs via cloud-hypervisor and virtiofsd.
type CloudHypervisorDriver struct {
	CloudHypervisorBin string
	VirtiofsdBin       string
}

// Start launches virtiofsd for the CoW workspace and boots the MicroVM with vsock enabled.
func (d *CloudHypervisorDriver) Start(ctx context.Context, cfg VMConfig) (*Instance, error) {
	chBin := d.CloudHypervisorBin
	if chBin == "" {
		chBin = "cloud-hypervisor"
	}
	vfsBin := d.VirtiofsdBin
	if vfsBin == "" {
		vfsBin = "/usr/libexec/virtiofsd"
	}
	if cfg.CPUs <= 0 {
		cfg.CPUs = 2
	}
	if cfg.MemoryMB <= 0 {
		cfg.MemoryMB = 512
	}
	if cfg.VsockCID <= 2 {
		cfg.VsockCID = 3
	}

	_ = os.Remove(cfg.VirtioFSSocket)
	_ = os.Remove(cfg.APISocketPath)
	_ = os.Remove(cfg.VsockSocket)
	if cfg.ConsoleLogPath != "" {
		_ = os.Remove(cfg.ConsoleLogPath)
	}

	vfsCmd := exec.CommandContext(ctx, vfsBin,
		fmt.Sprintf("--socket-path=%s", cfg.VirtioFSSocket),
		fmt.Sprintf("--shared-dir=%s", cfg.SharedDir),
		"--sandbox=none",
	)
	if err := vfsCmd.Start(); err != nil {
		return nil, fmt.Errorf("start virtiofsd: %w", err)
	}

	if err := waitForFile(ctx, cfg.VirtioFSSocket, 3*time.Second); err != nil {
		_ = vfsCmd.Process.Kill()
		return nil, fmt.Errorf("virtiofsd socket not ready: %w", err)
	}

	args := []string{
		"--api-socket", cfg.APISocketPath,
		"--cpus", fmt.Sprintf("boot=%d", cfg.CPUs),
		"--memory", fmt.Sprintf("size=%dM,shared=on", cfg.MemoryMB),
		"--kernel", cfg.KernelPath,
		"--cmdline", "console=ttyS0 root=/dev/vda ro rootflags=noload init=/init",
		"--disk", fmt.Sprintf("path=%s,image_type=raw,readonly=on", cfg.RootfsPath),
		"--fs", fmt.Sprintf("tag=workspace,socket=%s", cfg.VirtioFSSocket),
		"--vsock", fmt.Sprintf("cid=%d,socket=%s", cfg.VsockCID, cfg.VsockSocket),
	}
	if cfg.ConsoleLogPath != "" {
		args = append(args, "--serial", fmt.Sprintf("file=%s", cfg.ConsoleLogPath), "--console", "off")
	}

	vmmCmd := exec.CommandContext(ctx, chBin, args...)
	if err := vmmCmd.Start(); err != nil {
		_ = vfsCmd.Process.Kill()
		return nil, fmt.Errorf("start cloud-hypervisor: %w", err)
	}

	return &Instance{
		Config:    cfg,
		VirtioCmd: vfsCmd,
		VMMCmd:    vmmCmd,
	}, nil
}

// WaitReady blocks until the guest console prints marker and the host vsock unix socket appears.
func (d *CloudHypervisorDriver) WaitReady(ctx context.Context, inst *Instance, marker string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if _, err := os.Stat(inst.Config.VsockSocket); err == nil {
			if inst.Config.ConsoleLogPath == "" {
				return nil
			}
			if data, err := os.ReadFile(inst.Config.ConsoleLogPath); err == nil && strings.Contains(string(data), marker) {
				return nil
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	return fmt.Errorf("timed out after %s waiting for guest marker %q", timeout, marker)
}

// Stop terminates both the MicroVM and its backing virtiofsd process.
func (d *CloudHypervisorDriver) Stop(_ context.Context, inst *Instance) error {
	if inst == nil {
		return nil
	}
	var firstErr error
	if inst.VMMCmd != nil && inst.VMMCmd.Process != nil {
		if err := inst.VMMCmd.Process.Kill(); err != nil {
			firstErr = err
		}
		_, _ = inst.VMMCmd.Process.Wait()
	}
	if inst.VirtioCmd != nil && inst.VirtioCmd.Process != nil {
		if err := inst.VirtioCmd.Process.Kill(); err != nil && firstErr == nil {
			firstErr = err
		}
		_, _ = inst.VirtioCmd.Process.Wait()
	}
	_ = os.Remove(inst.Config.VirtioFSSocket)
	_ = os.Remove(inst.Config.APISocketPath)
	_ = os.Remove(inst.Config.VsockSocket)
	return firstErr
}

func waitForFile(ctx context.Context, path string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return fmt.Errorf("timeout waiting for %s", path)
}
