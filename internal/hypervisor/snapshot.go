package hypervisor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"time"
)

// PauseAndSnapshot freezes all vCPUs, dumps full VM RAM & device state to snapshotDir,
// and terminates the VMM/virtiofsd processes so the paused sandbox consumes 0 CPU and 0 RAM.
func (d *CloudHypervisorDriver) PauseAndSnapshot(ctx context.Context, inst *Instance, snapshotDir string) error {
	if inst == nil {
		return fmt.Errorf("nil VM instance")
	}
	if err := os.MkdirAll(snapshotDir, 0o755); err != nil {
		return fmt.Errorf("create snapshot dir: %w", err)
	}

	if err := chAPIPut(ctx, inst.Config.APISocketPath, "/api/v1/vm.pause", nil); err != nil {
		return fmt.Errorf("vm.pause failed: %w", err)
	}

	payload := map[string]string{
		"destination_url": "file://" + snapshotDir,
	}
	if err := chAPIPut(ctx, inst.Config.APISocketPath, "/api/v1/vm.snapshot", payload); err != nil {
		return fmt.Errorf("vm.snapshot failed: %w", err)
	}

	// Shut down the paused hypervisor and virtiofsd processes cleanly to reclaim 100% RAM/CPU.
	return d.Stop(ctx, inst)
}

// Restore brings a previously snapshotted MicroVM back to running state in ~60ms.
func (d *CloudHypervisorDriver) Restore(ctx context.Context, cfg VMConfig, snapshotDir string) (*Instance, error) {
	chBin := d.CloudHypervisorBin
	if chBin == "" {
		chBin = "cloud-hypervisor"
	}
	vfsBin := d.VirtiofsdBin
	if vfsBin == "" {
		vfsBin = "/usr/libexec/virtiofsd"
	}

	_ = os.Remove(cfg.VirtioFSSocket)
	_ = os.Remove(cfg.APISocketPath)
	_ = os.Remove(cfg.VsockSocket)

	vfsCmd := exec.CommandContext(ctx, vfsBin,
		fmt.Sprintf("--socket-path=%s", cfg.VirtioFSSocket),
		fmt.Sprintf("--shared-dir=%s", cfg.SharedDir),
		"--sandbox=none",
	)
	if err := vfsCmd.Start(); err != nil {
		return nil, fmt.Errorf("restart virtiofsd for restore: %w", err)
	}
	if err := waitForFile(ctx, cfg.VirtioFSSocket, 3*time.Second); err != nil {
		_ = vfsCmd.Process.Kill()
		return nil, fmt.Errorf("virtiofsd socket not ready for restore: %w", err)
	}

	restoreArg := fmt.Sprintf("source_url=file://%s,resume=true", snapshotDir)
	vmmCmd := exec.CommandContext(ctx, chBin,
		"--api-socket", cfg.APISocketPath,
		"--restore", restoreArg,
	)
	if err := vmmCmd.Start(); err != nil {
		_ = vfsCmd.Process.Kill()
		return nil, fmt.Errorf("start cloud-hypervisor restore: %w", err)
	}

	if err := waitForFile(ctx, cfg.VsockSocket, 5*time.Second); err != nil {
		_ = vmmCmd.Process.Kill()
		_ = vfsCmd.Process.Kill()
		return nil, fmt.Errorf("restored vsock socket not ready: %w", err)
	}

	return &Instance{
		Config:    cfg,
		VirtioCmd: vfsCmd,
		VMMCmd:    vmmCmd,
	}, nil
}

func chAPIPut(ctx context.Context, socketPath string, path string, body any) error {
	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	}

	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(dialCtx, "unix", socketPath)
			},
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, "http://localhost"+path, bodyReader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(msg))
	}
	return nil
}
