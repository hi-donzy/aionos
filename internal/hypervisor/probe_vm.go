package hypervisor

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/hi-donzy/aionos/internal/vsock"
)

var probeCIDCounter atomic.Int64

func init() {
	probeCIDCounter.Store(1000)
}

// RunInCleanRoomVM boots a dedicated, completely air-gapped MicroVM (no NIC and no host egress proxy)
// over cleanDir, executes verifyCmd inside /workspace over AF_VSOCK, captures output & exit code,
// and immediately destroys the MicroVM. Untrusted agent code NEVER executes on the host kernel.
func RunInCleanRoomVM(ctx context.Context, drv Driver, kernelPath, rootfsPath, cleanDir, verifyCmd string) (string, int, error) {
	if drv == nil {
		drv = &CloudHypervisorDriver{}
	}
	probeID := fmt.Sprintf("probe-%d", time.Now().UnixNano())
	runDir, err := os.MkdirTemp("", "agentvm-"+probeID+"-*")
	if err != nil {
		return "", -1, fmt.Errorf("create probe runtime dir: %w", err)
	}
	defer os.RemoveAll(runDir)

	cid := int(probeCIDCounter.Add(1))
	cfg := VMConfig{
		SessionID:      probeID,
		KernelPath:     kernelPath,
		RootfsPath:     rootfsPath,
		SharedDir:      cleanDir,
		APISocketPath:  filepath.Join(runDir, "clh-api.sock"),
		VirtioFSSocket: filepath.Join(runDir, "virtiofs.sock"),
		VsockSocket:    filepath.Join(runDir, "ch.vsock"),
		ConsoleLogPath: filepath.Join(runDir, "console.log"),
		CPUs:           2,
		MemoryMB:       512,
		VsockCID:       cid,
	}

	// Intentionally DO NOT start any proxy gateway on <vsock>_8080:
	// the Clean-Room verification VM is 100% air-gapped from the network and host secrets.
	inst, err := drv.Start(ctx, cfg)
	if err != nil {
		return "", -1, fmt.Errorf("start clean-room probe VM: %w", err)
	}
	defer func() { _ = drv.Stop(context.Background(), inst) }()

	if err := drv.WaitReady(ctx, inst, "AGENTVM_GUEST_READY", 15*time.Second); err != nil {
		return "", -1, fmt.Errorf("clean-room probe VM failed to boot: %w", err)
	}

	const sentinel = "__AGENTVM_PROBE_RC="
	wrapped := fmt.Sprintf("cd /workspace && ( %s ) 2>&1; rc=$?; printf '\\n%s%%d\\n' \"$rc\"", verifyCmd, sentinel)

	var out bytes.Buffer
	client := &vsock.Client{SocketPath: cfg.VsockSocket}
	if err := client.Exec(ctx, 5000, wrapped, &out); err != nil {
		return out.String(), -1, fmt.Errorf("clean-room probe vsock exec: %w", err)
	}

	raw := out.String()
	idx := strings.LastIndex(raw, sentinel)
	if idx < 0 {
		return raw, -1, fmt.Errorf("clean-room probe did not report exit status")
	}
	rcLine := strings.TrimSpace(raw[idx+len(sentinel):])
	if nl := strings.IndexByte(rcLine, '\n'); nl >= 0 {
		rcLine = strings.TrimSpace(rcLine[:nl])
	}
	rc, err := strconv.Atoi(rcLine)
	if err != nil {
		return raw[:idx], -1, fmt.Errorf("parse clean-room probe exit code %q: %w", rcLine, err)
	}
	return strings.TrimSpace(raw[:idx]), rc, nil
}
