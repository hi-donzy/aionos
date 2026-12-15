package box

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
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var shimCIDCounter atomic.Int64

func init() {
	shimCIDCounter.Store(3000)
}

// ShimStatus mirrors the live metadata served over each detached aios-shim's Unix socket.
type ShimStatus struct {
	BoxID       string    `json:"box_id"`
	ShimPID     int       `json:"shim_pid"`
	VMM_PID     int       `json:"vmm_pid"`
	SocketPath  string    `json:"socket_path"`
	VsockSocket string    `json:"vsock_socket"`
	WorkDir     string    `json:"work_dir"`
	Frozen      bool      `json:"frozen"`
	SnapDir     string    `json:"snap_dir,omitempty"`
	StartedAt   time.Time `json:"started_at"`
}

// ShimDriver implements box.Driver by delegating each MicroVM to a detached aios-shim process (Setsid: true).
// Restarting or crashing boled leaves running MicroVMs completely alive; ReattachAll() reconnects on boot.
type ShimDriver struct {
	ShimBin       string
	ShimRoot      string
	KernelPath    string
	RootfsPath    string
	PolicyPath    string
	ImageResolver func(name string) string

	mu    sync.Mutex
	shims map[string]string // boxID -> shim.sock path
}

// NewShimDriver creates a live-upgrade-safe MicroVM driver backed by detached aios-shim supervisors.
func NewShimDriver(shimBin, shimRoot, kernelPath, rootfsPath, policyPath string) *ShimDriver {
	if shimBin == "" {
		shimBin = "bole-shim"
	}
	if shimRoot == "" {
		shimRoot = filepath.Join(os.TempDir(), "aios-shims")
	}
	_ = os.MkdirAll(shimRoot, 0o700)
	return &ShimDriver{
		ShimBin:    shimBin,
		ShimRoot:   shimRoot,
		KernelPath: kernelPath,
		RootfsPath: rootfsPath,
		PolicyPath: policyPath,
		shims:      make(map[string]string),
	}
}

func (d *ShimDriver) Kind() Kind { return KindMicroVM }

// ReattachAll scans ShimRoot on daemon startup and reconnects to every live aios-shim that survived restart.
func (d *ShimDriver) ReattachAll(ctx context.Context) ([]ShimStatus, error) {
	entries, err := os.ReadDir(d.ShimRoot)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var alive []ShimStatus
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		sock := filepath.Join(d.ShimRoot, e.Name(), "shim.sock")
		st, err := d.queryStatus(ctx, sock)
		if err != nil {
			continue
		}
		d.mu.Lock()
		d.shims[st.BoxID] = sock
		d.mu.Unlock()
		alive = append(alive, st)
	}
	return alive, nil
}

// Status returns live PID/freeze telemetry for boxID over its detached shim socket.
func (d *ShimDriver) Status(ctx context.Context, boxID string) (ShimStatus, error) {
	d.mu.Lock()
	sock, ok := d.shims[boxID]
	d.mu.Unlock()
	if !ok {
		sock = filepath.Join(d.ShimRoot, boxID, "shim.sock")
	}
	return d.queryStatus(ctx, sock)
}

func (d *ShimDriver) ensureShim(ctx context.Context, spec Spec) (string, error) {
	d.mu.Lock()
	if sock, ok := d.shims[spec.ID]; ok {
		d.mu.Unlock()
		return sock, nil
	}
	d.mu.Unlock()

	shimDir := filepath.Join(d.ShimRoot, spec.ID)
	sockPath := filepath.Join(shimDir, "shim.sock")
	// Check if an existing detached shim survived a previous daemon restart!
	if _, err := d.queryStatus(ctx, sockPath); err == nil {
		d.mu.Lock()
		d.shims[spec.ID] = sockPath
		d.mu.Unlock()
		return sockPath, nil
	}

	if err := os.MkdirAll(shimDir, 0o700); err != nil {
		return "", err
	}
	rootfs := d.RootfsPath
	if spec.ImageName != "" && d.ImageResolver != nil {
		if resolved := d.ImageResolver(spec.ImageName); resolved != "" {
			rootfs = resolved
		}
	}
	cid := int(shimCIDCounter.Add(1))
	args := []string{
		"--box-id", spec.ID,
		"--shim-dir", shimDir,
		"--kernel", d.KernelPath,
		"--rootfs", rootfs,
		"--workdir", spec.WorkDir,
		"--cid", strconv.Itoa(cid),
	}
	if d.PolicyPath != "" {
		args = append(args, "--policy", d.PolicyPath)
	}

	cmd := exec.Command(d.ShimBin, args...)
	// Detach into its own session so killing/restarting boled does NOT kill the MicroVM!
	cmd.SysProcAttr = detachedSysProcAttr()
	logFile, err := os.OpenFile(filepath.Join(shimDir, "shim.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err == nil {
		cmd.Stdout = logFile
		cmd.Stderr = logFile
	}
	if err := cmd.Start(); err != nil {
		if logFile != nil {
			logFile.Close()
		}
		return "", fmt.Errorf("launch aios-shim: %w", err)
	}
	if logFile != nil {
		_ = logFile.Close()
	}
	// Release parent handle so the detached shim runs independently.
	_ = cmd.Process.Release()

	deadline := time.Now().Add(18 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := d.queryStatus(ctx, sockPath); err == nil {
			d.mu.Lock()
			d.shims[spec.ID] = sockPath
			d.mu.Unlock()
			return sockPath, nil
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	return "", fmt.Errorf("aios-shim for %s did not become ready within 18s", spec.ID)
}

func (d *ShimDriver) Exec(ctx context.Context, spec Spec, command string, out io.Writer) error {
	sock, err := d.ensureShim(ctx, spec)
	if err != nil {
		return err
	}
	payload, _ := json.Marshal(map[string]any{
		"command":   command,
		"gate_url":  MicroVMGuestGateURL,
		"extra_env": spec.ExtraEnv,
	})
	respBytes, status, err := unixPost(ctx, sock, "/exec", payload)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("shim exec HTTP %d: %s", status, string(respBytes))
	}
	var res struct {
		Output   string `json:"output"`
		ExitCode int    `json:"exit_code"`
	}
	if err := json.Unmarshal(respBytes, &res); err != nil {
		return err
	}
	_, _ = io.WriteString(out, res.Output)
	if res.ExitCode != 0 {
		return fmt.Errorf("shim microvm exited with status %d", res.ExitCode)
	}
	return nil
}

func (d *ShimDriver) Freeze(ctx context.Context, boxID, snapDir string) error {
	d.mu.Lock()
	sock := d.shims[boxID]
	d.mu.Unlock()
	if sock == "" {
		sock = filepath.Join(d.ShimRoot, boxID, "shim.sock")
	}
	payload, _ := json.Marshal(map[string]string{"snap_dir": snapDir})
	respBytes, status, err := unixPost(ctx, sock, "/freeze", payload)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("shim freeze HTTP %d: %s", status, string(respBytes))
	}
	return nil
}

func (d *ShimDriver) Wake(ctx context.Context, boxID, snapDir string) error {
	d.mu.Lock()
	sock := d.shims[boxID]
	d.mu.Unlock()
	if sock == "" {
		sock = filepath.Join(d.ShimRoot, boxID, "shim.sock")
	}
	payload, _ := json.Marshal(map[string]string{"snap_dir": snapDir})
	respBytes, status, err := unixPost(ctx, sock, "/wake", payload)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("shim wake HTTP %d: %s", status, string(respBytes))
	}
	return nil
}

func (d *ShimDriver) Destroy(ctx context.Context, boxID string) error {
	d.mu.Lock()
	sock := d.shims[boxID]
	delete(d.shims, boxID)
	d.mu.Unlock()
	if sock == "" {
		sock = filepath.Join(d.ShimRoot, boxID, "shim.sock")
	}
	_, _, _ = unixPost(ctx, sock, "/stop", nil)
	return os.RemoveAll(filepath.Join(d.ShimRoot, boxID))
}

func (d *ShimDriver) queryStatus(ctx context.Context, sock string) (ShimStatus, error) {
	c := unixHTTPClient(sock)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://shim/status", nil)
	if err != nil {
		return ShimStatus{}, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return ShimStatus{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ShimStatus{}, fmt.Errorf("status HTTP %d", resp.StatusCode)
	}
	var st ShimStatus
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		return ShimStatus{}, err
	}
	return st, nil
}

func unixHTTPClient(sock string) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
		},
	}
}

func unixPost(ctx context.Context, sock, path string, body []byte) ([]byte, int, error) {
	c := unixHTTPClient(sock)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://shim"+path, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return b, resp.StatusCode, err
}

func detachedSysProcAttr() *syscall.SysProcAttr {
	return platformDetachedAttr()
}
