package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/hypervisor"
	"github.com/hi-donzy/aionos/internal/proxy"
	"github.com/hi-donzy/aionos/internal/vsock"
)

// ShimMeta is persisted atomically in shim.json so a restarted boled can reattach live MicroVMs.
type ShimMeta struct {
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

func main() {
	boxID := flag.String("box-id", "", "Unique Box ID")
	shimDir := flag.String("shim-dir", "", "Directory holding shim.sock and shim.json")
	kernelPath := flag.String("kernel", "", "MicroVM kernel vmlinux path")
	rootfsPath := flag.String("rootfs", "", "Read-only Tree.Image rootfs path")
	workDir := flag.String("workdir", "", "Host workspace shared via virtio-fs")
	policyPath := flag.String("policy", "", "Optional host policy.json path")
	cid := flag.Int("cid", 3001, "Guest AF_VSOCK CID")
	cpus := flag.Int("cpus", 2, "vCPU count")
	memMB := flag.Int("mem-mb", 512, "Guest RAM MiB")
	flag.Parse()

	if *boxID == "" || *shimDir == "" || *kernelPath == "" || *rootfsPath == "" || *workDir == "" {
		fmt.Fprintln(os.Stderr, "[aios-shim] missing required flags (--box-id, --shim-dir, --kernel, --rootfs, --workdir)")
		os.Exit(2)
	}
	if err := os.MkdirAll(*shimDir, 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "[aios-shim] mkdir %s: %v\n", *shimDir, err)
		os.Exit(1)
	}

	var pol proxy.PolicyFile
	if *policyPath != "" {
		loaded, err := proxy.LoadPolicyFile(*policyPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[aios-shim] load policy %s failed: %v\n", *policyPath, err)
			os.Exit(1)
		}
		pol = loaded
	}

	rules, err := pol.ResolveRules()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[aios-shim] resolve policy secrets failed: %v\n", err)
		os.Exit(1)
	}

	hv := &hypervisor.CloudHypervisorDriver{}
	cfg := hypervisor.VMConfig{
		SessionID:      *boxID,
		KernelPath:     *kernelPath,
		RootfsPath:     *rootfsPath,
		SharedDir:      *workDir,
		APISocketPath:  filepath.Join(*shimDir, "clh-api.sock"),
		VirtioFSSocket: filepath.Join(*shimDir, "virtiofs.sock"),
		VsockSocket:    filepath.Join(*shimDir, "ch.vsock"),
		ConsoleLogPath: filepath.Join(*shimDir, "console.log"),
		CPUs:           *cpus,
		MemoryMB:       *memMB,
		VsockCID:       *cid,
	}

	gw := proxy.NewGateway(pol.AllowHosts, pol.InferenceHosts, rules)
	if err := gw.ConfigureWorkspaceTaint(*boxID, *workDir, pol); err != nil {
		fmt.Fprintf(os.Stderr, "[aios-shim] configure workspace taint failed: %v\n", err)
		os.Exit(1)
	}
	stopGW, err := gw.ServeUnixSocket(*boxID, cfg.VsockSocket+"_8080")
	if err != nil {
		fmt.Fprintf(os.Stderr, "[aios-shim] gateway failed: %v\n", err)
		os.Exit(1)
	}

	inst, err := hv.Start(context.Background(), cfg)
	if err != nil {
		_ = stopGW(context.Background())
		fmt.Fprintf(os.Stderr, "[aios-shim] start MicroVM failed: %v\n", err)
		os.Exit(1)
	}
	if err := hv.WaitReady(context.Background(), inst, hypervisor.GuestReadyMarker, 15*time.Second); err != nil {
		_ = hv.Stop(context.Background(), inst)
		_ = stopGW(context.Background())
		fmt.Fprintf(os.Stderr, "[aios-shim] MicroVM boot timeout: %v\n", err)
		os.Exit(1)
	}

	sockPath := filepath.Join(*shimDir, "shim.sock")
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		_ = hv.Stop(context.Background(), inst)
		_ = stopGW(context.Background())
		fmt.Fprintf(os.Stderr, "[aios-shim] listen %s: %v\n", sockPath, err)
		os.Exit(1)
	}
	_ = os.Chmod(sockPath, 0o600)

	var mu sync.Mutex
	curInst := inst
	frozen := false
	snapDir := ""
	startedAt := time.Now().UTC()

	writeMeta := func() {
		vmmPID := 0
		if curInst != nil && curInst.VMMCmd != nil && curInst.VMMCmd.Process != nil {
			vmmPID = curInst.VMMCmd.Process.Pid
		}
		meta := ShimMeta{
			BoxID:       *boxID,
			ShimPID:     os.Getpid(),
			VMM_PID:     vmmPID,
			SocketPath:  sockPath,
			VsockSocket: cfg.VsockSocket,
			WorkDir:     *workDir,
			Frozen:      frozen,
			SnapDir:     snapDir,
			StartedAt:   startedAt,
		}
		b, _ := json.MarshalIndent(meta, "", "  ")
		tmp := filepath.Join(*shimDir, "shim.json.tmp")
		_ = os.WriteFile(tmp, b, 0o600)
		_ = os.Rename(tmp, filepath.Join(*shimDir, "shim.json"))
	}
	writeMeta()

	shutdownCh := make(chan struct{})
	var stopOnce sync.Once
	triggerShutdown := func() {
		stopOnce.Do(func() { close(shutdownCh) })
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		vmmPID := 0
		if curInst != nil && curInst.VMMCmd != nil && curInst.VMMCmd.Process != nil {
			vmmPID = curInst.VMMCmd.Process.Pid
		}
		meta := ShimMeta{
			BoxID:       *boxID,
			ShimPID:     os.Getpid(),
			VMM_PID:     vmmPID,
			SocketPath:  sockPath,
			VsockSocket: cfg.VsockSocket,
			WorkDir:     *workDir,
			Frozen:      frozen,
			SnapDir:     snapDir,
			StartedAt:   startedAt,
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(meta)
	})

	mux.HandleFunc("/exec", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Command  string            `json:"command"`
			GateURL  string            `json:"gate_url"`
			ExtraEnv map[string]string `json:"extra_env"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		isFrozen := frozen
		mu.Unlock()
		if isFrozen {
			http.Error(w, box.ErrBoxFrozen.Error(), http.StatusConflict)
			return
		}

		body, exitCode, err := execShimCommand(r.Context(), cfg.VsockSocket, req.Command, req.ExtraEnv)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"output": body, "exit_code": exitCode})
	})

	mux.HandleFunc("/freeze", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			SnapDir string `json:"snap_dir"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		defer mu.Unlock()
		if frozen {
			w.WriteHeader(http.StatusOK)
			return
		}
		if req.SnapDir == "" {
			req.SnapDir = filepath.Join(*shimDir, "snap")
		}
		if err := hv.PauseAndSnapshot(r.Context(), curInst, req.SnapDir); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		curInst = nil
		frozen = true
		snapDir = req.SnapDir
		writeMeta()
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/wake", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			SnapDir string `json:"snap_dir"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		defer mu.Unlock()
		if !frozen {
			w.WriteHeader(http.StatusOK)
			return
		}
		targetSnap := req.SnapDir
		if targetSnap == "" {
			targetSnap = snapDir
		}
		restored, err := hv.Restore(context.Background(), cfg, targetSnap)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		client := &vsock.Client{SocketPath: cfg.VsockSocket}
		var discard bytes.Buffer
		_ = client.Exec(r.Context(), 5000, "umount -l /workspace 2>/dev/null || true; mount -t virtiofs workspace /workspace", &discard)
		curInst = restored
		frozen = false
		writeMeta()
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/stop", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		go triggerShutdown()
	})

	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	select {
	case <-shutdownCh:
	case <-sigCh:
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	mu.Lock()
	if curInst != nil {
		_ = hv.Stop(context.Background(), curInst)
	}
	mu.Unlock()
	_ = stopGW(context.Background())
	_ = os.Remove(sockPath)
	_ = os.Remove(filepath.Join(*shimDir, "shim.json"))
}

func execShimCommand(ctx context.Context, vsockSocket, command string, extraEnv map[string]string) (string, int, error) {
	var envExports strings.Builder
	for _, kv := range box.MicroVMGuestEnv(extraEnv) {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		fmt.Fprintf(&envExports, "export %s='%s'; ", k, strings.ReplaceAll(v, "'", "'\"'\"'"))
	}
	const sentinel = "__AIOS_SHIM_RC="
	wrapped := fmt.Sprintf("%scd /workspace && ( %s ) 2>&1; rc=$?; printf '\\n%s%%d\\n' \"$rc\"", envExports.String(), command, sentinel)

	var out bytes.Buffer
	client := &vsock.Client{SocketPath: vsockSocket}
	if err := client.Exec(ctx, 5000, wrapped, &out); err != nil {
		var exitErr *vsock.ExitError
		if errors.As(err, &exitErr) {
			return out.String(), exitErr.Code, nil
		}
		return "", 0, err
	}
	raw := out.String()
	idx := strings.LastIndex(raw, sentinel)
	exitCode := 0
	body := raw
	if idx >= 0 {
		body = raw[:idx]
		rcLine := strings.TrimSpace(raw[idx+len(sentinel):])
		if nl := strings.IndexByte(rcLine, '\n'); nl >= 0 {
			rcLine = strings.TrimSpace(rcLine[:nl])
		}
		exitCode, _ = strconv.Atoi(rcLine)
	}
	return body, exitCode, nil
}
