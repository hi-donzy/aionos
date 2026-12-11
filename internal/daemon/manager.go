package daemon

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hi-donzy/aionos/internal/hypervisor"
	"github.com/hi-donzy/aionos/internal/kernel"
	"github.com/hi-donzy/aionos/internal/pqc"
	"github.com/hi-donzy/aionos/internal/proxy"
	"github.com/hi-donzy/aionos/internal/snapshot"
	"github.com/hi-donzy/aionos/internal/vsock"
	"github.com/hi-donzy/aionos/internal/wal"
)

var (
	ErrSandboxNotFound = errors.New("sandbox not found")
	ErrNotVerified     = errors.New("sandbox must pass /verify before /apply")
)

// CreateRequest matches E2B POST /sandboxes plus local agentvm extensions.
type CreateRequest struct {
	TemplateID     string            `json:"templateID"`
	Alias          string            `json:"alias,omitempty"`
	RepoDir        string            `json:"repoDir,omitempty"`
	Metadata       map[string]string `json:"metadata,omitempty"`
	EnvVars        map[string]string `json:"envVars,omitempty"`
	AllowHosts     []string          `json:"allowHosts,omitempty"`
	InferenceHosts []string          `json:"inferenceHosts,omitempty"`
	Timeout        int               `json:"timeout,omitempty"` // seconds
}

// SandboxInfo matches E2B sandbox response schema extended with fork tree fields.
type SandboxInfo struct {
	SandboxID   string            `json:"sandboxID"`
	ParentID    string            `json:"parentID,omitempty"`
	TemplateID  string            `json:"templateID"`
	Alias       string            `json:"alias,omitempty"`
	RepoDir     string            `json:"repoDir"`
	State       string            `json:"state"`
	StartedAt   time.Time         `json:"startedAt"`
	EndAt       time.Time         `json:"endAt"`
	CPUCount    int               `json:"cpuCount"`
	MemoryMB    int               `json:"memoryMB"`
	VsockCID    int               `json:"vsockCID"`
	EnvdVersion    string            `json:"envdVersion"`
	BootMS         int64             `json:"bootMs"`
	TaintedSources []string          `json:"taintedSources,omitempty"`
	Metadata       map[string]string `json:"metadata,omitempty"`
}

// CommandResult captures command output executed inside a sandbox over AF_VSOCK.
type CommandResult struct {
	Stdout     string `json:"stdout"`
	DurationMS int64  `json:"durationMs"`
}

// VerifyResponse returns the sealed CleanDelta summary and 5-second VerifiedContract.
type VerifyResponse struct {
	Delta    kernel.CleanDelta       `json:"delta"`
	Contract kernel.VerifiedContract `json:"contract"`
}

// FileDiff holds a human-readable unified diff for one changed workspace file.
type FileDiff struct {
	Path      string `json:"path"`
	Operation string `json:"operation"`
	Diff      string `json:"diff"`
}

type managedSession struct {
	info        SandboxInfo
	vmCfg       hypervisor.VMConfig
	snapshotDir string
	workspace   *snapshot.OverlayWorkspace
	engine      *kernel.Engine
	cursor      kernel.Cursor
	gateway     *proxy.Gateway
	stopGateway func(context.Context) error
	instance    *hypervisor.Instance
	vsockPath   string
	ownsRepo    bool // true for ephemeral template-only E2B sandboxes

	lastDelta    *kernel.CleanDelta
	lastContract *kernel.VerifiedContract
}

// Manager orchestrates concurrent MicroVMs, parallel CoW forks, clean verification, and WAL-safe apply.
type Manager struct {
	KernelPath string
	RootfsPath string
	MemoryFile string
	Policy     proxy.PolicyFile
	Driver     hypervisor.Driver
	Approvals  *proxy.ApprovalBroker
	Tasks      *TaskStore
	WAL        *wal.Store
	Signer     *pqc.Signer
	V2         *SpineHub

	mu       sync.Mutex
	nextCID  int
	sessions map[string]*managedSession
}

// NewManager creates a multi-sandbox MicroVM manager and runs WAL crash recovery on startup.
func NewManager(kernelPath, rootfsPath, memoryFile string) *Manager {
	if memoryFile == "" {
		memoryFile = filepath.Join(os.TempDir(), "agentvmd-dead-ends.json")
	}
	walDir := filepath.Join(filepath.Dir(memoryFile), "agentvmd-wal")
	walStore, _ := wal.NewStore(walDir)
	if walStore != nil {
		if recovered, err := walStore.RecoverAll(); err == nil && len(recovered) > 0 {
			fmt.Printf("[agentvmd] WAL crash recovery resolved %d interrupted transaction(s)\n", len(recovered))
		}
	}
	// Upgrade safety: also recover any interrupted v1.7 transactions left in the historical default /tmp WAL root.
	legacyWALDir := filepath.Join(os.TempDir(), "agentvmd-wal")
	if filepath.Clean(legacyWALDir) != filepath.Clean(walDir) {
		if _, err := os.Stat(legacyWALDir); err == nil {
			if legacyStore, lErr := wal.NewStore(legacyWALDir); lErr == nil {
				if recovered, rErr := legacyStore.RecoverAll(); rErr == nil && len(recovered) > 0 {
					fmt.Printf("[agentvmd] legacy WAL recovery (%s) resolved %d interrupted transaction(s)\n", legacyWALDir, len(recovered))
				}
			}
		}
	}
	return &Manager{
		KernelPath: kernelPath,
		RootfsPath: rootfsPath,
		MemoryFile: memoryFile,
		Driver:     &hypervisor.CloudHypervisorDriver{},
		Approvals:  proxy.NewApprovalBroker(60 * time.Second),
		Tasks:      NewTaskStore(filepath.Join(filepath.Dir(memoryFile), "agentvmd-tasks.json")),
		WAL:        walStore,
		nextCID:    3,
		sessions:   make(map[string]*managedSession),
	}
}

// Create starts a new hardware-isolated MicroVM sandbox.
func (m *Manager) Create(ctx context.Context, req CreateRequest) (SandboxInfo, error) {
	return m.spawn(ctx, req, "", "")
}

// Fork clones a running sandbox's current OverlayFS upper layer into a brand-new parallel MicroVM.
// Parent and child can explore competing approaches simultaneously without interfering with each other.
func (m *Manager) Fork(ctx context.Context, parentID string) (SandboxInfo, error) {
	m.mu.Lock()
	parent, ok := m.sessions[parentID]
	if !ok {
		m.mu.Unlock()
		return SandboxInfo{}, ErrSandboxNotFound
	}
	parentInfo := parent.info
	parentUpper := filepath.Join(parent.workspace.SessionDir, "upper")
	m.mu.Unlock()

	req := CreateRequest{
		TemplateID: parentInfo.TemplateID,
		RepoDir:    parentInfo.RepoDir,
		Metadata:   cloneMap(parentInfo.Metadata),
		Timeout:    int(time.Until(parentInfo.EndAt).Seconds()),
	}
	return m.spawn(ctx, req, parentID, parentUpper)
}

func (m *Manager) spawn(ctx context.Context, req CreateRequest, parentID string, cloneUpperFrom string) (SandboxInfo, error) {
	id := "sbx-" + randomHex(6)
	if req.TemplateID == "" {
		req.TemplateID = "dev-alpine"
	}
	timeoutSec := req.Timeout
	if timeoutSec <= 0 {
		timeoutSec = 600
	}

	sessionDir := filepath.Join(os.TempDir(), "agentvmd-"+id)
	repoDir := req.RepoDir
	ownsRepo := false
	if strings.TrimSpace(repoDir) == "" {
		repoDir = filepath.Join(sessionDir, "ephemeral-base")
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			return SandboxInfo{}, err
		}
		ownsRepo = true
	} else {
		abs, err := filepath.Abs(repoDir)
		if err != nil {
			return SandboxInfo{}, err
		}
		repoDir = abs
	}

	// If forking from an existing sandbox, copy parent's upper/ (including OverlayFS whiteouts) BEFORE mounting.
	if cloneUpperFrom != "" {
		dstUpper := filepath.Join(sessionDir, "upper")
		if err := os.MkdirAll(dstUpper, 0o755); err != nil {
			return SandboxInfo{}, err
		}
		// cp -a preserves OverlayFS 0/0 character-device whiteouts accurately on Linux.
		cpCmd := exec.CommandContext(ctx, "cp", "-a", cloneUpperFrom+"/.", dstUpper+"/")
		if out, err := cpCmd.CombinedOutput(); err != nil {
			_ = os.RemoveAll(sessionDir)
			return SandboxInfo{}, fmt.Errorf("clone parent upper layer: %w (%s)", err, strings.TrimSpace(string(out)))
		}
	}

	ws := &snapshot.OverlayWorkspace{
		SessionID:  id,
		RepoDir:    repoDir,
		SessionDir: sessionDir,
	}
	store := &snapshot.OverlayStore{Workspace: ws}
	allowHosts := append(append([]string(nil), m.Policy.AllowHosts...), req.AllowHosts...)
	inferenceHosts := append(append([]string(nil), m.Policy.InferenceHosts...), req.InferenceHosts...)
	gw := proxy.NewGateway(allowHosts, inferenceHosts, m.Policy.ToRules())
	gw.Broker = m.Approvals
	gw.ConfigureTaint(m.Policy.TaintAllowedHosts)
	tainted := detectTaintedFiles(repoDir, m.Policy.TaintedPaths)
	gw.MarkTainted(id, tainted)
	mem := &snapshot.FileMemoryStore{Path: m.MemoryFile}
	eng := &kernel.Engine{
		Store:  store,
		Probes: &snapshot.DeterministicProbes{ProtectedPaths: []string{".git", ".env"}},
		Outbox: gw,
		Memory: mem,
	}

	cursor, err := eng.Checkout(ctx)
	if err != nil {
		_ = os.RemoveAll(sessionDir)
		return SandboxInfo{}, fmt.Errorf("checkout overlay: %w", err)
	}

	vsockPath := filepath.Join(sessionDir, "ch.vsock")
	stopGW, err := gw.ServeUnixSocket(id, vsockPath+"_8080")
	if err != nil {
		_ = ws.UnmountAndDiscard()
		return SandboxInfo{}, err
	}

	m.mu.Lock()
	cid := m.nextCID
	m.nextCID++
	m.mu.Unlock()

	vmCfg := hypervisor.VMConfig{
		SessionID:      id,
		KernelPath:     m.KernelPath,
		RootfsPath:     m.RootfsPath,
		SharedDir:      cursor.WorkDir,
		APISocketPath:  filepath.Join(sessionDir, "clh-api.sock"),
		VirtioFSSocket: filepath.Join(sessionDir, "virtiofs.sock"),
		VsockSocket:    vsockPath,
		ConsoleLogPath: filepath.Join(sessionDir, "console.log"),
		CPUs:           2,
		MemoryMB:       512,
		VsockCID:       cid,
	}

	bootStart := time.Now()
	// Use context.Background() for the long-lived VM processes so they outlive the HTTP Create/Fork request.
	inst, err := m.Driver.Start(context.Background(), vmCfg)
	if err != nil {
		_ = stopGW(context.Background())
		_ = ws.UnmountAndDiscard()
		return SandboxInfo{}, err
	}
	if err := m.Driver.WaitReady(ctx, inst, "AGENTVM_GUEST_READY", 15*time.Second); err != nil {
		_ = m.Driver.Stop(context.Background(), inst)
		_ = stopGW(context.Background())
		_ = ws.UnmountAndDiscard()
		return SandboxInfo{}, err
	}
	bootMS := time.Since(bootStart).Milliseconds()

	now := time.Now().UTC()
	info := SandboxInfo{
		SandboxID:   id,
		ParentID:    parentID,
		TemplateID:  req.TemplateID,
		Alias:       req.Alias,
		RepoDir:     repoDir,
		State:       "running",
		StartedAt:   now,
		EndAt:       now.Add(time.Duration(timeoutSec) * time.Second),
		CPUCount:    vmCfg.CPUs,
		MemoryMB:    vmCfg.MemoryMB,
		VsockCID:    cid,
		EnvdVersion:    "agentvm-vsockd-0.2",
		BootMS:         bootMS,
		TaintedSources: tainted,
		Metadata:       req.Metadata,
	}

	sess := &managedSession{
		info:        info,
		vmCfg:       vmCfg,
		workspace:   ws,
		engine:      eng,
		cursor:      cursor,
		gateway:     gw,
		stopGateway: stopGW,
		instance:    inst,
		vsockPath:   vsockPath,
		ownsRepo:    ownsRepo,
	}

	m.mu.Lock()
	m.sessions[id] = sess
	m.mu.Unlock()
	return info, nil
}

// Pause freezes the MicroVM, saves its full memory & device snapshot to disk,
// and stops the hypervisor process so it consumes 0 CPU and 0 RAM while hibernated.
func (m *Manager) Pause(ctx context.Context, id string) (SandboxInfo, error) {
	m.mu.Lock()
	sess, ok := m.sessions[id]
	if !ok {
		m.mu.Unlock()
		return SandboxInfo{}, ErrSandboxNotFound
	}
	if sess.info.State == "paused" {
		info := sess.info
		m.mu.Unlock()
		return info, nil
	}
	inst := sess.instance
	snapDir := filepath.Join(sess.workspace.SessionDir, "snapshot")
	m.mu.Unlock()

	_ = os.RemoveAll(snapDir)
	if err := m.Driver.PauseAndSnapshot(ctx, inst, snapDir); err != nil {
		return SandboxInfo{}, err
	}

	m.mu.Lock()
	sess.instance = nil
	sess.snapshotDir = snapDir
	sess.info.State = "paused"
	info := sess.info
	m.mu.Unlock()
	return info, nil
}

// Resume restores a paused MicroVM from its memory snapshot in ~60ms and rebinds virtio-fs.
func (m *Manager) Resume(ctx context.Context, id string) (SandboxInfo, error) {
	m.mu.Lock()
	sess, ok := m.sessions[id]
	if !ok {
		m.mu.Unlock()
		return SandboxInfo{}, ErrSandboxNotFound
	}
	if sess.info.State == "running" && sess.instance != nil {
		info := sess.info
		m.mu.Unlock()
		return info, nil
	}
	cfg := sess.vmCfg
	snapDir := sess.snapshotDir
	m.mu.Unlock()

	start := time.Now()
	// Use context.Background() so the restored VM outlives the HTTP Resume request.
	inst, err := m.Driver.Restore(context.Background(), cfg, snapDir)
	if err != nil {
		return SandboxInfo{}, err
	}

	// Re-establish FUSE session with the freshly restarted virtiofsd process (~2ms).
	var remountOut bytes.Buffer
	client := &vsock.Client{SocketPath: cfg.VsockSocket}
	_ = client.Exec(ctx, 5000, "umount -l /workspace 2>/dev/null || true; mount -t virtiofs workspace /workspace", &remountOut)

	restoreMS := time.Since(start).Milliseconds()

	m.mu.Lock()
	sess.instance = inst
	sess.info.State = "running"
	sess.info.BootMS = restoreMS
	info := sess.info
	m.mu.Unlock()
	return info, nil
}

// Exec runs a shell command inside a running sandbox over AF_VSOCK (auto-resuming if paused).
func (m *Manager) Exec(ctx context.Context, id string, cmd string, cwd string) (CommandResult, error) {
	m.mu.Lock()
	sess, ok := m.sessions[id]
	if !ok {
		m.mu.Unlock()
		return CommandResult{}, ErrSandboxNotFound
	}
	isPaused := sess.info.State == "paused"
	m.mu.Unlock()

	if isPaused {
		if _, err := m.Resume(ctx, id); err != nil {
			return CommandResult{}, fmt.Errorf("auto-resume paused sandbox: %w", err)
		}
	}
	if strings.TrimSpace(cwd) == "" {
		cwd = "/workspace"
	}

	fullCmd := fmt.Sprintf(
		"export HTTP_PROXY=http://127.0.0.1:8080 http_proxy=http://127.0.0.1:8080 NO_PROXY=127.0.0.1,localhost AGENTVM_GATEWAY=http://127.0.0.1:8080 && cd %q && %s 2>&1",
		cwd, cmd,
	)
	var out bytes.Buffer
	start := time.Now()
	client := &vsock.Client{SocketPath: sess.vsockPath}
	if err := client.Exec(ctx, 5000, fullCmd, &out); err != nil {
		return CommandResult{}, err
	}

	// Any execution invalidates previous verification cache.
	m.mu.Lock()
	sess.lastDelta = nil
	sess.lastContract = nil
	m.mu.Unlock()

	return CommandResult{
		Stdout:     out.String(),
		DurationMS: time.Since(start).Milliseconds(),
	}, nil
}

// ReadFile reads a file from the sandbox merged workspace safely.
func (m *Manager) ReadFile(id string, relPath string) ([]byte, error) {
	m.mu.Lock()
	sess, ok := m.sessions[id]
	m.mu.Unlock()
	if !ok {
		return nil, ErrSandboxNotFound
	}
	target, err := safeJoin(sess.cursor.WorkDir, relPath)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(target)
}

// WriteFile writes a file into the sandbox merged workspace safely.
func (m *Manager) WriteFile(id string, relPath string, body io.Reader) error {
	m.mu.Lock()
	sess, ok := m.sessions[id]
	m.mu.Unlock()
	if !ok {
		return ErrSandboxNotFound
	}
	target, err := safeJoin(sess.cursor.WorkDir, relPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	data, err := io.ReadAll(body)
	if err != nil {
		return err
	}
	if err := os.WriteFile(target, data, 0o644); err != nil {
		return err
	}
	m.mu.Lock()
	sess.lastDelta = nil
	sess.lastContract = nil
	m.mu.Unlock()
	return nil
}

// Diff computes unified line-by-line diffs between host RepoDir and the sandbox's projected changes.
func (m *Manager) Diff(ctx context.Context, id string) ([]FileDiff, error) {
	m.mu.Lock()
	sess, ok := m.sessions[id]
	m.mu.Unlock()
	if !ok {
		return nil, ErrSandboxNotFound
	}

	ignorePaths := []string{".git", "tmp", ".cache", "__pycache__", "node_modules"}
	files, err := sess.workspace.ExtractCleanChanges(ignorePaths)
	if err != nil {
		return nil, err
	}

	upperDir := filepath.Join(sess.workspace.SessionDir, "upper")
	diffs := make([]FileDiff, 0, len(files))
	for _, f := range files {
		rel := filepath.FromSlash(f.Path)
		oldPath := filepath.Join(sess.workspace.RepoDir, rel)
		newPath := filepath.Join(upperDir, rel)
		if f.Operation == "add" {
			oldPath = "/dev/null"
		} else if f.Operation == "delete" {
			newPath = "/dev/null"
		}
		cmd := exec.CommandContext(ctx, "diff", "-u", "--label", "a/"+f.Path, "--label", "b/"+f.Path, oldPath, newPath)
		out, _ := cmd.CombinedOutput() // diff exits 1 when files differ
		diffs = append(diffs, FileDiff{
			Path:      f.Path,
			Operation: f.Operation,
			Diff:      string(out),
		})
	}
	return diffs, nil
}

// Verify runs Clean-Room projection + deterministic verification on a fresh reconstructed directory.
func (m *Manager) Verify(ctx context.Context, id string, probeCmd string) (VerifyResponse, error) {
	m.mu.Lock()
	sess, ok := m.sessions[id]
	m.mu.Unlock()
	if !ok {
		return VerifyResponse{}, ErrSandboxNotFound
	}

	sess.engine.Probes = &snapshot.DeterministicProbes{
		VerifyCmd:      probeCmd,
		ProtectedPaths: []string{".git", ".env"},
		IsolatedExec: func(pctx context.Context, cleanDir string, verifyCmd string) (string, int, error) {
			return hypervisor.RunInCleanRoomVM(pctx, m.Driver, m.KernelPath, m.RootfsPath, cleanDir, verifyCmd)
		},
	}

	ignorePaths := []string{".git", "tmp", ".cache", "__pycache__", "node_modules"}
	delta, err := sess.engine.Project(ctx, sess.cursor, ignorePaths)
	if err != nil {
		return VerifyResponse{}, err
	}
	contract, err := sess.engine.VerifyClean(ctx, delta)
	if err != nil {
		return VerifyResponse{}, err
	}

	m.mu.Lock()
	sess.lastDelta = &delta
	sess.lastContract = &contract
	m.mu.Unlock()

	return VerifyResponse{Delta: delta, Contract: contract}, nil
}

// Apply atomically commits a previously verified sandbox to its host RepoDir using a crash-safe WAL.
// Multi-file filesystem commits are backed up before writing (all-or-nothing on crash), and every
// Outbox side-effect persists Point-A (IN_FLIGHT) before network I/O so crashes never cause silent double-sends.
func (m *Manager) Apply(ctx context.Context, id string, approver string, deltaDigest string, contractDigest string) (kernel.StateID, error) {
	m.mu.Lock()
	sess, ok := m.sessions[id]
	if !ok {
		m.mu.Unlock()
		return "", ErrSandboxNotFound
	}
	delta := sess.lastDelta
	contract := sess.lastContract
	m.mu.Unlock()

	if delta == nil || contract == nil {
		return "", ErrNotVerified
	}
	if !contract.HardChecksPassed() {
		return "", kernel.ErrChecksFailed
	}
	if contract.ResidualCount > 0 {
		return "", kernel.ErrNonZeroResidual
	}
	if deltaDigest != delta.Digest || contractDigest != contract.ContractDigest || contract.DeltaDigest != delta.Digest {
		return "", kernel.ErrApprovalMismatch
	}

	currentRoot, err := snapshot.ComputeDirStateID(sess.workspace.RepoDir)
	if err != nil {
		return "", err
	}
	if currentRoot != delta.BaseRoot {
		return "", kernel.ErrBaseRootMoved
	}
	if approver == "" {
		approver = "operator"
	}

	// Sign and verify the approval proof with hybrid Ed25519 + NIST FIPS 204 ML-DSA-65 post-quantum signature.
	var approvalSigStr string
	if m.Signer != nil {
		payload := pqc.ApprovalPayload(approver, deltaDigest, contractDigest)
		sig, err := m.Signer.Sign("agentvm-approval-v1", payload)
		if err != nil {
			return "", fmt.Errorf("pqc sign approval failed: %w", err)
		}
		if err := m.Signer.Verify("agentvm-approval-v1", payload, sig); err != nil {
			return "", fmt.Errorf("pqc self-verify approval failed: %w", err)
		}
		approvalSigStr = sig.Encode()
	} else {
		approvalSigStr = "unsigned-ephemeral"
	}

	// If WAL store is unavailable, fall back to direct kernel.Engine.Apply.
	if m.WAL == nil {
		proof := kernel.ApprovalProof{
			Approver:       approver,
			DeltaDigest:    deltaDigest,
			ContractDigest: contractDigest,
			Signature:      approvalSigStr,
			ApprovedAt:     time.Now().UTC(),
		}
		return sess.engine.Apply(ctx, id, *delta, *contract, proof)
	}

	// Phase 1: WAL PREPARING (fsync backups of all affected host files + staged Outbox records).
	txID := "tx-" + randomHex(6)
	tx, err := m.WAL.Begin(txID, id, sess.workspace.RepoDir, delta.BaseRoot, delta.Digest, delta.Files, delta.StagedActions)
	if err != nil {
		return "", fmt.Errorf("wal begin failed: %w", err)
	}
	tx.Signature = approvalSigStr

	// Phase 2: WAL APPLYING_FS -> multi-file host mutation (rolls back all files on any failure/crash).
	tx.State = wal.StateApplyingFS
	if err := m.WAL.Save(tx); err != nil {
		return "", err
	}
	newRoot, err := sess.workspace.ApplyToRepo(delta.Files)
	if err != nil {
		_ = m.WAL.RollbackFS(tx, "fs apply failed: "+err.Error())
		return "", fmt.Errorf("atomic workspace apply failed (rolled back cleanly): %w", err)
	}

	// Phase 3: WAL FS_COMMITTED (durable local point of no return).
	tx.State = wal.StateFSCommitted
	tx.NewRoot = newRoot
	if err := m.WAL.Save(tx); err != nil {
		return newRoot, err
	}

	// Phase 4: WAL DISPATCHING_OUTBOX with Point-A (IN_FLIGHT) fence per external action.
	if len(tx.Outbox) > 0 {
		tx.State = wal.StateDispatchingOutbox
		if err := m.WAL.Save(tx); err != nil {
			return newRoot, err
		}
		for i := range tx.Outbox {
			// Point A: durably persist IN_FLIGHT BEFORE writing bytes to external network.
			tx.Outbox[i].State = wal.OutboxInFlight
			tx.Outbox[i].UpdatedAt = time.Now().UTC()
			if err := m.WAL.Save(tx); err != nil {
				return newRoot, err
			}

			status, flushErr := sess.gateway.FlushOne(ctx, id, tx.Outbox[i].Action.ID)
			tx.Outbox[i].UpdatedAt = time.Now().UTC()
			if flushErr != nil {
				tx.Outbox[i].State = wal.OutboxFailed
				tx.Outbox[i].ReceiptStatus = status
				tx.Outbox[i].Error = flushErr.Error()
				tx.State = wal.StatePartialOutboxFailed
				tx.Error = flushErr.Error()
				_ = m.WAL.Save(tx)
				m.WAL.CleanupBackup(tx.TxID)
				return newRoot, fmt.Errorf("workspace committed (%s) but outbox action %s failed (tx=%s): %w", newRoot, tx.Outbox[i].Action.ID, tx.TxID, flushErr)
			}
			tx.Outbox[i].State = wal.OutboxDispatched
			tx.Outbox[i].ReceiptStatus = status
			if err := m.WAL.Save(tx); err != nil {
				return newRoot, err
			}
		}
	}

	// Phase 5: WAL COMMITTED -> clean up temporary backup files.
	tx.State = wal.StateCommitted
	if err := m.WAL.Save(tx); err != nil {
		return newRoot, err
	}
	m.WAL.CleanupBackup(tx.TxID)
	return newRoot, nil
}

// Delete stops a sandbox, frees its MicroVM/OverlayFS resources, and records rollback if unapplied.
func (m *Manager) Delete(ctx context.Context, id string) error {
	m.mu.Lock()
	sess, ok := m.sessions[id]
	if !ok {
		m.mu.Unlock()
		return ErrSandboxNotFound
	}
	delete(m.sessions, id)
	m.mu.Unlock()

	_ = m.Driver.Stop(ctx, sess.instance)
	if sess.stopGateway != nil {
		_ = sess.stopGateway(ctx)
	}
	_ = sess.engine.Rollback(ctx, sess.cursor, "sandbox deleted")
	if sess.ownsRepo {
		_ = os.RemoveAll(sess.info.RepoDir)
	}
	return nil
}

// List returns all running sandboxes sorted by start time.
func (m *Manager) List() []SandboxInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]SandboxInfo, 0, len(m.sessions))
	for _, s := range m.sessions {
		out = append(out, s.info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt.Before(out[j].StartedAt) })
	return out
}

// Get returns info for one sandbox.
func (m *Manager) Get(id string) (SandboxInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok {
		return SandboxInfo{}, ErrSandboxNotFound
	}
	return s.info, nil
}

// ShutdownAll cleanly tears down all active sandboxes on daemon exit.
func (m *Manager) ShutdownAll(ctx context.Context) {
	for _, s := range m.List() {
		_ = m.Delete(ctx, s.SandboxID)
	}
}

func safeJoin(root, rel string) (string, error) {
	cleaned := filepath.Clean(filepath.FromSlash(strings.TrimPrefix(rel, "/")))
	if strings.HasPrefix(cleaned, "..") {
		return "", fmt.Errorf("invalid path outside workspace: %q", rel)
	}
	return filepath.Join(root, cleaned), nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func cloneMap(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func detectTaintedFiles(repoDir string, patterns []string) []string {
	if len(patterns) == 0 {
		return nil
	}
	var matched []string
	for _, p := range patterns {
		clean := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(p)), "/")
		if clean == "" {
			continue
		}
		full := filepath.Join(repoDir, filepath.FromSlash(clean))
		if _, err := os.Stat(full); err == nil {
			matched = append(matched, clean)
		}
	}
	return matched
}
