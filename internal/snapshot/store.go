package snapshot

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"github.com/hi-donzy/aionos/internal/kernel"
)

// OverlayStore adapts OverlayWorkspace to kernel.WorkspaceStore.
type OverlayStore struct {
	Workspace *OverlayWorkspace
}

func (s *OverlayStore) CurrentRoot(_ context.Context) (kernel.StateID, error) {
	return ComputeDirStateID(s.Workspace.RepoDir)
}

func (s *OverlayStore) Checkout(_ context.Context, base kernel.StateID) (kernel.Cursor, error) {
	merged, err := s.Workspace.Mount()
	if err != nil {
		return kernel.Cursor{}, err
	}
	return kernel.Cursor{
		SessionID: s.Workspace.SessionID,
		BaseRoot:  base,
		Current:   base + "-dirty",
		Parent:    base,
		WorkDir:   merged,
	}, nil
}

func (s *OverlayStore) Project(_ context.Context, _ kernel.Cursor, ignorePaths []string) ([]kernel.FileChange, error) {
	return s.Workspace.ExtractCleanChanges(ignorePaths)
}

func (s *OverlayStore) ReconstructClean(_ context.Context, _ kernel.StateID, files []kernel.FileChange) (string, func() error, error) {
	return s.Workspace.ReconstructClean(files)
}

func (s *OverlayStore) ApplyAtomic(_ context.Context, _ kernel.StateID, files []kernel.FileChange) (kernel.StateID, error) {
	return s.Workspace.ApplyToRepo(files)
}

func (s *OverlayStore) Discard(_ context.Context, _ kernel.Cursor) error {
	return s.Workspace.UnmountAndDiscard()
}

// ProbeExecutor runs verifyCmd inside an isolated clean-room MicroVM over cleanDir.
// Returns combined stdout/stderr, process exit code, and any infrastructure error.
type ProbeExecutor func(ctx context.Context, cleanDir string, verifyCmd string) (output string, exitCode int, err error)

// DeterministicProbes runs host-trusted, non-LLM checks on a clean reconstructed workspace.
// By default it is fail-closed: VerifyCmd MUST run via IsolatedExec inside an air-gapped MicroVM
// unless AllowUnsafeHostExec is explicitly set for local non-KVM unit testing.
type DeterministicProbes struct {
	// Optional deterministic verification command executed inside cleanDir (e.g., "pytest").
	VerifyCmd string
	// Paths that are forbidden from automatic apply (marks residual > 0 if touched).
	ProtectedPaths []string
	// Hardware-isolated executor that runs VerifyCmd inside a dedicated air-gapped Clean-Room MicroVM.
	IsolatedExec ProbeExecutor
	// Must remain false in production so untrusted agent code never runs on the host kernel.
	AllowUnsafeHostExec bool
}

func (p *DeterministicProbes) Verify(ctx context.Context, cleanDir string, files []kernel.FileChange) ([]kernel.ProbeResult, int, error) {
	var checks []kernel.ProbeResult
	residuals := 0

	// Probe 1: Path safety and protected-file boundary check.
	safe := true
	for _, f := range files {
		if strings.HasPrefix(f.Path, "..") || strings.HasPrefix(f.Path, "/") {
			safe = false
			residuals++
			continue
		}
		for _, prot := range p.ProtectedPaths {
			if f.Path == prot || strings.HasPrefix(f.Path, prot+"/") {
				residuals++
			}
		}
	}
	checks = append(checks, kernel.ProbeResult{
		Name:    "Boundary & Path Safety",
		Passed:  safe,
		Summary: fmt.Sprintf("%d net file(s) checked, %d residual(s)", len(files), residuals),
	})

	// Probe 2: Optional deterministic test/build command executed inside an air-gapped Clean-Room MicroVM.
	if strings.TrimSpace(p.VerifyCmd) != "" {
		var (
			outStr   string
			exitCode int
			runErr   error
		)
		if p.IsolatedExec != nil {
			outStr, exitCode, runErr = p.IsolatedExec(ctx, cleanDir, p.VerifyCmd)
		} else if p.AllowUnsafeHostExec {
			cmd := exec.CommandContext(ctx, "sh", "-c", p.VerifyCmd)
			cmd.Dir = cleanDir
			rawOut, err := cmd.CombinedOutput()
			outStr = string(rawOut)
			if err != nil {
				exitCode = 1
			}
		} else {
			return nil, residuals, fmt.Errorf("clean-room probe blocked (fail-closed): IsolatedExec MicroVM runner is required to execute %q safely", p.VerifyCmd)
		}

		if runErr != nil {
			return nil, residuals, runErr
		}
		summary := "PASSED (isolated air-gapped MicroVM)"
		passed := exitCode == 0
		if !passed {
			summary = fmt.Sprintf("FAILED (exit=%d): %s", exitCode, truncateOneLine(outStr, 140))
		}
		checks = append(checks, kernel.ProbeResult{
			Name:    "Clean-Room MicroVM Probe (" + p.VerifyCmd + ")",
			Passed:  passed,
			Summary: summary,
		})
	}

	return checks, residuals, nil
}

// FileMemoryStore monotonically persists rollback failure notes on the host.
type FileMemoryStore struct {
	Path string
	mu   sync.Mutex
}

func (m *FileMemoryStore) AppendFailure(_ context.Context, note kernel.FailureNote) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(m.Path), 0o755); err != nil {
		return err
	}
	notes, _ := m.readLocked()
	notes = append(notes, note)
	data, err := json.MarshalIndent(notes, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(m.Path, data, 0o644)
}

func (m *FileMemoryStore) ListFailures(_ context.Context, sessionID string) ([]kernel.FailureNote, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	all, err := m.readLocked()
	if err != nil {
		return nil, err
	}
	if sessionID == "" {
		return all, nil
	}
	var filtered []kernel.FailureNote
	for _, n := range all {
		if n.SessionID == sessionID {
			filtered = append(filtered, n)
		}
	}
	return filtered, nil
}

func (m *FileMemoryStore) readLocked() ([]kernel.FailureNote, error) {
	data, err := os.ReadFile(m.Path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var notes []kernel.FailureNote
	if err := json.Unmarshal(data, &notes); err != nil {
		return nil, err
	}
	return notes, nil
}

// LocalOutbox is a minimal in-memory OutboxGateway for Phase 1 local runs.
type LocalOutbox struct{}

func (LocalOutbox) Pending(string) []kernel.StagedAction                    { return nil }
func (LocalOutbox) Flush(context.Context, string, []kernel.StagedAction) error { return nil }
func (LocalOutbox) Drop(string)                                             {}

func truncateOneLine(s string, max int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
