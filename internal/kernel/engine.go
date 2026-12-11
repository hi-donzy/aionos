package kernel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

var (
	ErrUnsealedDelta      = errors.New("delta was not produced by Project")
	ErrNotCleanRoomProven = errors.New("contract was not verified in an isolated clean reconstruction")
	ErrNonZeroResidual    = errors.New("apply blocked: uncovered file mutations remain (residual > 0)")
	ErrChecksFailed       = errors.New("apply blocked: one or more deterministic checks failed")
	ErrApprovalMismatch   = errors.New("apply blocked: approval digest does not match verified delta (possible TOCTOU)")
	ErrBaseRootMoved      = errors.New("apply blocked: host workspace changed since clean verification")
)

// WorkspaceStore abstracts copy-on-write branching, projection, clean reconstruction, and atomic apply.
type WorkspaceStore interface {
	CurrentRoot(ctx context.Context) (StateID, error)
	Checkout(ctx context.Context, base StateID) (Cursor, error)
	Project(ctx context.Context, cursor Cursor, ignorePaths []string) ([]FileChange, error)
	ReconstructClean(ctx context.Context, base StateID, files []FileChange) (cleanDir string, cleanup func() error, err error)
	ApplyAtomic(ctx context.Context, base StateID, files []FileChange) (StateID, error)
	Discard(ctx context.Context, cursor Cursor) error
}

// ProbeRunner executes host-trusted, read-only, deterministic verification checks on a clean directory.
// Implementations MUST NOT invoke an LLM inside Verify.
type ProbeRunner interface {
	Verify(ctx context.Context, cleanDir string, files []FileChange) (checks []ProbeResult, residualCount int, err error)
}

// OutboxGateway holds intercepted external writes until Apply is authorized.
type OutboxGateway interface {
	Pending(sessionID string) []StagedAction
	Flush(ctx context.Context, sessionID string, actions []StagedAction) error
	Drop(sessionID string)
}

// MemoryStore preserves rollback failure notes across workspace rewinds.
type MemoryStore interface {
	AppendFailure(ctx context.Context, note FailureNote) error
	ListFailures(ctx context.Context, sessionID string) ([]FailureNote, error)
}

// Engine enforces the 5-primitive lifecycle: Checkout -> Step -> Project -> VerifyClean -> Apply/Rollback.
type Engine struct {
	Store  WorkspaceStore
	Probes ProbeRunner
	Outbox OutboxGateway
	Memory MemoryStore
}

// Checkout creates an isolated writable branch from the current host root.
func (e *Engine) Checkout(ctx context.Context) (Cursor, error) {
	root, err := e.Store.CurrentRoot(ctx)
	if err != nil {
		return Cursor{}, err
	}
	return e.Store.Checkout(ctx, root)
}

// Project strips ignored temporary/cache paths and returns a sealed CleanDelta.
func (e *Engine) Project(ctx context.Context, cursor Cursor, ignorePaths []string) (CleanDelta, error) {
	files, err := e.Store.Project(ctx, cursor, ignorePaths)
	if err != nil {
		return CleanDelta{}, err
	}
	delta := CleanDelta{
		BaseRoot:      cursor.BaseRoot,
		HeadState:     cursor.Current,
		Files:         files,
		StagedActions: e.Outbox.Pending(cursor.SessionID),
		sealed:        true,
	}
	delta.Digest = delta.ComputeDigest()
	return delta, nil
}

// VerifyClean reconstructs CleanDelta on top of BaseRoot in a fresh clean directory
// and runs host-trusted deterministic probes. Dirty exploration workspaces are never trusted.
func (e *Engine) VerifyClean(ctx context.Context, delta CleanDelta) (VerifiedContract, error) {
	if !delta.sealed || delta.Digest != delta.ComputeDigest() {
		return VerifiedContract{}, ErrUnsealedDelta
	}

	cleanDir, cleanup, err := e.Store.ReconstructClean(ctx, delta.BaseRoot, delta.Files)
	if err != nil {
		return VerifiedContract{}, fmt.Errorf("clean reconstruction failed: %w", err)
	}
	defer cleanup()

	checks, residuals, err := e.Probes.Verify(ctx, cleanDir, delta.Files)
	if err != nil {
		return VerifiedContract{}, fmt.Errorf("probe execution failed: %w", err)
	}

	contract := VerifiedContract{
		BaseRoot:        delta.BaseRoot,
		DeltaDigest:     delta.Digest,
		Checks:          checks,
		FilesMutated:    len(delta.Files),
		StagedOutbox:    len(delta.StagedActions),
		ResidualCount:   residuals,
		VerifiedAt:      time.Now().UTC(),
		cleanRoomProven: true,
	}
	contract.ContractDigest = hashContract(contract)
	return contract, nil
}

// Apply atomically commits a clean-room-verified delta to the host workspace and flushes Outbox actions.
func (e *Engine) Apply(ctx context.Context, sessionID string, delta CleanDelta, contract VerifiedContract, proof ApprovalProof) (StateID, error) {
	if !delta.sealed || delta.Digest != delta.ComputeDigest() {
		return "", ErrUnsealedDelta
	}
	if !contract.cleanRoomProven {
		return "", ErrNotCleanRoomProven
	}
	if !contract.HardChecksPassed() {
		return "", ErrChecksFailed
	}
	if contract.ResidualCount > 0 {
		return "", ErrNonZeroResidual
	}
	if proof.DeltaDigest != delta.Digest || proof.ContractDigest != contract.ContractDigest || contract.DeltaDigest != delta.Digest {
		return "", ErrApprovalMismatch
	}

	currentRoot, err := e.Store.CurrentRoot(ctx)
	if err != nil {
		return "", err
	}
	if currentRoot != delta.BaseRoot {
		return "", ErrBaseRootMoved
	}

	newRoot, err := e.Store.ApplyAtomic(ctx, delta.BaseRoot, delta.Files)
	if err != nil {
		return "", fmt.Errorf("atomic workspace apply failed: %w", err)
	}
	if len(delta.StagedActions) > 0 {
		if err := e.Outbox.Flush(ctx, sessionID, delta.StagedActions); err != nil {
			return newRoot, fmt.Errorf("workspace applied (%s) but outbox flush partially failed: %w", newRoot, err)
		}
	}
	return newRoot, nil
}

// Rollback discards the dirty sandbox environment while monotonically preserving the failure reason.
func (e *Engine) Rollback(ctx context.Context, cursor Cursor, reason string) error {
	e.Outbox.Drop(cursor.SessionID)
	if err := e.Store.Discard(ctx, cursor); err != nil {
		return fmt.Errorf("discard workspace failed: %w", err)
	}
	return e.Memory.AppendFailure(ctx, FailureNote{
		SessionID:   cursor.SessionID,
		FailedState: cursor.Current,
		Reason:      reason,
		RecordedAt:  time.Now().UTC(),
	})
}

func hashContract(c VerifiedContract) string {
	h := sha256.New()
	fmt.Fprintf(h, "base=%s|delta=%s|residuals=%d\n", c.BaseRoot, c.DeltaDigest, c.ResidualCount)
	for _, chk := range c.Checks {
		fmt.Fprintf(h, "chk:%s:%t\n", chk.Name, chk.Passed)
	}
	return hex.EncodeToString(h.Sum(nil))
}
