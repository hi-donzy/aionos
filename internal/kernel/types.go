package kernel

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"
)

// StateID uniquely identifies an immutable workspace snapshot.
type StateID string

// Cursor tracks an active isolated exploration session branched from BaseRoot.
type Cursor struct {
	SessionID string
	BaseRoot  StateID
	Current   StateID
	Parent    StateID
	WorkDir   string
}

// FileChange represents a single net file mutation between base and head.
type FileChange struct {
	Path      string `json:"path"`
	Operation string `json:"operation"` // "add" | "modify" | "delete"
	SHA256    string `json:"sha256,omitempty"`
}

// StagedAction represents an intercepted external write action held in the Outbox.
type StagedAction struct {
	ID         string    `json:"id"`
	Method     string    `json:"method"`
	TargetHost string    `json:"target_host"`
	TargetPath string    `json:"target_path"`
	PayloadSum string    `json:"payload_sha256"`
	CreatedAt  time.Time `json:"created_at"`
}

// CleanDelta is the distilled net change after stripping ignored cache/temp paths.
// Its unexported seal prevents callers from forging a delta outside Project().
type CleanDelta struct {
	BaseRoot      StateID        `json:"base_root"`
	HeadState     StateID        `json:"head_state"`
	Files         []FileChange   `json:"files"`
	StagedActions []StagedAction `json:"staged_actions"`
	Digest        string         `json:"digest"`

	sealed bool
}

// ComputeDigest deterministically hashes the net file and outbox changes.
func (d *CleanDelta) ComputeDigest() string {
	h := sha256.New()
	fmt.Fprintf(h, "base=%s\n", d.BaseRoot)
	for _, f := range d.Files {
		fmt.Fprintf(h, "file:%s:%s:%s\n", f.Operation, f.Path, f.SHA256)
	}
	for _, a := range d.StagedActions {
		fmt.Fprintf(h, "outbox:%s:%s:%s:%s\n", a.ID, a.Method, a.TargetHost, a.PayloadSum)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ProbeResult captures one deterministic, non-LLM verification check.
type ProbeResult struct {
	Name    string `json:"name"`
	Passed  bool   `json:"passed"`
	Summary string `json:"summary"`
}

// VerifiedContract is the compact 5-second review summary produced ONLY after
// reconstructing CleanDelta on a fresh clean environment and running deterministic probes.
type VerifiedContract struct {
	BaseRoot       StateID       `json:"base_root"`
	DeltaDigest    string        `json:"delta_digest"`
	Checks         []ProbeResult `json:"checks"`
	FilesMutated   int           `json:"files_mutated"`
	StagedOutbox   int           `json:"staged_outbox"`
	ResidualCount  int           `json:"residual_count"` // Uncovered mutations; must be 0 for Apply
	ContractDigest string        `json:"contract_digest"`
	VerifiedAt     time.Time     `json:"verified_at"`

	cleanRoomProven bool
}

// HardChecksPassed returns true iff every deterministic probe passed.
func (c VerifiedContract) HardChecksPassed() bool {
	if len(c.Checks) == 0 {
		return false
	}
	for _, chk := range c.Checks {
		if !chk.Passed {
			return false
		}
	}
	return true
}

// ReadyToApply reports whether the contract satisfies all mechanical gates.
func (c VerifiedContract) ReadyToApply() bool {
	return c.cleanRoomProven && c.HardChecksPassed() && c.ResidualCount == 0
}

// ApprovalProof binds human or policy sign-off to one exact CleanDelta and VerifiedContract.
// Any subsequent workspace edit changes DeltaDigest and automatically invalidates this proof.
type ApprovalProof struct {
	Approver       string    `json:"approver"`
	DeltaDigest    string    `json:"delta_digest"`
	ContractDigest string    `json:"contract_digest"`
	Signature      string    `json:"signature"`
	ApprovedAt     time.Time `json:"approved_at"`
}

// FailureNote records why an exploration branch was rolled back so the agent does not loop.
type FailureNote struct {
	SessionID   string    `json:"session_id"`
	FailedState StateID   `json:"failed_state"`
	Reason      string    `json:"reason"`
	RecordedAt  time.Time `json:"recorded_at"`
}
