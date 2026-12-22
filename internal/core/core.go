package core

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/gate"
	"github.com/hi-donzy/aionos/internal/judge"
	aioslog "github.com/hi-donzy/aionos/internal/log"
	"github.com/hi-donzy/aionos/internal/ring"
	"github.com/hi-donzy/aionos/internal/tree"
)

var (
	ErrUnenrolledRing         = errors.New("core: Ring device public key not enrolled")
	ErrInvalidGoal            = errors.New("core: invalid goal")
	ErrGoalConflict           = errors.New("core: incompatible rebinding of existing goal contract")
	ErrUnknownGoal            = errors.New("core: unknown Goal")
	ErrUnknownBox             = errors.New("core: unknown Box branch")
	ErrUnknownCandidate       = errors.New("core: unknown candidate branch")
	ErrDiffDigestMismatch     = tree.ErrDiffDigestMismatch
	ErrProposalMismatch       = errors.New("core: Proof does not match current candidate proposal")
	ErrHandoffClearanceDenied = errors.New("core: incoming model clearance is lower than task taint watermark")
	ErrApprovalConsumed       = errors.New("core: single-use approvalID already consumed")
	ErrBaseMoved              = errors.New("core: base revision moved (ABA or concurrent commit)")
	ErrUnsafeWorkDir          = errors.New("core: WorkDir must be non-empty and strictly disjoint from BaseDir")
	ErrScarPersistence        = errors.New("core: failed to persist Scar to ledger")
	ErrSpineClosed            = errors.New("core: spine closed")
	ErrUnknownTx              = errors.New("core: unknown committed txID")
	ErrBoxSessionConflict     = errors.New("core: box or gate session already active")
)

// HandoffRequest transfers task ownership from Model A to Model B without resetting budget,
// taint watermark, or losing Scars/Facts.
type HandoffRequest struct {
	GoalID      string `json:"goal_id"`
	FromAgent   string `json:"from_agent"`
	ToAgent     string `json:"to_agent"`
	ToClearance int    `json:"to_clearance"`
	NewBranchID string `json:"new_branch_id"`
	ImageName   string `json:"image_name"`
}

// HandoffReceipt records a completed durable model handoff.
type HandoffReceipt struct {
	GoalID         string `json:"goal_id"`
	FromAgent      string `json:"from_agent"`
	ToAgent        string `json:"to_agent"`
	Generation     int    `json:"generation"`
	NewBranchID    string `json:"new_branch_id"`
	MemoryDir      string `json:"memory_dir"`
	TaintWatermark int    `json:"taint_watermark"`
	StepsRemaining int    `json:"steps_remaining"`
	LogCursorSeq   uint64 `json:"log_cursor_seq"`
}

// Candidate caches a Judge-verified proposal waiting for Ring's sovereign Seal.
type Candidate struct {
	GoalDigest   string
	GoalDigests  []string
	BranchID     string
	GoalID       string
	BranchGen    uint64
	SourceGens   map[string]uint64
	ComposedFrom []string // Non-empty for Axiom 7 ordered composite candidates P1 ⊕ P2
	Diffs        []tree.FileDiff
	Drafts       []gate.Draft
	Rules        judge.RuleSuite
	HasRules     bool
	Proof        judge.Proof
	ReadSet      []string `json:"read_set,omitempty"`
	ReadSetKnown bool     `json:"read_set_known"`
}

// CandidateSummary is the read-only view of a verified candidate awaiting a Ring Seal.
type CandidateSummary struct {
	BranchID     string      `json:"branch_id"`
	GoalID       string      `json:"goal_id"`
	ComposedFrom []string    `json:"composed_from,omitempty"`
	Proof        judge.Proof `json:"proof"`
	ReadSet      []string    `json:"read_set,omitempty"`
	ReadSetKnown bool        `json:"read_set_known"`
}

// CollapseResult reports the durable outcome of Beat 4 (Collapse / commit M).
type CollapseResult struct {
	TxID        string            `json:"tx_id,omitempty"`
	NewRevision string            `json:"new_revision,omitempty"`
	NewBase     string            `json:"new_base"`
	Receipts    map[string]string `json:"receipts,omitempty"`
	Errors      map[string]string `json:"delivery_errors,omitempty"`
}

// Spine implements Core: the zero-LLM deterministic hub orchestrating Ring, Gate, Box, Judge, Tree, and Log.
// Lock ordering is strictly: branchOpLock -> Spine.mu -> Tree.mu (and dispatchMu -> Spine.mu).
type branchLockEntry struct {
	mu   sync.Mutex
	refs int
}

type Spine struct {
	Tree  *tree.Store
	Log   *aioslog.Ledger
	Gate  *gate.Airlock
	Judge *judge.Verifier

	VMDriver        box.Driver
	ContainerDriver box.Driver
	GateURL         string

	progressMu     sync.Mutex
	branchProgress map[string]*branchProgressRecord

	// dispatchMu serializes DispatchPending and Close calls; lock order is strictly dispatchMu -> mu.
	dispatchMu sync.Mutex

	mu                    sync.Mutex
	closed                bool
	branchOpLocks         map[string]*branchLockEntry
	rings                 map[string]ring.PublicIdentity
	goals                 map[string]ring.Goal
	goalContracts         map[string]string
	goalMeters            map[string]*box.Meter
	goalTaint             map[string]int
	goalAgent             map[string]string
	goalGen               map[string]int
	goalActiveBox         map[string]string
	boxes                 map[string]*box.Instance
	boxGoals              map[string]string
	boxGateTokens         map[string]string
	ephemeralGateSessions map[string]bool
	handoffReserved       map[string]bool
	issueBoxGateToken     func(boxID, workDir string) string
	revokeBoxGateToken    func(token string)
	nextBranchGen         uint64
	branchGen             map[string]uint64
	branchForkRev         map[string]string
	branchForkBase        map[string]string
	candidates            map[string]Candidate
	authorizedPermits     map[string]gate.ReleasePermit
	actionPrereqs         map[string][]string
	consumedApprovals     map[string]string
	txReceipts            map[string]CollapseResult
	txObligations         map[string][]string
	clock                 func() time.Time
}

// Config wires the deterministic Spine components.
type Config struct {
	BaseDir            string
	WorkDir            string
	GateURL            string
	IssueBoxGateToken  func(boxID, workDir string) string
	RevokeBoxGateToken func(token string)
	VMDriver           box.Driver
	ContainerDriver    box.Driver
	JudgeRunner        judge.CleanRoomRunner
}

// New initializes a complete 7-module AIOS Spine (Core + Gate + Judge + Tree + Log).
// Startup order strictly subordinates Tree WAL reconciliation to Log COMMITTED linearization M.
func New(cfg Config) (*Spine, error) {
	baseDir, workDir, err := validateDisjointDirs(cfg.BaseDir, cfg.WorkDir)
	if err != nil {
		return nil, err
	}
	lg, err := aioslog.Open(filepath.Join(workDir, "log", "ledger.jsonl"))
	if err != nil {
		return nil, err
	}
	logEntries := lg.List()
	committedWalTxIDs := make(map[string]bool)
	for _, e := range logEntries {
		if e.Kind == aioslog.KindCommitted && e.WalTxID != "" {
			committedWalTxIDs[e.WalTxID] = true
		}
	}
	tr, err := tree.NewWithCommittedWAL(baseDir, filepath.Join(workDir, "tree"), committedWalTxIDs)
	if err != nil {
		_ = lg.Close()
		return nil, err
	}
	gt, err := gate.New(lg, filepath.Join(workDir, "gate-cas"))
	if err != nil {
		_ = lg.Close()
		return nil, err
	}
	jg, err := judge.LoadOrCreate(filepath.Join(workDir, "judge", "judge.key"), cfg.JudgeRunner)
	if err != nil {
		_ = lg.Close()
		return nil, err
	}
	cDriver := cfg.ContainerDriver
	if cDriver == nil && cfg.VMDriver == nil {
		// Fail closed by default (AllowHostFS: false) so untrusted workloads never see host '/'.
		cDriver = &box.ContainerDriver{}
	}
	sp := &Spine{
		Tree:                  tr,
		Log:                   lg,
		Gate:                  gt,
		Judge:                 jg,
		VMDriver:              cfg.VMDriver,
		ContainerDriver:       cDriver,
		GateURL:               cfg.GateURL,
		branchProgress:        make(map[string]*branchProgressRecord),
		branchOpLocks:         make(map[string]*branchLockEntry),
		rings:                 make(map[string]ring.PublicIdentity),
		goals:                 make(map[string]ring.Goal),
		goalContracts:         make(map[string]string),
		goalMeters:            make(map[string]*box.Meter),
		goalTaint:             make(map[string]int),
		goalAgent:             make(map[string]string),
		goalGen:               make(map[string]int),
		goalActiveBox:         make(map[string]string),
		boxes:                 make(map[string]*box.Instance),
		boxGoals:              make(map[string]string),
		boxGateTokens:         make(map[string]string),
		ephemeralGateSessions: make(map[string]bool),
		handoffReserved:       make(map[string]bool),
		issueBoxGateToken:     cfg.IssueBoxGateToken,
		revokeBoxGateToken:    cfg.RevokeBoxGateToken,
		branchGen:             make(map[string]uint64),
		branchForkRev:         make(map[string]string),
		branchForkBase:        make(map[string]string),
		candidates:            make(map[string]Candidate),
		authorizedPermits:     make(map[string]gate.ReleasePermit),
		actionPrereqs:         make(map[string][]string),
		consumedApprovals:     make(map[string]string),
		txReceipts:            make(map[string]CollapseResult),
		txObligations:         make(map[string][]string),
		clock:                 time.Now,
	}
	sp.recoverCommittedFromLog(logEntries)
	if err := sp.recoverBudgetsFromLog(logEntries); err != nil {
		_ = lg.Close()
		return nil, fmt.Errorf("recover goal budgets from log: %w", err)
	}
	// Gate may only issue a Point-A permit for an exact action authorized by Collapse (Proof + Seal)
	// and only after all preceding obligations in the same ordered transaction are ACKED.
	gt.VerifyPermit = func(actionID string, permit gate.ReleasePermit) error {
		sp.mu.Lock()
		expected, ok := sp.authorizedPermits[actionID]
		prereqs := append([]string(nil), sp.actionPrereqs[actionID]...)
		sp.mu.Unlock()
		if !ok {
			return fmt.Errorf("action %s has no dual-custody collapse authorization", actionID)
		}
		if expected != permit {
			return fmt.Errorf("permit mismatch for action %s", actionID)
		}
		for _, prereqID := range prereqs {
			dr, exists := sp.Gate.GetDraft(prereqID)
			if !exists || dr.Status != "ACKED" {
				status := "MISSING"
				if exists {
					status = dr.Status
				}
				return fmt.Errorf("prerequisite action %s for %s is not ACKED (status=%s)", prereqID, actionID, status)
			}
		}
		return nil
	}
	return sp, nil
}

func (s *Spine) recoverCommittedFromLog(entries []aioslog.Entry) {
	var maxRev uint64
	for _, e := range entries {
		if e.Kind != aioslog.KindCommitted {
			continue
		}
		if seq, ok := parseRevisionNum(e.Revision); ok && seq > maxRev {
			maxRev = seq
		}
		if e.ApprovalID != "" {
			s.consumedApprovals[e.ApprovalID] = e.TxID
		}
		var obIDs []string
		for _, ob := range e.Obligations {
			if ob.ActionID == "" {
				continue
			}
			obIDs = append(obIDs, ob.ActionID)
			s.authorizedPermits[ob.ActionID] = gate.ReleasePermit{
				ActionID:       ob.ActionID,
				ProposalDigest: ob.ProposalDigest,
				JudgeID:        ob.JudgeID,
				ProofSigHex:    ob.ProofSigHex,
				RingID:         ob.RingID,
				SealSigHex:     ob.SealSigHex,
				PolicyVersion:  ob.PolicyVersion,
				DisplayDigest:  ob.DisplayDigest,
			}
		}
		for i, obID := range obIDs {
			if i > 0 {
				s.actionPrereqs[obID] = append([]string(nil), obIDs[:i]...)
			}
		}
		if e.TxID != "" {
			receipts := make(map[string]string)
			errs := make(map[string]string)
			for _, obID := range obIDs {
				if dr, ok := s.Gate.GetDraft(obID); ok {
					switch dr.Status {
					case "ACKED":
						if dr.Receipt != "" {
							receipts[obID] = dr.Receipt
						}
					case "UNKNOWN", "CANCELLED", "ATTEMPTED":
						errs[obID] = fmt.Sprintf("action %s halted in status %s", obID, dr.Status)
					}
				}
			}
			s.txObligations[e.TxID] = obIDs
			s.txReceipts[e.TxID] = CollapseResult{
				TxID:        e.TxID,
				NewRevision: e.Revision,
				NewBase:     e.BaseState,
				Receipts:    receipts,
				Errors:      errs,
			}
		}
	}
	if maxRev > 0 {
		s.Tree.RestoreRevision(maxRev)
	}
}

func (s *Spine) nowUTC() time.Time {
	if s.clock != nil {
		return s.clock().Round(0).UTC()
	}
	return time.Now().Round(0).UTC()
}

func (s *Spine) attachMeterPersistence(goalID string, meter *box.Meter) {
	meter.SetPersistHook(func(ev box.MeterEvent) error {
		summary := fmt.Sprintf("budget %s goal=%s", ev.Op, goalID)
		if ev.StepID != "" {
			summary += " step=" + ev.StepID
		}
		if ev.HaltReason != "" {
			summary += ": " + ev.HaltReason
		}
		_, err := s.Log.Append(aioslog.Entry{
			Kind:      aioslog.KindBudget,
			TaskID:    goalID,
			BaseState: s.Tree.CurrentBase(),
			Summary:   summary,
			Budget: &aioslog.BudgetEvent{
				Op:         ev.Op,
				StepID:     ev.StepID,
				Steps:      ev.Steps,
				Tokens:     ev.Tokens,
				CostMicros: ev.CostMicros,
				DiskBytes:  ev.DiskBytes,
				HaltReason: ev.HaltReason,
			},
		})
		return err
	})
}

func (s *Spine) recoverBudgetsFromLog(entries []aioslog.Entry) error {
	for _, e := range entries {
		if e.Kind != aioslog.KindBudget {
			continue
		}
		if e.Budget == nil || strings.TrimSpace(e.TaskID) == "" {
			return fmt.Errorf("malformed budget log entry at seq %d", e.Seq)
		}
		b := e.Budget
		switch b.Op {
		case "bind":
			if strings.TrimSpace(b.ContractDigest) == "" ||
				b.MaxSteps <= 0 || b.MaxTokens <= 0 || b.MaxCostMicros <= 0 ||
				b.MaxWallTimeNS <= 0 || b.MaxDiskBytes <= 0 ||
				b.StartedAtUnixNano <= 0 || b.DeadlineUnixNano < b.StartedAtUnixNano {
				return fmt.Errorf("invalid budget bind entry for goal %s at seq %d", e.TaskID, e.Seq)
			}
			if existingDigest, exists := s.goalContracts[e.TaskID]; exists {
				if existingDigest != b.ContractDigest {
					return fmt.Errorf("conflicting budget bind contract for goal %s at seq %d", e.TaskID, e.Seq)
				}
				continue
			}
			q := box.Quota{
				MaxSteps:      b.MaxSteps,
				MaxTokens:     b.MaxTokens,
				MaxCostMicros: b.MaxCostMicros,
				MaxWallTime:   time.Duration(b.MaxWallTimeNS),
				MaxDiskBytes:  b.MaxDiskBytes,
			}
			startedAt := time.Unix(0, b.StartedAtUnixNano).UTC()
			deadline := time.Unix(0, b.DeadlineUnixNano).UTC()
			s.goalContracts[e.TaskID] = b.ContractDigest
			s.goalMeters[e.TaskID] = box.NewMeterAt(q, startedAt, deadline, s.nowUTC)
		case "reserve":
			meter := s.goalMeters[e.TaskID]
			if meter == nil {
				return fmt.Errorf("budget reserve without bound goal %s at seq %d", e.TaskID, e.Seq)
			}
			if err := meter.ReplayReserve(b.StepID, b.Steps, b.Tokens, b.CostMicros); err != nil {
				return fmt.Errorf("replay budget reserve for goal %s at seq %d: %w", e.TaskID, e.Seq, err)
			}
		case "settle":
			meter := s.goalMeters[e.TaskID]
			if meter == nil {
				return fmt.Errorf("budget settle without bound goal %s at seq %d", e.TaskID, e.Seq)
			}
			if err := meter.ReplaySettle(b.StepID, b.Tokens, b.CostMicros, b.DiskBytes); err != nil {
				return fmt.Errorf("replay budget settle for goal %s at seq %d: %w", e.TaskID, e.Seq, err)
			}
		case "consume":
			meter := s.goalMeters[e.TaskID]
			if meter == nil {
				return fmt.Errorf("budget consume without bound goal %s at seq %d", e.TaskID, e.Seq)
			}
			if err := meter.ReplayConsume(b.Steps, b.Tokens, b.CostMicros, b.DiskBytes); err != nil {
				return fmt.Errorf("replay budget consume for goal %s at seq %d: %w", e.TaskID, e.Seq, err)
			}
		case "halt":
			meter := s.goalMeters[e.TaskID]
			if meter == nil {
				return fmt.Errorf("budget halt without bound goal %s at seq %d", e.TaskID, e.Seq)
			}
			meter.ReplayHalt(b.HaltReason)
		default:
			return fmt.Errorf("unknown budget op %q for goal %s at seq %d", b.Op, e.TaskID, e.Seq)
		}
	}
	for goalID, meter := range s.goalMeters {
		s.attachMeterPersistence(goalID, meter)
	}
	return nil
}

func validateDisjointDirs(baseDir, workDir string) (string, string, error) {
	if strings.TrimSpace(baseDir) == "" || strings.TrimSpace(workDir) == "" {
		return "", "", fmt.Errorf("%w: baseDir=%q workDir=%q", ErrUnsafeWorkDir, baseDir, workDir)
	}
	canonBase, err := canonicalizeDirPath(baseDir)
	if err != nil {
		return "", "", fmt.Errorf("%w: resolve baseDir %q: %v", ErrUnsafeWorkDir, baseDir, err)
	}
	canonWork, err := canonicalizeDirPath(workDir)
	if err != nil {
		return "", "", fmt.Errorf("%w: resolve workDir %q: %v", ErrUnsafeWorkDir, workDir, err)
	}
	if canonBase == canonWork || isWithinDir(canonBase, canonWork) || isWithinDir(canonWork, canonBase) {
		return "", "", fmt.Errorf("%w: baseDir=%q overlaps workDir=%q", ErrUnsafeWorkDir, canonBase, canonWork)
	}
	return canonBase, canonWork, nil
}

func isWithinDir(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) && !filepath.IsAbs(rel))
}

func canonicalizeDirPath(p string) (string, error) {
	return canonicalizeDirPathDepth(p, 0)
}

func canonicalizeDirPathDepth(p string, depth int) (string, error) {
	if depth > 40 {
		return "", errors.New("too many levels of symbolic links")
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	abs = filepath.Clean(abs)
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return filepath.Clean(resolved), nil
	} else if !os.IsNotExist(err) {
		return "", err
	}
	var suffix []string
	cur := abs
	for {
		if info, lErr := os.Lstat(cur); lErr == nil && info.Mode()&os.ModeSymlink != 0 {
			target, rErr := os.Readlink(cur)
			if rErr != nil {
				return "", rErr
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(cur), target)
			}
			parts := make([]string, 0, 1+len(suffix))
			parts = append(parts, target)
			for i := len(suffix) - 1; i >= 0; i-- {
				parts = append(parts, suffix[i])
			}
			return canonicalizeDirPathDepth(filepath.Join(parts...), depth+1)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs, nil
		}
		suffix = append(suffix, filepath.Base(cur))
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := make([]string, 0, 1+len(suffix))
			parts = append(parts, filepath.Clean(resolved))
			for i := len(suffix) - 1; i >= 0; i-- {
				parts = append(parts, suffix[i])
			}
			return filepath.Clean(filepath.Join(parts...)), nil
		} else if !os.IsNotExist(err) {
			return "", err
		}
	}
}

func parseRevisionNum(rev string) (uint64, bool) {
	if !strings.HasPrefix(rev, "r") {
		return 0, false
	}
	n, err := strconv.ParseUint(strings.TrimPrefix(rev, "r"), 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// EnrollRing pairs an edge Ring device (watch, glasses, phone, CLI) using ONLY its public key (Axiom 5).
func (s *Spine) EnrollRing(pub ring.PublicIdentity) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rings[pub.RingID] = pub
}

// Close releases durable resources (such as the exclusive ledger file lock) held by this Spine
// and revokes all active Box proxy session credentials issued for this Spine.
func (s *Spine) Close() error {
	s.dispatchMu.Lock()
	defer s.dispatchMu.Unlock()

	s.mu.Lock()
	s.closed = true
	revokeFn := s.revokeBoxGateToken
	tokens := make([]string, 0, len(s.boxGateTokens))
	for id, tok := range s.boxGateTokens {
		if tok != "" {
			tokens = append(tokens, tok)
		}
		delete(s.boxGateTokens, id)
	}
	clear(s.ephemeralGateSessions)
	clear(s.handoffReserved)
	s.mu.Unlock()
	if revokeFn != nil {
		for _, tok := range tokens {
			revokeFn(tok)
		}
	}
	if s.Log != nil {
		return s.Log.Close()
	}
	return nil
}

// SetBoxGateTokenHooks configures callbacks used to mint and revoke per-Box Gate proxy session tokens.
func (s *Spine) SetBoxGateTokenHooks(issue func(boxID, workDir string) string, revoke func(token string)) {
	s.mu.Lock()
	s.issueBoxGateToken = issue
	s.revokeBoxGateToken = revoke
	s.mu.Unlock()
}

// AttachBoxGateToken associates an externally issued proxy session token with boxID so it is
// automatically revoked when boxID is pruned, discarded, replaced, or closed.
// Returns false if the Spine is already closed or arguments are empty.
func (s *Spine) AttachBoxGateToken(boxID, token string) bool {
	if boxID == "" || token == "" {
		return false
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return false
	}
	old := s.boxGateTokens[boxID]
	s.boxGateTokens[boxID] = token
	delete(s.ephemeralGateSessions, boxID)
	revokeFn := s.revokeBoxGateToken
	s.mu.Unlock()
	if old != "" && old != token && revokeFn != nil {
		revokeFn(old)
	}
	return true
}

// TryAttachBoxGateToken atomically binds token to boxID only when boxID is neither an active
// in-kernel Box nor already bound to a Gate session token. It never overwrites or revokes an
// existing active Box or session credential.
func (s *Spine) TryAttachBoxGateToken(boxID, token string) error {
	if boxID == "" || token == "" {
		return errors.New("core: boxID and token are required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrSpineClosed
	}
	if s.boxes[boxID] != nil || s.branchGen[boxID] != 0 || s.boxGateTokens[boxID] != "" || s.ephemeralGateSessions[boxID] || s.handoffReserved[boxID] {
		return ErrBoxSessionConflict
	}
	s.boxGateTokens[boxID] = token
	s.ephemeralGateSessions[boxID] = true
	return nil
}

// DetachBoxGateToken removes token from boxID if it is still the active bound token.
func (s *Spine) DetachBoxGateToken(boxID, token string) {
	if boxID == "" || token == "" {
		return
	}
	s.mu.Lock()
	if s.boxGateTokens[boxID] == token {
		delete(s.boxGateTokens, boxID)
		delete(s.ephemeralGateSessions, boxID)
	}
	s.mu.Unlock()
}

// BoxGateToken returns the active Gate proxy session token bound to boxID, if any.
func (s *Spine) BoxGateToken(boxID string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.boxGateTokens[boxID]
}

// BoxTaint returns the live taint watermark for a specific Box on this Spine,
// combining its Gate taint watermark and its owning Goal's monotonic taint watermark.
func (s *Spine) BoxTaint(boxID string) int {
	taint := 0
	s.mu.Lock()
	if gid, ok := s.boxGoals[boxID]; ok {
		if level := s.goalTaint[gid]; level > taint {
			taint = level
		}
	}
	var gateTaint int
	if s.Gate != nil {
		gateTaint = s.Gate.BoxTaint(boxID)
	}
	s.mu.Unlock()
	if gateTaint > taint {
		taint = gateTaint
	}
	return taint
}

// BoxTaintForToken atomically verifies under s.mu that the Spine is open and token is still
// the active Gate proxy credential bound to boxID, returning (taint, true) or (0, false) fail-closed.
// Reading Gate.BoxTaint under s.mu closes the TOCTOU window where ClearBoxTaint runs concurrently.
func (s *Spine) BoxTaintForToken(boxID, token string) (int, bool) {
	if boxID == "" || token == "" {
		return 0, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.boxGateTokens[boxID] != token {
		return 0, false
	}
	taint := 0
	if gid, ok := s.boxGoals[boxID]; ok {
		if level := s.goalTaint[gid]; level > taint {
			taint = level
		}
	}
	if s.Gate != nil {
		if bt := s.Gate.BoxTaint(boxID); bt > taint {
			taint = bt
		}
	}
	return taint, true
}

func (s *Spine) isActiveBoxGenLocked(boxID string, gen uint64) bool {
	if boxID == "" || gen == 0 {
		return false
	}
	if s.branchGen[boxID] != gen {
		return false
	}
	inst, ok := s.boxes[boxID]
	return ok && inst != nil
}

// BoxTaintForGen returns the live taint watermark for a specific Box generation.
// If the Spine is closed or (boxID, gen) is no longer the active Box instance,
// it fails closed with gate.TaintLocalOnly so tearing down or re-forking a Box
// can never expose a fail-open taint=0 window.
func (s *Spine) BoxTaintForGen(boxID string, gen uint64) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !s.isActiveBoxGenLocked(boxID, gen) {
		return gate.TaintLocalOnly
	}
	taint := 0
	if gid, ok := s.boxGoals[boxID]; ok {
		if level := s.goalTaint[gid]; level > taint {
			taint = level
		}
	}
	if s.Gate != nil {
		if bt := s.Gate.BoxTaint(boxID); bt > taint {
			taint = bt
		}
	}
	return taint
}

// BoxWorkDir returns the workspace directory of an active Box on this Spine.
func (s *Spine) BoxWorkDir(boxID string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if inst, ok := s.boxes[boxID]; ok && inst != nil && inst.Spec.WorkDir != "" {
		return inst.Spec.WorkDir, true
	}
	return "", false
}

// MaxLiveTaint returns the highest live taint watermark across active Box goals and Gate Boxes on this Spine.
func (s *Spine) MaxLiveTaint() int {
	maxTaint := 0
	s.mu.Lock()
	for _, gid := range s.boxGoals {
		if level := s.goalTaint[gid]; level > maxTaint {
			maxTaint = level
		}
	}
	s.mu.Unlock()
	if s.Gate != nil {
		if gt := s.Gate.MaxBoxTaint(); gt > maxTaint {
			maxTaint = gt
		}
	}
	return maxTaint
}

// ActiveBoxWorkDirs returns the workspace directories of currently active Boxes on this Spine.
func (s *Spine) ActiveBoxWorkDirs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.boxes))
	for _, inst := range s.boxes {
		if inst != nil && inst.Spec.WorkDir != "" {
			out = append(out, inst.Spec.WorkDir)
		}
	}
	return out
}

// Bind (Beat 1) registers a Goal from an enrolled Ring and configures Gate host allowlists.
func (s *Spine) Bind(g ring.Goal) error {
	if strings.TrimSpace(g.ID) == "" {
		return ErrInvalidGoal
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.rings[g.IssuedByRing]; !ok {
		return fmt.Errorf("%w: %s", ErrUnenrolledRing, g.IssuedByRing)
	}
	g.AllowedHosts = append([]string(nil), g.AllowedHosts...)
	g.Rules = cloneRuleSuite(g.Rules)
	digest := g.ContractDigest()
	if existing, exists := s.goals[g.ID]; exists {
		if existing.ContractDigest() != digest {
			return fmt.Errorf("%w: goal %s already bound with a different contract", ErrGoalConflict, g.ID)
		}
		return nil
	}
	if persistedDigest, exists := s.goalContracts[g.ID]; exists {
		if persistedDigest != digest {
			return fmt.Errorf("%w: goal %s already bound with a different contract", ErrGoalConflict, g.ID)
		}
		for _, h := range g.AllowedHosts {
			s.Gate.AllowHost(h, gate.TaintPublic)
		}
		s.goals[g.ID] = g
		if s.goalGen[g.ID] < 1 {
			s.goalGen[g.ID] = 1
		}
		if s.goalAgent[g.ID] == "" {
			s.goalAgent[g.ID] = "initial-agent"
		}
		return nil
	}
	nq := box.NormalizeQuota(g.Quota)
	startedAt := s.nowUTC()
	startNano := startedAt.UnixNano()
	if startNano <= 0 || int64(nq.MaxWallTime) > math.MaxInt64-startNano {
		return fmt.Errorf("%w: wall-time deadline overflows int64 nanoseconds", ErrInvalidGoal)
	}
	deadline := time.Unix(0, startNano+int64(nq.MaxWallTime)).UTC()
	_, err := s.Log.Append(aioslog.Entry{
		Kind:      aioslog.KindBudget,
		TaskID:    g.ID,
		BaseState: s.Tree.CurrentBase(),
		Summary:   fmt.Sprintf("bound goal %s: %s", g.ID, g.Objective),
		Budget: &aioslog.BudgetEvent{
			Op:                "bind",
			ContractDigest:    digest,
			MaxSteps:          nq.MaxSteps,
			MaxTokens:         nq.MaxTokens,
			MaxCostMicros:     nq.MaxCostMicros,
			MaxWallTimeNS:     int64(nq.MaxWallTime),
			MaxDiskBytes:      nq.MaxDiskBytes,
			StartedAtUnixNano: startedAt.UnixNano(),
			DeadlineUnixNano:  deadline.UnixNano(),
		},
	})
	if err != nil {
		return err
	}
	meter := box.NewMeterAt(nq, startedAt, deadline, s.nowUTC)
	s.attachMeterPersistence(g.ID, meter)
	for _, h := range g.AllowedHosts {
		s.Gate.AllowHost(h, gate.TaintPublic)
	}
	s.goals[g.ID] = g
	s.goalContracts[g.ID] = digest
	s.goalMeters[g.ID] = meter
	s.goalGen[g.ID] = 1
	s.goalAgent[g.ID] = "initial-agent"
	return nil
}

// ForkBox (Beat 2a) spawns a parallel Box branch from current Base using risk-adaptive driver selection,
// attaches the shared Goal Meter, and materializes read-only .aios/memory/ inside the branch.
func (s *Spine) ForkBox(goalID, branchID, imageName string) (*box.Instance, error) {
	inst, _, err := s.forkBoxWithGen(goalID, branchID, imageName)
	return inst, err
}

func (s *Spine) allocBranchGen() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextBranchGen++
	return s.nextBranchGen
}

// lockBranchOp serializes fork/handoff/prune lifecycle mutations per branchID.
// Callers must never hold s.mu when calling lockBranchOp or its returned unlock function.
func (s *Spine) lockBranchOp(branchID string) func() {
	s.mu.Lock()
	if s.branchOpLocks == nil {
		s.branchOpLocks = make(map[string]*branchLockEntry)
	}
	entry := s.branchOpLocks[branchID]
	if entry == nil {
		entry = &branchLockEntry{}
		s.branchOpLocks[branchID] = entry
	}
	entry.refs++
	s.mu.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		s.mu.Lock()
		entry.refs--
		if entry.refs == 0 && s.branchOpLocks[branchID] == entry {
			delete(s.branchOpLocks, branchID)
		}
		s.mu.Unlock()
	}
}

func (s *Spine) forkBoxWithGen(goalID, branchID, imageName string) (*box.Instance, uint64, error) {
	if err := tree.ValidateBranchID(branchID); err != nil {
		return nil, 0, err
	}
	unlock := s.lockBranchOp(branchID)
	defer unlock()
	// Phase 1: Verify Spine is open, validate goal/driver, and invalidate/revoke any prior
	// Gate proxy token for branchID BEFORE clearing boxGoals, drafts, or workspace files.
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, 0, ErrSpineClosed
	}
	if s.ephemeralGateSessions[branchID] {
		s.mu.Unlock()
		return nil, 0, ErrBoxSessionConflict
	}
	goal, ok := s.goals[goalID]
	if !ok {
		s.mu.Unlock()
		return nil, 0, fmt.Errorf("%w: %s", ErrUnknownGoal, goalID)
	}
	drv := box.SelectDriver(goal.HighRisk, s.VMDriver, s.ContainerDriver)
	if drv == nil {
		s.mu.Unlock()
		return nil, 0, box.ErrUnisolatedFS
	}
	prevGateToken := s.boxGateTokens[branchID]
	delete(s.boxGateTokens, branchID)
	revokeTokenFn := s.revokeBoxGateToken
	if prevGateToken != "" && revokeTokenFn != nil {
		s.mu.Unlock()
		revokeTokenFn(prevGateToken)
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return nil, 0, ErrSpineClosed
		}
		if s.ephemeralGateSessions[branchID] {
			s.mu.Unlock()
			return nil, 0, ErrBoxSessionConflict
		}
		goal, ok = s.goals[goalID]
		if !ok {
			s.mu.Unlock()
			return nil, 0, fmt.Errorf("%w: %s", ErrUnknownGoal, goalID)
		}
		// Revoke again if a concurrent caller installed another token while unlocked.
		if extraTok := s.boxGateTokens[branchID]; extraTok != "" {
			delete(s.boxGateTokens, branchID)
			s.mu.Unlock()
			revokeTokenFn(extraTok)
			s.mu.Lock()
			if s.closed {
				s.mu.Unlock()
				return nil, 0, ErrSpineClosed
			}
			if s.ephemeralGateSessions[branchID] {
				s.mu.Unlock()
				return nil, 0, ErrBoxSessionConflict
			}
		}
	}
	if s.ephemeralGateSessions[branchID] {
		s.mu.Unlock()
		return nil, 0, ErrBoxSessionConflict
	}
	meter := s.goalMeters[goalID]
	if meter == nil {
		s.mu.Unlock()
		return nil, 0, fmt.Errorf("%w: missing budget meter for goal %s", ErrUnknownGoal, goalID)
	}
	taint := s.goalTaint[goalID]
	agentName := s.goalAgent[goalID]
	gen := s.goalGen[goalID]
	// Bump branch generation and invalidate prior candidate state BEFORE purging
	// Gate drafts or wiping branches/<branchID>, so concurrent CollapseTx cannot
	// observe a live generation after drafts or workspace files were cleared.
	s.nextBranchGen++
	branchGen := s.nextBranchGen
	s.branchGen[branchID] = branchGen
	delete(s.branchForkRev, branchID)
	delete(s.branchForkBase, branchID)
	delete(s.candidates, branchID)
	delete(s.boxes, branchID)
	delete(s.boxGoals, branchID)
	issueTokenFn := s.issueBoxGateToken
	invalidated := s.invalidateCompositesReferencingLocked(branchID)
	s.mu.Unlock()

	s.markInvalidatedCompositesPruned(invalidated, "constituent branch "+branchID+" re-forked")

	s.recordBranchStart(branchID, goalID, string(drv.Kind()), s.Tree.CurrentBase(), PhaseForking, taint, branchGen)
	s.Gate.PurgeBoxDrafts(branchID)
	br, err := s.Tree.Fork(branchID, imageName)
	if err != nil {
		s.mu.Lock()
		if s.branchGen[branchID] == branchGen {
			delete(s.branchGen, branchID)
			delete(s.branchForkRev, branchID)
			delete(s.branchForkBase, branchID)
		}
		s.nextBranchGen++
		tombGen := s.nextBranchGen
		s.mu.Unlock()
		s.recordBranchPhase(branchID, branchGen, branchProgressPatch{
			phase:      PhaseError,
			scarReason: err.Error(),
			setGen:     tombGen,
		})
		return nil, branchGen, err
	}
	if taint > 0 {
		s.Gate.RaiseTaint(branchID, taint)
	}
	stepsUsed, maxSteps, tokUsed, maxTok, costUsed, maxCost := meter.Usage()
	_, _ = s.Log.MaterializeMemoryDir(br.WorkDir, goalID, taint, aioslog.BudgetSnapshot{
		GoalID:         goalID,
		ActiveAgent:    agentName,
		Generation:     gen,
		BaseState:      s.Tree.CurrentBase(),
		TaintWatermark: taint,
		StepsUsed:      stepsUsed,
		MaxSteps:       maxSteps,
		TokensUsed:     tokUsed,
		MaxTokens:      maxTok,
		CostMicrosUsed: costUsed,
		MaxCostMicros:  maxCost,
	})

	var gateToken string
	if issueTokenFn != nil {
		gateToken = issueTokenFn(branchID, br.WorkDir)
	}

	inst := box.NewInstanceWithMeter(box.Spec{
		ID:             branchID,
		BranchGen:      branchGen,
		ImageName:      imageName,
		WorkDir:        br.WorkDir,
		GateURL:        s.GateURL,
		GateToken:      gateToken,
		HighRisk:       goal.HighRisk,
		Quota:          goal.Quota,
		TaintWatermark: func(id string) int { return s.BoxTaintForGen(id, branchGen) },
	}, drv, meter)

	s.mu.Lock()
	if s.closed || s.branchGen[branchID] != branchGen {
		isClosed := s.closed
		if s.branchGen[branchID] == branchGen {
			delete(s.branchGen, branchID)
			delete(s.branchForkRev, branchID)
			delete(s.branchForkBase, branchID)
		}
		revokeFn := s.revokeBoxGateToken
		s.mu.Unlock()
		if gateToken != "" && revokeFn != nil {
			revokeFn(gateToken)
		}
		_ = s.Tree.RewindIfBranch(branchID, br)
		if isClosed {
			return nil, branchGen, ErrSpineClosed
		}
		return nil, branchGen, fmt.Errorf("%w: branch %s superseded during fork", ErrUnknownBox, branchID)
	}
	s.boxes[branchID] = inst
	s.boxGoals[branchID] = goalID
	s.branchForkRev[branchID] = br.ParentRevision
	s.branchForkBase[branchID] = br.ParentBase
	var staleGateToken string
	if gateToken != "" {
		if oldTok := s.boxGateTokens[branchID]; oldTok != "" && oldTok != gateToken {
			staleGateToken = oldTok
		}
		s.boxGateTokens[branchID] = gateToken
	}
	revokeStaleFn := s.revokeBoxGateToken
	s.goalActiveBox[goalID] = branchID
	s.mu.Unlock()
	if staleGateToken != "" && revokeStaleFn != nil {
		revokeStaleFn(staleGateToken)
	}
	return inst, branchGen, nil
}

// Handoff transfers an in-flight Goal from Model A to Model B:
// - Enforces monotonic taint clearance across ALL live sibling branches of the Goal (rejects if ToClearance < task taint watermark);
// - Invalidates old owner generation and tears down all live Goal Boxes and revokes their Gate proxy sessions;
// - Preserves cumulative Goal Meter (zero quota reset);
// - Projects clearance-filtered .aios/memory/{handoff.md,facts.json,scars.json,pending.json,budget.json} into Model B's Box.
func (s *Spine) Handoff(req HandoffRequest) (*HandoffReceipt, *box.Instance, error) {
	// Pre-validate NewBranchID before revoking or destroying old branches.
	if err := tree.ValidateBranchID(req.NewBranchID); err != nil {
		return nil, nil, err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, nil, ErrSpineClosed
	}
	if s.ephemeralGateSessions[req.NewBranchID] || s.handoffReserved[req.NewBranchID] {
		s.mu.Unlock()
		return nil, nil, ErrBoxSessionConflict
	}
	s.handoffReserved[req.NewBranchID] = true
	defer func() {
		s.mu.Lock()
		delete(s.handoffReserved, req.NewBranchID)
		s.mu.Unlock()
	}()
	goal, ok := s.goals[req.GoalID]
	if !ok {
		s.mu.Unlock()
		return nil, nil, fmt.Errorf("%w: %s", ErrUnknownGoal, req.GoalID)
	}
	drv := box.SelectDriver(goal.HighRisk, s.VMDriver, s.ContainerDriver)
	if drv == nil {
		s.mu.Unlock()
		return nil, nil, box.ErrUnisolatedFS
	}
	liveGoalBranches := make(map[string]uint64)
	if active := s.goalActiveBox[req.GoalID]; active != "" {
		if g := s.branchGen[active]; g != 0 {
			liveGoalBranches[active] = g
		}
	}
	for id, gid := range s.boxGoals {
		if gid == req.GoalID {
			if g := s.branchGen[id]; g != 0 {
				liveGoalBranches[id] = g
			}
		}
	}
	curTaint := s.goalTaint[req.GoalID]
	prevAgent := req.FromAgent
	if prevAgent == "" {
		prevAgent = s.goalAgent[req.GoalID]
	}
	meter := s.goalMeters[req.GoalID]
	if meter == nil {
		s.mu.Unlock()
		return nil, nil, fmt.Errorf("%w: missing budget meter for goal %s", ErrUnknownGoal, req.GoalID)
	}
	s.mu.Unlock()

	oldBranchIDs := make([]string, 0, len(liveGoalBranches))
	for id := range liveGoalBranches {
		oldBranchIDs = append(oldBranchIDs, id)
		if bt := s.Gate.BoxTaint(id); bt > curTaint {
			curTaint = bt
		}
	}
	sort.Strings(oldBranchIDs)
	// Re-verify context disclosure clearance when switching models/domains.
	if req.ToClearance < curTaint {
		return nil, nil, fmt.Errorf("%w: model %q clearance=%d < task taint=%d",
			ErrHandoffClearanceDenied, req.ToAgent, req.ToClearance, curTaint)
	}

	// Revoke all live sibling branches of this Goal before launching incoming model.
	for _, id := range oldBranchIDs {
		_ = s.pruneBoxIfGen(id, liveGoalBranches[id])
	}

	unlock := s.lockBranchOp(req.NewBranchID)
	defer unlock()

	// Phase 1 for NewBranchID: revoke any pre-existing proxy token for req.NewBranchID
	// BEFORE clearing boxGoals / drafts / workspace.
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, nil, ErrSpineClosed
	}
	if s.ephemeralGateSessions[req.NewBranchID] {
		s.mu.Unlock()
		return nil, nil, ErrBoxSessionConflict
	}
	prevGateToken := s.boxGateTokens[req.NewBranchID]
	delete(s.boxGateTokens, req.NewBranchID)
	revokeTokenFn := s.revokeBoxGateToken
	if prevGateToken != "" && revokeTokenFn != nil {
		s.mu.Unlock()
		revokeTokenFn(prevGateToken)
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return nil, nil, ErrSpineClosed
		}
		if s.ephemeralGateSessions[req.NewBranchID] {
			s.mu.Unlock()
			return nil, nil, ErrBoxSessionConflict
		}
		if extraTok := s.boxGateTokens[req.NewBranchID]; extraTok != "" {
			delete(s.boxGateTokens, req.NewBranchID)
			s.mu.Unlock()
			revokeTokenFn(extraTok)
			s.mu.Lock()
			if s.closed {
				s.mu.Unlock()
				return nil, nil, ErrSpineClosed
			}
			if s.ephemeralGateSessions[req.NewBranchID] {
				s.mu.Unlock()
				return nil, nil, ErrBoxSessionConflict
			}
		}
	}
	if s.ephemeralGateSessions[req.NewBranchID] {
		s.mu.Unlock()
		return nil, nil, ErrBoxSessionConflict
	}
	if curTaint > s.goalTaint[req.GoalID] {
		s.goalTaint[req.GoalID] = curTaint
	} else {
		curTaint = s.goalTaint[req.GoalID]
	}
	s.goalGen[req.GoalID]++
	newGen := s.goalGen[req.GoalID]
	if req.ToAgent != "" {
		s.goalAgent[req.GoalID] = req.ToAgent
	}
	// Bump NewBranchID generation and invalidate stale candidates BEFORE purging
	// drafts or wiping branches/<NewBranchID>.
	s.nextBranchGen++
	newBranchGen := s.nextBranchGen
	s.branchGen[req.NewBranchID] = newBranchGen
	delete(s.handoffReserved, req.NewBranchID)
	delete(s.branchForkRev, req.NewBranchID)
	delete(s.branchForkBase, req.NewBranchID)
	delete(s.candidates, req.NewBranchID)
	delete(s.boxes, req.NewBranchID)
	delete(s.boxGoals, req.NewBranchID)
	issueTokenFn := s.issueBoxGateToken
	invalidated := s.invalidateCompositesReferencingLocked(req.NewBranchID)
	s.mu.Unlock()

	s.markInvalidatedCompositesPruned(invalidated, "constituent branch "+req.NewBranchID+" superseded by handoff")
	s.recordBranchStart(req.NewBranchID, req.GoalID, string(drv.Kind()), s.Tree.CurrentBase(), PhaseForking, curTaint, newBranchGen)
	s.Gate.PurgeBoxDrafts(req.NewBranchID)
	br, err := s.Tree.Fork(req.NewBranchID, req.ImageName)
	if err != nil {
		s.mu.Lock()
		if s.branchGen[req.NewBranchID] == newBranchGen {
			delete(s.branchGen, req.NewBranchID)
			delete(s.branchForkRev, req.NewBranchID)
			delete(s.branchForkBase, req.NewBranchID)
		}
		s.nextBranchGen++
		tombGen := s.nextBranchGen
		s.mu.Unlock()
		s.recordBranchPhase(req.NewBranchID, newBranchGen, branchProgressPatch{
			phase:      PhaseError,
			scarReason: err.Error(),
			setGen:     tombGen,
		})
		return nil, nil, err
	}
	if curTaint > 0 {
		s.Gate.RaiseTaint(req.NewBranchID, curTaint)
	}

	stepsUsed, maxSteps, tokUsed, maxTok, costUsed, maxCost := meter.Usage()
	memDir, err := s.Log.MaterializeMemoryDir(br.WorkDir, req.GoalID, req.ToClearance, aioslog.BudgetSnapshot{
		GoalID:         req.GoalID,
		ActiveAgent:    req.ToAgent,
		PreviousAgent:  prevAgent,
		Generation:     newGen,
		BaseState:      s.Tree.CurrentBase(),
		TaintWatermark: curTaint,
		StepsUsed:      stepsUsed,
		MaxSteps:       maxSteps,
		TokensUsed:     tokUsed,
		MaxTokens:      maxTok,
		CostMicrosUsed: costUsed,
		MaxCostMicros:  maxCost,
	})
	if err != nil {
		_ = s.pruneBoxIfGenLocked(req.NewBranchID, newBranchGen, req.GoalID, PhaseError, err.Error(), false)
		return nil, nil, err
	}

	var gateToken string
	if issueTokenFn != nil {
		gateToken = issueTokenFn(req.NewBranchID, br.WorkDir)
	}

	inst := box.NewInstanceWithMeter(box.Spec{
		ID:             req.NewBranchID,
		BranchGen:      newBranchGen,
		ImageName:      req.ImageName,
		WorkDir:        br.WorkDir,
		GateURL:        s.GateURL,
		GateToken:      gateToken,
		HighRisk:       goal.HighRisk,
		Quota:          goal.Quota,
		TaintWatermark: func(id string) int { return s.BoxTaintForGen(id, newBranchGen) },
	}, drv, meter)

	s.mu.Lock()
	if s.closed || s.branchGen[req.NewBranchID] != newBranchGen {
		isClosed := s.closed
		if s.branchGen[req.NewBranchID] == newBranchGen {
			delete(s.branchGen, req.NewBranchID)
			delete(s.branchForkRev, req.NewBranchID)
			delete(s.branchForkBase, req.NewBranchID)
		}
		revokeFn := s.revokeBoxGateToken
		s.mu.Unlock()
		if gateToken != "" && revokeFn != nil {
			revokeFn(gateToken)
		}
		_ = s.Tree.RewindIfBranch(req.NewBranchID, br)
		if isClosed {
			return nil, nil, ErrSpineClosed
		}
		return nil, nil, fmt.Errorf("%w: branch %s superseded during handoff", ErrUnknownBox, req.NewBranchID)
	}
	s.boxes[req.NewBranchID] = inst
	s.boxGoals[req.NewBranchID] = req.GoalID
	s.branchForkRev[req.NewBranchID] = br.ParentRevision
	s.branchForkBase[req.NewBranchID] = br.ParentBase
	var staleGateToken string
	if gateToken != "" {
		if oldTok := s.boxGateTokens[req.NewBranchID]; oldTok != "" && oldTok != gateToken {
			staleGateToken = oldTok
		}
		s.boxGateTokens[req.NewBranchID] = gateToken
	}
	revokeStaleFn := s.revokeBoxGateToken
	s.goalActiveBox[req.GoalID] = req.NewBranchID
	s.mu.Unlock()
	if staleGateToken != "" && revokeStaleFn != nil {
		revokeStaleFn(staleGateToken)
	}

	logEntry, _ := s.Log.Append(aioslog.Entry{
		Kind:       aioslog.KindWAL,
		TaskID:     req.GoalID,
		BaseState:  s.Tree.CurrentBase(),
		Status:     "HANDOFF",
		TaintLevel: curTaint,
		Summary:    fmt.Sprintf("handed off %s -> %s (gen=%d, branch=%s, stepsRemaining=%d)", prevAgent, req.ToAgent, newGen, req.NewBranchID, maxSteps-stepsUsed),
	})

	return &HandoffReceipt{
		GoalID:         req.GoalID,
		FromAgent:      prevAgent,
		ToAgent:        req.ToAgent,
		Generation:     newGen,
		NewBranchID:    req.NewBranchID,
		MemoryDir:      memDir,
		TaintWatermark: curTaint,
		StepsRemaining: maxSteps - stepsUsed,
		LogCursorSeq:   logEntry.Seq,
	}, inst, nil
}

// StepBox (Beat 2b) runs one bounded speculative step inside Box; if Quota trips ⊥, it prunes Box and logs a Scar.
func (s *Spine) StepBox(ctx context.Context, branchID, command string, estTokens int, estCostMicros int64) (string, error) {
	s.mu.Lock()
	inst, ok := s.boxes[branchID]
	goalID := s.boxGoals[branchID]
	gen := s.branchGen[branchID]
	s.mu.Unlock()
	if !ok {
		return "", fmt.Errorf("%w: %s", ErrUnknownBox, branchID)
	}

	driverKind := ""
	if inst != nil && inst.Driver != nil {
		driverKind = string(inst.Driver.Kind())
	}
	s.recordBranchPhase(branchID, gen, branchProgressPatch{
		goalID:          goalID,
		driver:          driverKind,
		phase:           PhaseRunning,
		clearScarReason: true,
		setTaint:        true,
		taintLevel:      s.Gate.BoxTaint(branchID),
	})

	out, err := inst.Step(ctx, command, estTokens, estCostMicros)
	taintAfter := s.Gate.BoxTaint(branchID)
	if errors.Is(err, box.ErrQuotaExhausted) {
		if _, scarErr := s.Log.RecordScar(goalID, s.Tree.CurrentBase(), "", "quota fuse tripped: "+err.Error()); scarErr != nil {
			tombGen := s.allocBranchGen()
			s.recordBranchPhase(branchID, gen, branchProgressPatch{
				phase:      PhaseError,
				scarReason: scarErr.Error(),
				setTaint:   true,
				taintLevel: taintAfter,
				setGen:     tombGen,
			})
			return out, fmt.Errorf("%w: %w: %w", ErrScarPersistence, err, scarErr)
		}
		_ = s.pruneBoxIfGenWithPhase(branchID, gen, goalID, PhasePruned, "quota fuse tripped: "+err.Error(), false)
	} else if err != nil {
		s.recordBranchPhase(branchID, gen, branchProgressPatch{
			phase:      PhaseError,
			scarReason: err.Error(),
			setTaint:   true,
			taintLevel: taintAfter,
		})
	} else {
		s.recordBranchPhase(branchID, gen, branchProgressPatch{
			phase:      PhaseRunning,
			setTaint:   true,
			taintLevel: taintAfter,
		})
	}
	return out, err
}

// FreezeBox transitions an idle Box waiting on human approval or external receipts into 46ms Snap state.
func (s *Spine) FreezeBox(ctx context.Context, branchID, snapDir string) error {
	s.mu.Lock()
	inst, ok := s.boxes[branchID]
	gen := s.branchGen[branchID]
	s.mu.Unlock()
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnknownBox, branchID)
	}
	if err := inst.Freeze(ctx, snapDir); err != nil {
		return err
	}
	if err := s.Tree.MarkFrozen(branchID, snapDir, true); err != nil {
		return err
	}
	s.recordBranchPhase(branchID, gen, branchProgressPatch{
		phase:      PhaseFrozen,
		setTaint:   true,
		taintLevel: s.Gate.BoxTaint(branchID),
	})
	return nil
}

// WakeBox resumes a frozen Box in ~80ms when an approval or receipt arrives.
func (s *Spine) WakeBox(ctx context.Context, branchID string) error {
	s.mu.Lock()
	inst, ok := s.boxes[branchID]
	gen := s.branchGen[branchID]
	_, hasCand := s.candidates[branchID]
	s.mu.Unlock()
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnknownBox, branchID)
	}
	if err := inst.Wake(ctx); err != nil {
		return err
	}
	if err := s.Tree.MarkFrozen(branchID, "", false); err != nil {
		return err
	}
	nextPhase := PhaseRunning
	if hasCand {
		nextPhase = PhaseVerified
	}
	s.recordBranchPhase(branchID, gen, branchProgressPatch{
		phase:      nextPhase,
		setTaint:   true,
		taintLevel: s.Gate.BoxTaint(branchID),
	})
	return nil
}

// VerifyBranch (Beat 3) strips nullspace debris and runs 100% offline Judge verification.
// Failed branches are automatically pruned in Tree while their Scar is monotonically preserved in Log.
func (s *Spine) VerifyBranch(ctx context.Context, branchID string) (*judge.Proof, *judge.Scar, error) {
	s.mu.Lock()
	goalID, ok := s.boxGoals[branchID]
	goal := s.goals[goalID]
	inst := s.boxes[branchID]
	gen := s.branchGen[branchID]
	forkRev := s.branchForkRev[branchID]
	forkBase := s.branchForkBase[branchID]
	s.mu.Unlock()
	if !ok || gen == 0 {
		return nil, nil, fmt.Errorf("%w: %s", ErrUnknownBox, branchID)
	}

	driverKind := ""
	if inst != nil && inst.Driver != nil {
		driverKind = string(inst.Driver.Kind())
	}
	taint := s.Gate.BoxTaint(branchID)
	progressBase := forkBase
	if progressBase == "" {
		progressBase = s.Tree.CurrentBase()
	}
	s.recordBranchPhase(branchID, gen, branchProgressPatch{
		goalID:          goalID,
		driver:          driverKind,
		base:            progressBase,
		phase:           PhaseJudging,
		clearScarReason: true,
		setTaint:        true,
		taintLevel:      taint,
	})

	diffs, _, rev, base, err := s.Tree.ExtractDiffAtBase(branchID)
	if err != nil {
		s.mu.Lock()
		curRev := s.Tree.CurrentRevision()
		curBase := s.Tree.CurrentBase()
		s.mu.Unlock()
		if (forkRev != "" && curRev != forkRev) || (forkBase != "" && curBase != forkBase) {
			err = fmt.Errorf("%w (BASE_MOVED): branch %s forked at (%s,%s), current (%s,%s): %v",
				ErrBaseMoved, branchID, forkRev, forkBase, curRev, curBase, err)
		} else if errors.Is(err, tree.ErrRevisionConflict) || errors.Is(err, tree.ErrBaseDriftConflict) {
			err = fmt.Errorf("%w (BASE_MOVED): %v", ErrBaseMoved, err)
		}
		s.recordBranchPhase(branchID, gen, branchProgressPatch{
			phase:      PhaseError,
			scarReason: err.Error(),
		})
		return nil, nil, err
	}
	if (forkRev != "" && rev != forkRev) || (forkBase != "" && base != forkBase) {
		err := fmt.Errorf("%w (BASE_MOVED): branch %s forked at (%s,%s), extracted at (%s,%s)",
			ErrBaseMoved, branchID, forkRev, forkBase, rev, base)
		s.recordBranchPhase(branchID, gen, branchProgressPatch{
			phase:      PhaseError,
			scarReason: err.Error(),
		})
		return nil, nil, err
	}
	drafts := s.Gate.DraftsForBox(branchID)
	taint = s.Gate.BoxTaint(branchID)
	s.recordBranchPhase(branchID, gen, branchProgressPatch{
		base:            base,
		phase:           PhaseJudging,
		setTaint:        true,
		taintLevel:      taint,
		setFilesChanged: true,
		filesChanged:    len(diffs),
	})

	goalDigest := goal.ContractDigest()
	proof, scar, err := s.Judge.VerifyWithContract(ctx, s.Tree.BaseDir(), rev, base, diffs, drafts, taint, goal.Rules, goal.ID, goalDigest)
	if err != nil {
		s.mu.Lock()
		curRev, curBase := s.Tree.CurrentRevision(), s.Tree.CurrentBase()
		s.mu.Unlock()
		if curRev != rev || curBase != base {
			err = fmt.Errorf("%w (BASE_MOVED): base moved during verification from (%s,%s) to (%s,%s)",
				ErrBaseMoved, rev, base, curRev, curBase)
		} else if errors.Is(err, tree.ErrRevisionConflict) || errors.Is(err, tree.ErrBaseDriftConflict) {
			err = fmt.Errorf("%w (BASE_MOVED): %w", ErrBaseMoved, err)
		}
		s.recordBranchPhase(branchID, gen, branchProgressPatch{
			phase:           PhaseError,
			scarReason:      err.Error(),
			setTaint:        true,
			taintLevel:      taint,
			setFilesChanged: true,
			filesChanged:    len(diffs),
		})
		return nil, nil, err
	}
	if scar != nil {
		s.mu.Lock()
		if curRev, curBase := s.Tree.CurrentRevision(), s.Tree.CurrentBase(); curRev != rev || curBase != base {
			s.mu.Unlock()
			err := fmt.Errorf("%w (BASE_MOVED): base moved during verification from (%s,%s) to (%s,%s)",
				ErrBaseMoved, rev, base, curRev, curBase)
			s.recordBranchPhase(branchID, gen, branchProgressPatch{
				phase:           PhaseError,
				scarReason:      err.Error(),
				setTaint:        true,
				taintLevel:      taint,
				setFilesChanged: true,
				filesChanged:    len(diffs),
			})
			return nil, nil, err
		}
		stillLive := s.branchGen[branchID] == gen && s.boxes[branchID] == inst
		if _, err := s.Log.RecordScar(goalID, scar.Base, scar.DiffDigest, scar.Reason); err != nil {
			s.mu.Unlock()
			s.recordBranchPhase(branchID, gen, branchProgressPatch{
				phase:           PhaseError,
				scarReason:      err.Error(),
				setTaint:        true,
				taintLevel:      taint,
				setFilesChanged: true,
				filesChanged:    len(diffs),
			})
			return nil, nil, fmt.Errorf("%w: verification scar: %w", ErrScarPersistence, err)
		}
		if stillLive {
			for _, dr := range drafts {
				_ = s.Gate.CancelPrePointA(dr.ID)
			}
		}
		s.mu.Unlock()
		if stillLive {
			_ = s.pruneBoxIfGenWithPhase(branchID, gen, goalID, PhasePruned, scar.Reason, false)
		}
		return nil, scar, nil
	}

	var (
		readSet   []string
		readKnown bool
	)
	if inst != nil {
		readSet, readKnown = inst.ReadFootprint()
	}
	s.mu.Lock()
	if s.branchGen[branchID] != gen || s.boxes[branchID] != inst {
		s.mu.Unlock()
		return nil, nil, fmt.Errorf("%w: branch %s discarded or replaced during verification", ErrUnknownBox, branchID)
	}
	if curRev, curBase := s.Tree.CurrentRevision(), s.Tree.CurrentBase(); curRev != rev || curBase != base {
		s.mu.Unlock()
		err := fmt.Errorf("%w (BASE_MOVED): branch %s verified at (%s,%s), current is (%s,%s)",
			ErrBaseMoved, branchID, rev, base, curRev, curBase)
		s.recordBranchPhase(branchID, gen, branchProgressPatch{
			phase:           PhaseError,
			scarReason:      err.Error(),
			setTaint:        true,
			taintLevel:      taint,
			setFilesChanged: true,
			filesChanged:    len(diffs),
		})
		return nil, nil, err
	}
	s.candidates[branchID] = cloneCandidate(Candidate{
		BranchID:     branchID,
		GoalID:       goalID,
		GoalDigest:   goalDigest,
		GoalDigests:  []string{goalDigest},
		BranchGen:    gen,
		Diffs:        diffs,
		Drafts:       drafts,
		Rules:        cloneRuleSuite(goal.Rules),
		HasRules:     true,
		Proof:        *proof,
		ReadSet:      readSet,
		ReadSetKnown: readKnown,
	})
	s.mu.Unlock()
	s.recordBranchPhase(branchID, gen, branchProgressPatch{
		base:            proof.Base,
		phase:           PhaseVerified,
		clearScarReason: true,
		setTaint:        true,
		taintLevel:      proof.Brief.TaintLevel,
		setFilesChanged: true,
		filesChanged:    len(diffs),
	})
	return proof, nil, nil
}

// Collapse (Beat 4) delegates to CollapseTx with an auto-generated txID.
func (s *Spine) Collapse(branchID string, seal ring.Seal) (CollapseResult, error) {
	return s.CollapseTx("", branchID, seal)
}

// CollapseTx executes the single linearization event M (A5/A6):
// idempotent on txID, enforces RevisionID ABA guard and single-use approvalID consumption,
// commits Tree and fsyncs COMMITTED with all ordered pending obligations before issuing any Point-A permit.
func (s *Spine) CollapseTx(txID, branchID string, seal ring.Seal) (CollapseResult, error) {
	s.mu.Lock()
	if txID != "" {
		if _, ok := s.txReceipts[txID]; ok {
			s.mu.Unlock()
			return s.DispatchPending(txID)
		}
	}
	rawCand, ok := s.candidates[branchID]
	candLive := ok && s.isCandidateLiveLocked(rawCand)
	var cand Candidate
	if candLive {
		cand = cloneCandidate(rawCand)
	}
	ringPub, enrolled := s.rings[seal.RingID]
	_, approvalUsed := s.consumedApprovals[seal.ApprovalID]
	s.mu.Unlock()

	if !candLive {
		return CollapseResult{}, fmt.Errorf("%w: branch %s has no live verified candidate", ErrProposalMismatch, branchID)
	}
	if !enrolled {
		return CollapseResult{}, fmt.Errorf("%w: %s", ErrUnenrolledRing, seal.RingID)
	}
	if seal.ApprovalID != "" && approvalUsed {
		return CollapseResult{}, fmt.Errorf("%w: %s", ErrApprovalConsumed, seal.ApprovalID)
	}

	// 1. Verify offline Judge Proof signature (A4) and revision/base freshness (M1.2 / A5 ABA guard).
	if err := s.Judge.VerifyProof(cand.Proof); err != nil {
		return CollapseResult{}, err
	}
	p := cand.Proof
	if cand.GoalDigest == "" || p.GoalDigest != cand.GoalDigest || p.GoalID != cand.GoalID ||
		p.RuleSuiteDigest != judge.ComputeRuleSuiteDigest(cand.Rules) ||
		p.DraftDigest != judge.ComputeDraftDigest(cand.Drafts) ||
		p.DiffDigest != tree.ComputeDiffDigest(p.Base, cand.Diffs) ||
		p.ProposalDigest != judge.ComputeProposalDigest(p.Base, p.DiffDigest, p.DraftDigest) {
		return CollapseResult{}, ErrProposalMismatch
	}
	currentRev := s.Tree.CurrentRevision()
	currentBase := s.Tree.CurrentBase()
	candRev := cand.Proof.Revision
	if candRev == "" {
		candRev = cand.Proof.Brief.Revision
	}
	if candRev == "" {
		candRev = "r0"
	}
	if candRev != currentRev || cand.Proof.Base != currentBase {
		return CollapseResult{}, fmt.Errorf("%w: candidate (%s,%s) != current (%s,%s)",
			ErrBaseMoved, candRev, cand.Proof.Base, currentRev, currentBase)
	}
	if seal.Revision != "" && seal.Revision != currentRev {
		return CollapseResult{}, fmt.Errorf("%w: seal revision %s != current %s", ErrBaseMoved, seal.Revision, currentRev)
	}

	// 2. Verify Sovereign Ring seal-v3 signature, proof chaining, approvalID, and expiry (A5).
	if err := ring.VerifySealAt(ringPub, cand.Proof, s.clock().UTC(), seal); err != nil {
		return CollapseResult{}, err
	}

	// 3. Serialize single linearization M: revalidate live branch generation and seal expiry under commit lock,
	// stage WAL (PREPARED), fsync Log COMMITTED M, then finalize Tree WAL.
	s.mu.Lock()
	if txID != "" {
		if _, exists := s.txReceipts[txID]; exists {
			s.mu.Unlock()
			return s.DispatchPending(txID)
		}
	}
	if _, used := s.consumedApprovals[seal.ApprovalID]; used {
		s.mu.Unlock()
		return CollapseResult{}, fmt.Errorf("%w: %s", ErrApprovalConsumed, seal.ApprovalID)
	}
	liveCand, stillExists := s.candidates[branchID]
	if !stillExists || liveCand.BranchGen != cand.BranchGen ||
		liveCand.Proof.SignatureHex != cand.Proof.SignatureHex ||
		!s.isCandidateLiveLocked(liveCand) {
		s.mu.Unlock()
		return CollapseResult{}, fmt.Errorf("%w: branch %s discarded or replaced before commit", ErrProposalMismatch, branchID)
	}
	if seal.ExpiresAt.IsZero() || s.clock().UTC().After(seal.ExpiresAt) {
		s.mu.Unlock()
		return CollapseResult{}, fmt.Errorf("%w: seal expired before commit", ring.ErrInvalidSeal)
	}

	staged, err := s.Tree.StageRevision(currentRev, currentBase, cand.Diffs)
	if err != nil {
		s.mu.Unlock()
		if errors.Is(err, tree.ErrRevisionConflict) || errors.Is(err, tree.ErrBaseDriftConflict) {
			return CollapseResult{}, fmt.Errorf("%w: %v", ErrBaseMoved, err)
		}
		return CollapseResult{}, err
	}
	newRev, newBase := staged.NewRev, staged.NewHash

	effectiveTxID := txID
	if effectiveTxID == "" {
		effectiveTxID = fmt.Sprintf("tx-%s-%s", newRev, seal.ApprovalID)
	}
	obligations := make([]aioslog.CommittedObligation, 0, len(cand.Drafts))
	obIDs := make([]string, 0, len(cand.Drafts))
	permits := make(map[string]gate.ReleasePermit, len(cand.Drafts))
	for _, dr := range cand.Drafts {
		permit := gate.ReleasePermit{
			ActionID:       dr.ID,
			ProposalDigest: cand.Proof.ProposalDigest,
			JudgeID:        cand.Proof.JudgeID,
			ProofSigHex:    cand.Proof.SignatureHex,
			RingID:         seal.RingID,
			SealSigHex:     seal.SignatureHex,
			PolicyVersion:  seal.PolicyVersion,
			DisplayDigest:  seal.DisplayDigest,
		}
		permits[dr.ID] = permit
		obIDs = append(obIDs, dr.ID)
		obligations = append(obligations, aioslog.CommittedObligation{
			ActionID:       dr.ID,
			Connector:      dr.Connector,
			Operation:      dr.Operation,
			Target:         dr.Target,
			SlotKey:        dr.SlotKey,
			PayloadSHA256:  dr.PayloadSHA256,
			PayloadB64:     base64.StdEncoding.EncodeToString(dr.Payload),
			ProposalDigest: permit.ProposalDigest,
			JudgeID:        permit.JudgeID,
			ProofSigHex:    permit.ProofSigHex,
			RingID:         permit.RingID,
			SealSigHex:     permit.SealSigHex,
			PolicyVersion:  permit.PolicyVersion,
			DisplayDigest:  permit.DisplayDigest,
		})
	}

	if _, err := s.Log.Append(aioslog.Entry{
		Kind:        aioslog.KindCommitted,
		TaskID:      cand.GoalID,
		TxID:        effectiveTxID,
		WalTxID:     staged.WalTxID,
		Revision:    newRev,
		BaseState:   newBase,
		DiffDigest:  cand.Proof.DiffDigest,
		ApprovalID:  seal.ApprovalID,
		Status:      "COMMITTED",
		Summary:     fmt.Sprintf("committed %s -> %s (%d file(s), %d obligation(s))", branchID, newRev, len(cand.Diffs), len(obligations)),
		Provenance:  cand.Proof.ProposalDigest,
		TaintLevel:  cand.Proof.Brief.TaintLevel,
		Obligations: obligations,
	}); err != nil {
		_ = s.Tree.AbortStagedRevision(staged)
		s.mu.Unlock()
		return CollapseResult{}, err
	}

	walErr := s.Tree.FinalizeStagedRevision(staged)
	s.Gate.PromoteCommitted(obIDs)
	for id, permit := range permits {
		s.authorizedPermits[id] = permit
	}
	for i, obID := range obIDs {
		if i > 0 {
			s.actionPrereqs[obID] = append([]string(nil), obIDs[:i]...)
		}
	}
	s.consumedApprovals[seal.ApprovalID] = effectiveTxID
	s.txObligations[effectiveTxID] = obIDs
	committedRes := CollapseResult{
		TxID:        effectiveTxID,
		NewRevision: newRev,
		NewBase:     newBase,
		Receipts:    make(map[string]string),
		Errors:      make(map[string]string),
	}
	s.txReceipts[effectiveTxID] = committedRes

	// Snapshot exact pre-commit (branchID, gen) pairs to prune after DispatchPending,
	// invalidate the committed candidate, and bump branchGen under s.mu BEFORE unlocking
	// (even if walErr != nil) so post-commit forks cannot be clobbered and this candidate
	// cannot be re-collapsed.
	toPrune := make(map[string]uint64)
	for src, srcGen := range cand.SourceGens {
		if srcGen != 0 {
			toPrune[src] = srcGen
		}
	}
	for _, src := range cand.ComposedFrom {
		if _, exists := toPrune[src]; !exists {
			if g := s.branchGen[src]; g != 0 {
				toPrune[src] = g
			}
		}
	}
	for id, gid := range s.boxGoals {
		if gid == cand.GoalID && id != branchID {
			if g := s.branchGen[id]; g != 0 {
				toPrune[id] = g
			}
		}
	}
	delete(s.candidates, branchID)
	invalidated := s.invalidateCompositesReferencingLocked(branchID)
	s.nextBranchGen++
	tombstoneGen := s.nextBranchGen
	s.branchGen[branchID] = tombstoneGen
	delete(s.branchForkRev, branchID)
	delete(s.branchForkBase, branchID)
	toPrune[branchID] = tombstoneGen
	s.mu.Unlock()
	s.markInvalidatedCompositesPruned(invalidated, "constituent branch "+branchID+" collapsed")
	s.recordBranchPhase(branchID, cand.BranchGen, branchProgressPatch{
		goalID:          cand.GoalID,
		base:            newBase,
		phase:           PhaseCollapsed,
		clearScarReason: true,
		setTaint:        true,
		taintLevel:      cand.Proof.Brief.TaintLevel,
		setFilesChanged: true,
		filesChanged:    len(cand.Diffs),
		setGen:          tombstoneGen,
	})
	if walErr != nil {
		return cloneCollapseResult(committedRes), walErr
	}

	_, _ = s.Log.RecordFact(cand.GoalID, newBase,
		fmt.Sprintf("committed %d file(s) from %s (%s)", len(cand.Diffs), branchID, newRev),
		cand.Proof.ProposalDigest, cand.Proof.Brief.TaintLevel)

	// 4. Dispatch ordered pending obligations across Point-A (sequential prerequisite rule A7).
	res, err := s.DispatchPending(effectiveTxID)
	if err != nil {
		return CollapseResult{}, err
	}

	for id, gen := range toPrune {
		_ = s.pruneBoxIfGen(id, gen)
	}
	return res, nil
}

// TxForAction returns the committed transaction ID whose obligations contain actionID, or "" if none.
func (s *Spine) TxForAction(actionID string) string {
	if actionID == "" {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for txID, obIDs := range s.txObligations {
		for _, id := range obIDs {
			if id == actionID {
				return txID
			}
		}
	}
	return ""
}

// DispatchPending resumes ordered Point-A dispatch for PENDING obligations of a committed txID.
// Per A7 sequential prerequisite rule, any failed/cancelled/UNKNOWN obligation stops dispatch of subsequent actions.
func (s *Spine) DispatchPending(txID string) (CollapseResult, error) {
	s.dispatchMu.Lock()
	defer s.dispatchMu.Unlock()

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return CollapseResult{}, ErrSpineClosed
	}
	rcpt, ok := s.txReceipts[txID]
	obIDs := append([]string(nil), s.txObligations[txID]...)
	s.mu.Unlock()
	if !ok {
		return CollapseResult{}, fmt.Errorf("%w: %q", ErrUnknownTx, txID)
	}

	res := cloneCollapseResult(rcpt)
	for _, actionID := range obIDs {
		dr, exists := s.Gate.GetDraft(actionID)
		if !exists {
			continue
		}
		if dr.Status == "ACKED" {
			if dr.Receipt != "" {
				res.Receipts[actionID] = dr.Receipt
			}
			delete(res.Errors, actionID)
			continue
		}
		if dr.Status == "CANCELLED" || dr.Status == "UNKNOWN" || dr.Status == "ATTEMPTED" {
			if _, hasErr := res.Errors[actionID]; !hasErr {
				res.Errors[actionID] = fmt.Sprintf("action %s halted in status %s", actionID, dr.Status)
			}
			break
		}
		s.mu.Lock()
		permit := s.authorizedPermits[actionID]
		s.mu.Unlock()
		r, sendErr := s.Gate.ReleaseAcrossPointA(actionID, permit)
		if sendErr != nil {
			res.Errors[actionID] = sendErr.Error()
			// A7 sequential prerequisite rule: do not issue Point-A permits for subsequent dependent actions.
			break
		}
		res.Receipts[actionID] = r
		delete(res.Errors, actionID)
	}

	s.mu.Lock()
	s.txReceipts[txID] = cloneCollapseResult(res)
	s.mu.Unlock()
	return res, nil
}

func cloneCollapseResult(in CollapseResult) CollapseResult {
	out := CollapseResult{
		TxID:        in.TxID,
		NewRevision: in.NewRevision,
		NewBase:     in.NewBase,
		Receipts:    make(map[string]string, len(in.Receipts)),
		Errors:      make(map[string]string, len(in.Errors)),
	}
	for k, v := range in.Receipts {
		out.Receipts[k] = v
	}
	for k, v := range in.Errors {
		out.Errors[k] = v
	}
	return out
}

// ComposeAuto implements A7 ordered composition using kernel-captured candidate read footprints
// when available, unioning any caller-supplied explicit read sets so observed reads cannot be hidden,
// and failing closed with ErrUnknownFootprint when neither kernel nor caller provides a footprint.
func (s *Spine) ComposeAuto(
	ctx context.Context,
	branch1, branch2, mergedBranchID string,
	explicitR1, explicitR2 *[]string,
) (*judge.Proof, *judge.Scar, error) {
	c1, c2, err := s.snapshotComposeCandidates(branch1, branch2)
	if err != nil {
		return nil, nil, err
	}
	r1, r1Known := resolveCandidateReadSet(c1, explicitR1)
	r2, r2Known := resolveCandidateReadSet(c2, explicitR2)
	return s.composeCandidates(ctx, c1, c2, mergedBranchID, r1, r2, r1Known, r2Known)
}

func resolveCandidateReadSet(c Candidate, explicit *[]string) ([]string, bool) {
	switch {
	case c.ReadSetKnown && explicit == nil:
		return append([]string(nil), c.ReadSet...), true
	case c.ReadSetKnown && explicit != nil:
		return unionReadSets(c.ReadSet, *explicit), true
	case !c.ReadSetKnown && explicit != nil:
		return append([]string(nil), (*explicit)...), true
	default:
		return nil, false
	}
}

func unionReadSets(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	for _, p := range a {
		seen[filepath.ToSlash(p)] = struct{}{}
	}
	for _, p := range b {
		seen[filepath.ToSlash(p)] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// Compose implements A7 ordered orthogonal composition (P1 ⊕ P2) inferring ReadSetKnown from non-nil slices.
func (s *Spine) Compose(
	ctx context.Context,
	branch1, branch2, mergedBranchID string,
	readSet1, readSet2 []string,
) (*judge.Proof, *judge.Scar, error) {
	return s.ComposeFootprints(ctx, branch1, branch2, mergedBranchID, readSet1, readSet2, readSet1 != nil, readSet2 != nil)
}

// ComposeFootprints implements A7 with explicit tri-state read footprint flags (Known vs Unknown).
func (s *Spine) ComposeFootprints(
	ctx context.Context,
	branch1, branch2, mergedBranchID string,
	readSet1, readSet2 []string,
	r1Known, r2Known bool,
) (*judge.Proof, *judge.Scar, error) {
	c1, c2, err := s.snapshotComposeCandidates(branch1, branch2)
	if err != nil {
		return nil, nil, err
	}
	return s.composeCandidates(ctx, c1, c2, mergedBranchID, readSet1, readSet2, r1Known, r2Known)
}

func (s *Spine) snapshotComposeCandidates(branch1, branch2 string) (Candidate, Candidate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw1, ok1 := s.candidates[branch1]
	if !ok1 || !s.isCandidateLiveLocked(raw1) {
		return Candidate{}, Candidate{}, fmt.Errorf("%w: branch %s has no live verified candidate", ErrProposalMismatch, branch1)
	}
	raw2, ok2 := s.candidates[branch2]
	if !ok2 || !s.isCandidateLiveLocked(raw2) {
		return Candidate{}, Candidate{}, fmt.Errorf("%w: branch %s has no live verified candidate", ErrProposalMismatch, branch2)
	}
	c1 := cloneCandidate(raw1)
	if !c1.HasRules {
		c1.Rules = cloneRuleSuite(s.goals[c1.GoalID].Rules)
		c1.HasRules = true
	}
	c2 := cloneCandidate(raw2)
	if !c2.HasRules {
		c2.Rules = cloneRuleSuite(s.goals[c2.GoalID].Rules)
		c2.HasRules = true
	}
	return c1, c2, nil
}

func (s *Spine) composeCandidates(
	ctx context.Context,
	c1, c2 Candidate,
	mergedBranchID string,
	readSet1, readSet2 []string,
	r1Known, r2Known bool,
) (*judge.Proof, *judge.Scar, error) {
	branch1 := c1.BranchID
	branch2 := c2.BranchID
	if mergedBranchID == "" {
		mergedBranchID = fmt.Sprintf("compose-%s-%s", branch1, branch2)
	}
	if err := tree.ValidateBranchID(mergedBranchID); err != nil {
		return nil, nil, err
	}
	if mergedBranchID == branch1 || mergedBranchID == branch2 {
		return nil, nil, fmt.Errorf("%w: merged branch ID %q collides with source branch", tree.ErrInvalidBranchID, mergedBranchID)
	}
	if _, hit := c1.SourceGens[mergedBranchID]; hit {
		return nil, nil, fmt.Errorf("%w: merged branch ID %q collides with constituent branch", tree.ErrInvalidBranchID, mergedBranchID)
	}
	if _, hit := c2.SourceGens[mergedBranchID]; hit {
		return nil, nil, fmt.Errorf("%w: merged branch ID %q collides with constituent branch", tree.ErrInvalidBranchID, mergedBranchID)
	}
	s.mu.Lock()
	_, liveBoxCollision := s.boxes[mergedBranchID]
	s.mu.Unlock()
	if liveBoxCollision {
		return nil, nil, fmt.Errorf("%w: merged branch ID %q collides with live box", tree.ErrInvalidBranchID, mergedBranchID)
	}
	currentRev := s.Tree.CurrentRevision()
	currentBase := s.Tree.CurrentBase()
	revOf := func(p judge.Proof) string {
		if p.Revision != "" {
			return p.Revision
		}
		if p.Brief.Revision != "" {
			return p.Brief.Revision
		}
		return "r0"
	}
	if c1.Proof.Base != currentBase || c2.Proof.Base != currentBase ||
		revOf(c1.Proof) != currentRev || revOf(c2.Proof) != currentRev {
		return nil, nil, fmt.Errorf("%w: candidate base/revision drifted from (%s,%s)", tree.ErrBaseDriftConflict, currentRev, currentBase)
	}

	slotsOf := func(drafts []gate.Draft) []string {
		var out []string
		for _, d := range drafts {
			if d.SlotKey != "" {
				out = append(out, d.SlotKey)
			}
		}
		return out
	}
	fp1 := tree.PatchFootprint{Base: c1.Proof.Base, ReadSet: readSet1, ReadSetKnown: r1Known, FileDiffs: c1.Diffs, Slots: slotsOf(c1.Drafts)}
	fp2 := tree.PatchFootprint{Base: c2.Proof.Base, ReadSet: readSet2, ReadSetKnown: r2Known, FileDiffs: c2.Diffs, Slots: slotsOf(c2.Drafts)}
	mergedDiffs, err := tree.CheckOrthogonal(fp1, fp2)
	if err != nil {
		return nil, nil, err
	}

	// Non-commutative free monoid Draft1 · Draft2 preserves explicit ordered composition (A7).
	orderedDrafts := make([]gate.Draft, 0, len(c1.Drafts)+len(c2.Drafts))
	orderedDrafts = append(orderedDrafts, c1.Drafts...)
	orderedDrafts = append(orderedDrafts, c2.Drafts...)

	// A3: Lattice join of taint watermarks across preserved states.
	mergedTaint := c1.Proof.Brief.TaintLevel
	if c2.Proof.Brief.TaintLevel > mergedTaint {
		mergedTaint = c2.Proof.Brief.TaintLevel
	}

	// Joint clean-room verification over (Base, Diff1 ∪ Diff2, Draft1 · Draft2)
	// preserving the full merged acceptance contract across nested compositions.
	mergedRules, err := mergeRuleSuites(c1.Rules, c2.Rules)
	if err != nil {
		return nil, nil, err
	}
	mergedGoalID := c1.GoalID
	if c1.GoalID != c2.GoalID {
		mergedGoalID += "+" + c2.GoalID
	}

	s.mu.Lock()
	var mergedGoalDigests []string
	for _, c := range []Candidate{c1, c2} {
		if len(c.GoalDigests) == 0 {
			goal, ok := s.goals[c.GoalID]
			if !ok {
				s.mu.Unlock()
				return nil, nil, ErrUnknownGoal
			}
			mergedGoalDigests = append(mergedGoalDigests, goal.ContractDigest())
		} else {
			mergedGoalDigests = append(mergedGoalDigests, c.GoalDigests...)
		}
	}
	mergedGoalDigest := judge.ComputeCompositeGoalDigest(mergedGoalDigests)
	if _, hasBox := s.boxes[mergedBranchID]; hasBox {
		s.mu.Unlock()
		return nil, nil, fmt.Errorf("%w: merged branch ID %q collides with live box", tree.ErrInvalidBranchID, mergedBranchID)
	}
	if existing, hasCand := s.candidates[mergedBranchID]; hasCand && s.isCandidateLiveLocked(existing) {
		s.mu.Unlock()
		return nil, nil, fmt.Errorf("%w: merged branch ID %q collides with live candidate", tree.ErrInvalidBranchID, mergedBranchID)
	}
	if _, busy := s.branchGen[mergedBranchID]; busy {
		s.mu.Unlock()
		return nil, nil, fmt.Errorf("%w: merged branch ID %q already in use", tree.ErrInvalidBranchID, mergedBranchID)
	}
	s.nextBranchGen++
	composeGen := s.nextBranchGen
	s.branchGen[mergedBranchID] = composeGen
	s.mu.Unlock()

	abortCompose := func(phase, reason, base string) {
		s.mu.Lock()
		var tombGen uint64
		if s.branchGen[mergedBranchID] == composeGen {
			delete(s.branchGen, mergedBranchID)
			s.nextBranchGen++
			tombGen = s.nextBranchGen
		}
		s.mu.Unlock()
		if tombGen != 0 {
			s.recordBranchPhase(mergedBranchID, composeGen, branchProgressPatch{
				base:            base,
				phase:           phase,
				scarReason:      reason,
				setFilesChanged: true,
				filesChanged:    len(mergedDiffs),
				setGen:          tombGen,
			})
		}
	}

	s.recordBranchStart(mergedBranchID, mergedGoalID, "compose", currentBase, PhaseJudging, mergedTaint, composeGen)
	s.recordBranchPhase(mergedBranchID, composeGen, branchProgressPatch{
		setFilesChanged: true,
		filesChanged:    len(mergedDiffs),
	})

	proof, scar, err := s.Judge.VerifyWithContract(ctx, s.Tree.BaseDir(), currentRev, currentBase, mergedDiffs, orderedDrafts, mergedTaint, mergedRules, mergedGoalID, mergedGoalDigest)
	if err != nil {
		s.mu.Lock()
		curRev, curBase := s.Tree.CurrentRevision(), s.Tree.CurrentBase()
		s.mu.Unlock()
		if curRev != currentRev || curBase != currentBase {
			err = fmt.Errorf("%w (BASE_MOVED): base moved during compose from (%s,%s) to (%s,%s)",
				ErrBaseMoved, currentRev, currentBase, curRev, curBase)
		} else if errors.Is(err, tree.ErrBaseDriftConflict) || errors.Is(err, tree.ErrRevisionConflict) {
			err = fmt.Errorf("%w (BASE_MOVED): %w", ErrBaseMoved, err)
		}
		abortCompose(PhaseError, err.Error(), "")
		return nil, nil, err
	}
	if scar != nil {
		s.mu.Lock()
		if curRev, curBase := s.Tree.CurrentRevision(), s.Tree.CurrentBase(); curRev != currentRev || curBase != currentBase {
			s.mu.Unlock()
			err := fmt.Errorf("%w (BASE_MOVED): base moved during compose from (%s,%s) to (%s,%s)",
				ErrBaseMoved, currentRev, currentBase, curRev, curBase)
			abortCompose(PhaseError, err.Error(), "")
			return nil, nil, err
		}
		_, err := s.Log.RecordScar(mergedGoalID, scar.Base, scar.DiffDigest, "compose "+branch1+"+"+branch2+" failed: "+scar.Reason)
		s.mu.Unlock()
		if err != nil {
			abortCompose(PhaseError, err.Error(), "")
			return nil, nil, fmt.Errorf("%w: compose scar: %w", ErrScarPersistence, err)
		}
		abortCompose(PhasePruned, scar.Reason, scar.Base)
		return nil, scar, nil
	}

	sourceGens := make(map[string]uint64, len(c1.SourceGens)+len(c2.SourceGens)+2)
	for k, v := range c1.SourceGens {
		sourceGens[k] = v
	}
	for k, v := range c2.SourceGens {
		sourceGens[k] = v
	}
	sourceGens[branch1] = c1.BranchGen
	sourceGens[branch2] = c2.BranchGen

	s.mu.Lock()
	if curRev, curBase := s.Tree.CurrentRevision(), s.Tree.CurrentBase(); curRev != currentRev || curBase != currentBase {
		var tombGen uint64
		if s.branchGen[mergedBranchID] == composeGen {
			delete(s.branchGen, mergedBranchID)
			s.nextBranchGen++
			tombGen = s.nextBranchGen
		}
		s.mu.Unlock()
		err := fmt.Errorf("%w (BASE_MOVED): base moved during compose from (%s,%s) to (%s,%s)",
			ErrBaseMoved, currentRev, currentBase, curRev, curBase)
		if tombGen != 0 {
			s.recordBranchPhase(mergedBranchID, composeGen, branchProgressPatch{
				phase:           PhaseError,
				scarReason:      err.Error(),
				setFilesChanged: true,
				filesChanged:    len(mergedDiffs),
				setGen:          tombGen,
			})
		}
		return nil, nil, err
	}
	if _, hasBox := s.boxes[mergedBranchID]; hasBox {
		s.mu.Unlock()
		return nil, nil, fmt.Errorf("%w: merged branch ID %q collides with live box", tree.ErrInvalidBranchID, mergedBranchID)
	}
	if existing, hasCand := s.candidates[mergedBranchID]; hasCand && s.isCandidateLiveLocked(existing) {
		s.mu.Unlock()
		return nil, nil, fmt.Errorf("%w: merged branch ID %q collides with live candidate", tree.ErrInvalidBranchID, mergedBranchID)
	}
	if curGen := s.branchGen[mergedBranchID]; curGen != composeGen {
		s.mu.Unlock()
		return nil, nil, fmt.Errorf("%w: merged branch ID %q superseded during composition", tree.ErrInvalidBranchID, mergedBranchID)
	}
	if _, hit := sourceGens[mergedBranchID]; hit {
		delete(s.branchGen, mergedBranchID)
		s.nextBranchGen++
		tombGen := s.nextBranchGen
		s.mu.Unlock()
		s.recordBranchPhase(mergedBranchID, composeGen, branchProgressPatch{
			phase:      PhaseError,
			scarReason: fmt.Sprintf("merged branch ID %q collides with constituent branch", mergedBranchID),
			setGen:     tombGen,
		})
		return nil, nil, fmt.Errorf("%w: merged branch ID %q collides with constituent branch", tree.ErrInvalidBranchID, mergedBranchID)
	}
	cur1, ok1 := s.candidates[branch1]
	cur2, ok2 := s.candidates[branch2]
	if !ok1 || cur1.BranchGen != c1.BranchGen || !s.isCandidateLiveLocked(cur1) ||
		!ok2 || cur2.BranchGen != c2.BranchGen || !s.isCandidateLiveLocked(cur2) {
		delete(s.branchGen, mergedBranchID)
		s.nextBranchGen++
		tombGen := s.nextBranchGen
		s.mu.Unlock()
		s.recordBranchPhase(mergedBranchID, composeGen, branchProgressPatch{
			phase:      PhaseError,
			scarReason: "constituent candidate discarded or replaced during composition",
			setGen:     tombGen,
		})
		return nil, nil, fmt.Errorf("%w: constituent candidate discarded or replaced during composition", ErrProposalMismatch)
	}
	s.candidates[mergedBranchID] = cloneCandidate(Candidate{
		BranchID:     mergedBranchID,
		GoalID:       mergedGoalID,
		GoalDigest:   mergedGoalDigest,
		GoalDigests:  mergedGoalDigests,
		BranchGen:    composeGen,
		SourceGens:   sourceGens,
		ComposedFrom: []string{branch1, branch2},
		Diffs:        mergedDiffs,
		Drafts:       orderedDrafts,
		Rules:        cloneRuleSuite(mergedRules),
		HasRules:     true,
		Proof:        *proof,
		ReadSet:      unionReadSets(readSet1, readSet2),
		ReadSetKnown: true,
	})
	s.mu.Unlock()
	s.recordBranchPhase(mergedBranchID, composeGen, branchProgressPatch{
		base:            proof.Base,
		phase:           PhaseVerified,
		clearScarReason: true,
		setTaint:        true,
		taintLevel:      proof.Brief.TaintLevel,
		setFilesChanged: true,
		filesChanged:    len(mergedDiffs),
	})
	return proof, nil, nil
}

// ListCandidates returns all live verified candidate branches awaiting Ring Seal, sorted by BranchID.
func (s *Spine) ListCandidates() []CandidateSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]CandidateSummary, 0, len(s.candidates))
	for _, c := range s.candidates {
		if !s.isCandidateLiveLocked(c) {
			continue
		}
		out = append(out, CandidateSummary{
			BranchID:     c.BranchID,
			GoalID:       c.GoalID,
			ComposedFrom: append([]string(nil), c.ComposedFrom...),
			Proof:        c.Proof,
			ReadSet:      append([]string(nil), c.ReadSet...),
			ReadSetKnown: c.ReadSetKnown,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].BranchID < out[j].BranchID })
	return out
}

// DiffCandidate returns a cryptographically verified, size-bounded unified diff for a live pending candidate.
// Lock ordering strictly preserves Spine.mu -> Tree.mu without holding both locks concurrently.
func (s *Spine) DiffCandidate(branchID string, maxBytes int) (*tree.VerifiedDiff, error) {
	if err := tree.ValidateBranchID(branchID); err != nil {
		return nil, err
	}

	s.mu.Lock()
	rawCand, ok := s.candidates[branchID]
	if !ok || !s.isCandidateLiveLocked(rawCand) {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", ErrUnknownCandidate, branchID)
	}
	cand := cloneCandidate(rawCand)
	s.mu.Unlock()

	if _, err := tree.VerifyDiffIntegrity(cand.Proof.Base, cand.Proof.DiffDigest, cand.Diffs); err != nil {
		return nil, err
	}
	computedDraftDigest := judge.ComputeDraftDigest(cand.Drafts)
	if computedDraftDigest != cand.Proof.DraftDigest {
		return nil, fmt.Errorf("%w: draft digest %s != proof %s", ErrDiffDigestMismatch, computedDraftDigest, cand.Proof.DraftDigest)
	}
	computedProposalDigest := judge.ComputeProposalDigest(cand.Proof.Base, cand.Proof.DiffDigest, cand.Proof.DraftDigest)
	if computedProposalDigest != cand.Proof.ProposalDigest {
		return nil, fmt.Errorf("%w: proposal digest %s != proof %s", ErrDiffDigestMismatch, computedProposalDigest, cand.Proof.ProposalDigest)
	}
	if s.Judge != nil {
		if err := s.Judge.VerifyProof(cand.Proof); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrDiffDigestMismatch, err)
		}
	}

	expectedRev := cand.Proof.Revision
	if expectedRev == "" {
		expectedRev = cand.Proof.Brief.Revision
	}
	if expectedRev == "" {
		expectedRev = "r0"
	}

	return s.Tree.BuildVerifiedDiff(
		branchID,
		expectedRev,
		cand.Proof.Base,
		cand.Proof.DiffDigest,
		cand.Proof.ProposalDigest,
		cand.Diffs,
		maxBytes,
	)
}

// DiscardBranch lets a human explicitly reject one candidate branch (optionally recording a Scar in Log).
func (s *Spine) DiscardBranch(branchID, reason string) error {
	s.mu.Lock()
	if s.ephemeralGateSessions[branchID] {
		s.mu.Unlock()
		return ErrBoxSessionConflict
	}
	goalID, hasGoal := s.boxGoals[branchID]
	_, hasBox := s.boxes[branchID]
	cand, hasCand := s.candidates[branchID]
	gen := s.branchGen[branchID]
	if goalID == "" && hasCand {
		goalID = cand.GoalID
	}
	if !hasGoal && !hasBox && !hasCand {
		s.mu.Unlock()
		return fmt.Errorf("%w: %s", tree.ErrUnknownBranch, branchID)
	}
	isComposed := hasCand && len(cand.ComposedFrom) > 0
	s.mu.Unlock()

	if !isComposed && !hasBox && !s.Tree.HasBranch(branchID) && !hasCand {
		return fmt.Errorf("%w: %s", tree.ErrUnknownBranch, branchID)
	}
	if reason != "" {
		if _, err := s.Log.RecordScar(goalID, s.Tree.CurrentBase(), cand.Proof.DiffDigest, "human rejected "+branchID+": "+reason); err != nil {
			return fmt.Errorf("%w: rejection scar: %w", ErrScarPersistence, err)
		}
	}
	if isComposed && !hasBox && !hasGoal {
		var invalidated []invalidatedBranch
		var tombGen uint64
		matched := false
		s.mu.Lock()
		if gen != 0 && s.branchGen[branchID] == gen {
			delete(s.candidates, branchID)
			delete(s.branchGen, branchID)
			delete(s.branchForkRev, branchID)
			delete(s.branchForkBase, branchID)
			s.nextBranchGen++
			tombGen = s.nextBranchGen
			invalidated = s.invalidateCompositesReferencingLocked(branchID)
			matched = true
		}
		s.mu.Unlock()
		s.markInvalidatedCompositesPruned(invalidated, "constituent branch "+branchID+" discarded")
		if matched {
			s.recordBranchPhase(branchID, gen, branchProgressPatch{
				goalID:     goalID,
				phase:      PhaseDiscarded,
				scarReason: reason,
				setGen:     tombGen,
			})
		}
		return nil
	}
	if !hasBox && !s.Tree.HasBranch(branchID) {
		// Phase 1: Invalidate & revoke box proxy token BEFORE clearing boxGoals and Gate taint.
		s.mu.Lock()
		if gen != 0 && s.branchGen[branchID] != gen {
			s.mu.Unlock()
			return nil
		}
		if s.ephemeralGateSessions[branchID] {
			s.mu.Unlock()
			return ErrBoxSessionConflict
		}
		_, hadCandidate := s.candidates[branchID]
		hadKernelState := s.branchGen[branchID] != 0 || hadCandidate || s.boxGoals[branchID] != "" ||
			(s.boxGateTokens[branchID] != "" && !s.ephemeralGateSessions[branchID])
		revokeFn := s.revokeBoxGateToken
		for {
			revokedToken := s.boxGateTokens[branchID]
			if revokedToken == "" {
				break
			}
			delete(s.boxGateTokens, branchID)
			if revokeFn == nil {
				break
			}
			s.mu.Unlock()
			revokeFn(revokedToken)
			s.mu.Lock()
			if gen != 0 && s.branchGen[branchID] != gen {
				s.mu.Unlock()
				return nil
			}
			if s.ephemeralGateSessions[branchID] {
				s.mu.Unlock()
				return ErrBoxSessionConflict
			}
		}
		delete(s.boxes, branchID)
		delete(s.branchGen, branchID)
		delete(s.branchForkRev, branchID)
		delete(s.branchForkBase, branchID)
		s.nextBranchGen++
		tombGen := s.nextBranchGen
		delete(s.candidates, branchID)
		delete(s.boxGoals, branchID)
		invalidated := s.invalidateCompositesReferencingLocked(branchID)
		s.Gate.PurgeBoxDrafts(branchID)
		if hadKernelState {
			s.Gate.ClearBoxTaint(branchID)
		}
		s.mu.Unlock()
		s.markInvalidatedCompositesPruned(invalidated, "constituent branch "+branchID+" discarded")
		s.recordBranchPhase(branchID, gen, branchProgressPatch{
			goalID:     goalID,
			phase:      PhaseDiscarded,
			scarReason: reason,
			setGen:     tombGen,
		})
		return nil
	}

	return s.pruneBoxIfGenWithPhase(branchID, gen, goalID, PhaseDiscarded, reason, false)
}

// VerifyOrthogonalCompose checks Axiom 7: verifies disjoint Read/Write/Slot sets between two parallel branches
// AND re-runs air-gapped Judge verification on the combined Diff_1 ⊕ Diff_2 before allowing collapse.
func (s *Spine) VerifyOrthogonalCompose(
	ctx context.Context,
	goalID string,
	p1, p2 tree.PatchFootprint,
	rules judge.RuleSuite,
) (*judge.Proof, *judge.Scar, []tree.FileDiff, error) {
	mergedDiffs, err := tree.CheckOrthogonal(p1, p2)
	if err != nil {
		return nil, nil, nil, err
	}
	s.mu.Lock()
	goal, ok := s.goals[goalID]
	currentRev := s.Tree.CurrentRevision()
	currentBase := s.Tree.CurrentBase()
	s.mu.Unlock()
	if !ok {
		return nil, nil, nil, ErrUnknownGoal
	}
	if p1.Base != currentBase {
		return nil, nil, nil, fmt.Errorf("%w (BASE_MOVED): %w: footprint base %s != current base %s",
			ErrBaseMoved, tree.ErrBaseDriftConflict, p1.Base, currentBase)
	}
	effectiveRules, err := mergeRuleSuites(goal.Rules, rules)
	if err != nil {
		return nil, nil, nil, err
	}
	goalDigest := goal.ContractDigest()
	proof, scar, err := s.Judge.VerifyWithContract(ctx, s.Tree.BaseDir(), currentRev, currentBase, mergedDiffs, nil, gate.TaintPublic, effectiveRules, goalID, goalDigest)
	if err != nil {
		s.mu.Lock()
		curRev, curBase := s.Tree.CurrentRevision(), s.Tree.CurrentBase()
		s.mu.Unlock()
		if curRev != currentRev || curBase != currentBase {
			return nil, nil, nil, fmt.Errorf("%w (BASE_MOVED): base moved during orthogonal compose from (%s,%s) to (%s,%s)",
				ErrBaseMoved, currentRev, currentBase, curRev, curBase)
		}
		if errors.Is(err, tree.ErrBaseDriftConflict) || errors.Is(err, tree.ErrRevisionConflict) {
			return nil, nil, nil, fmt.Errorf("%w (BASE_MOVED): %w", ErrBaseMoved, err)
		}
		return nil, nil, nil, err
	}
	if scar != nil {
		s.mu.Lock()
		if curRev, curBase := s.Tree.CurrentRevision(), s.Tree.CurrentBase(); curRev != currentRev || curBase != currentBase {
			s.mu.Unlock()
			return nil, nil, nil, fmt.Errorf("%w (BASE_MOVED): base moved during orthogonal compose from (%s,%s) to (%s,%s)",
				ErrBaseMoved, currentRev, currentBase, curRev, curBase)
		}
		_, err := s.Log.RecordScar(goalID, scar.Base, scar.DiffDigest, "orthogonal merge failed joint Judge: "+scar.Reason)
		s.mu.Unlock()
		if err != nil {
			return nil, nil, nil, fmt.Errorf("%w: compose scar: %w", ErrScarPersistence, err)
		}
		return nil, scar, nil, nil
	}
	synthID := "merged-" + proof.DiffDigest[:8]
	s.mu.Lock()
	if curRev, curBase := s.Tree.CurrentRevision(), s.Tree.CurrentBase(); curRev != currentRev || curBase != currentBase {
		s.mu.Unlock()
		return nil, nil, nil, fmt.Errorf("%w (BASE_MOVED): base moved during orthogonal compose from (%s,%s) to (%s,%s)",
			ErrBaseMoved, currentRev, currentBase, curRev, curBase)
	}
	s.nextBranchGen++
	gen := s.nextBranchGen
	s.branchGen[synthID] = gen
	s.candidates[synthID] = cloneCandidate(Candidate{
		BranchID:     synthID,
		GoalID:       goalID,
		GoalDigest:   goalDigest,
		GoalDigests:  []string{goalDigest},
		BranchGen:    gen,
		Diffs:        mergedDiffs,
		Rules:        cloneRuleSuite(effectiveRules),
		HasRules:     true,
		Proof:        *proof,
		ReadSet:      unionReadSets(p1.ReadSet, p2.ReadSet),
		ReadSetKnown: true,
	})
	s.mu.Unlock()
	s.recordBranchStart(synthID, goalID, "compose", proof.Base, PhaseVerified, proof.Brief.TaintLevel, gen)
	s.recordBranchPhase(synthID, gen, branchProgressPatch{
		setFilesChanged: true,
		filesChanged:    len(mergedDiffs),
	})
	return proof, nil, mergedDiffs, nil
}

func (s *Spine) isCandidateLiveLocked(c Candidate) bool {
	if c.BranchGen == 0 || s.branchGen[c.BranchID] != c.BranchGen {
		return false
	}
	for srcID, srcGen := range c.SourceGens {
		if srcGen == 0 || s.branchGen[srcID] != srcGen {
			return false
		}
	}
	return true
}

func cloneRuleSuite(r judge.RuleSuite) judge.RuleSuite {
	cp := r
	if r.ProtectedPaths != nil {
		cp.ProtectedPaths = append([]string(nil), r.ProtectedPaths...)
	}
	if r.PinnedBasePaths != nil {
		cp.PinnedBasePaths = append([]string(nil), r.PinnedBasePaths...)
	}
	if r.AllowedPrefixes != nil {
		cp.AllowedPrefixes = append([]string(nil), r.AllowedPrefixes...)
	}
	return cp
}

func mergeRuleSuites(r1, r2 judge.RuleSuite) (judge.RuleSuite, error) {
	merged := cloneRuleSuite(r1)
	if merged.ID == "" {
		merged.ID = r2.ID
	}
	if merged.PolicyVersion == "" {
		merged.PolicyVersion = r2.PolicyVersion
	}
	if strings.TrimSpace(r2.Command) != "" && r2.Command != r1.Command {
		if strings.TrimSpace(r1.Command) == "" {
			merged.Command = r2.Command
		} else {
			// Each script must be a single argument so caller syntax cannot change the conjunction.
			quote := func(cmd string) string { return "'" + strings.ReplaceAll(cmd, "'", "'\\''") + "'" }
			merged.Command = "sh -c " + quote(r1.Command) + " && sh -c " + quote(r2.Command)
		}
	}
	merged.ExplicitNA = strings.TrimSpace(merged.Command) == "" && r1.ExplicitNA && r2.ExplicitNA
	merged.ProtectedPaths = appendUniqueStrings(r1.ProtectedPaths, r2.ProtectedPaths)
	merged.PinnedBasePaths = appendUniqueStrings(r1.PinnedBasePaths, r2.PinnedBasePaths)
	// Empty denotes unrestricted, so a disjoint intersection must fail closed.
	if len(r1.AllowedPrefixes) == 0 {
		merged.AllowedPrefixes = append([]string(nil), r2.AllowedPrefixes...)
	} else if len(r2.AllowedPrefixes) > 0 {
		var prefixes []string
		for _, a := range r1.AllowedPrefixes {
			for _, b := range r2.AllowedPrefixes {
				switch {
				case strings.HasPrefix(filepath.ToSlash(a), filepath.ToSlash(b)):
					prefixes = append(prefixes, a)
				case strings.HasPrefix(filepath.ToSlash(b), filepath.ToSlash(a)):
					prefixes = append(prefixes, b)
				}
			}
		}
		if len(prefixes) == 0 {
			return judge.RuleSuite{}, errors.New("core: disjoint allowed prefixes")
		}
		merged.AllowedPrefixes = appendUniqueStrings(nil, prefixes)
	}
	return merged, nil
}

func appendUniqueStrings(a, b []string) []string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, s := range a {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	for _, s := range b {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

func cloneCandidate(c Candidate) Candidate {
	cp := c
	cp.GoalDigests = append([]string(nil), c.GoalDigests...)
	cp.Proof.Brief.FilesChanged = append([]string(nil), c.Proof.Brief.FilesChanged...)
	cp.Proof.Brief.DraftPreviews = append([]string(nil), c.Proof.Brief.DraftPreviews...)
	if c.SourceGens != nil {
		cp.SourceGens = make(map[string]uint64, len(c.SourceGens))
		for k, v := range c.SourceGens {
			cp.SourceGens[k] = v
		}
	}
	if c.ComposedFrom != nil {
		cp.ComposedFrom = append([]string(nil), c.ComposedFrom...)
	}
	if c.Diffs != nil {
		cp.Diffs = make([]tree.FileDiff, len(c.Diffs))
		for i, d := range c.Diffs {
			cp.Diffs[i] = d
			if d.Data != nil {
				cp.Diffs[i].Data = append([]byte(nil), d.Data...)
			}
		}
	}
	if c.Drafts != nil {
		cp.Drafts = make([]gate.Draft, len(c.Drafts))
		for i, d := range c.Drafts {
			cp.Drafts[i] = d
			if d.Payload != nil {
				cp.Drafts[i].Payload = append([]byte(nil), d.Payload...)
			}
			if d.Metadata != nil {
				cp.Drafts[i].Metadata = make(map[string]string, len(d.Metadata))
				for k, v := range d.Metadata {
					cp.Drafts[i].Metadata[k] = v
				}
			}
		}
	}
	cp.Rules = cloneRuleSuite(c.Rules)
	if c.ReadSet != nil {
		cp.ReadSet = append([]string(nil), c.ReadSet...)
	}
	return cp
}

func (s *Spine) invalidateCompositesReferencingLocked(branchID string) []invalidatedBranch {
	var invalidated []invalidatedBranch
	for id, c := range s.candidates {
		if _, ok := c.SourceGens[branchID]; ok {
			s.nextBranchGen++
			tombGen := s.nextBranchGen
			delete(s.candidates, id)
			delete(s.branchGen, id)
			delete(s.branchForkRev, id)
			delete(s.branchForkBase, id)
			invalidated = append(invalidated, invalidatedBranch{
				id:           id,
				gen:          c.BranchGen,
				tombstoneGen: tombGen,
			})
		}
	}
	return invalidated
}

func (s *Spine) pruneBoxIfGen(branchID string, expectedGen uint64) error {
	return s.pruneBoxIfGenWithPhase(branchID, expectedGen, "", PhasePruned, "", true)
}

func (s *Spine) pruneBoxIfGenWithPhase(branchID string, expectedGen uint64, goalID, phase, reason string, onlyIfActive bool) error {
	unlock := s.lockBranchOp(branchID)
	defer unlock()
	return s.pruneBoxIfGenLocked(branchID, expectedGen, goalID, phase, reason, onlyIfActive)
}

func (s *Spine) pruneBoxIfGenLocked(branchID string, expectedGen uint64, goalID, phase, reason string, onlyIfActive bool) error {
	// Phase 1: Invalidate s.boxGateTokens[branchID] under s.mu and revoke in SpineHub
	// BEFORE clearing boxGoals, Gate taint, or rewinding the branch workspace.
	s.mu.Lock()
	if expectedGen == 0 || s.branchGen[branchID] != expectedGen {
		s.mu.Unlock()
		return nil
	}
	revokedToken := s.boxGateTokens[branchID]
	delete(s.boxGateTokens, branchID)
	revokeFn := s.revokeBoxGateToken
	if revokedToken != "" && revokeFn != nil {
		s.mu.Unlock()
		revokeFn(revokedToken)
		s.mu.Lock()
		if s.branchGen[branchID] != expectedGen {
			s.mu.Unlock()
			return nil
		}
		if extraTok := s.boxGateTokens[branchID]; extraTok != "" {
			delete(s.boxGateTokens, branchID)
			s.mu.Unlock()
			revokeFn(extraTok)
			s.mu.Lock()
			if s.branchGen[branchID] != expectedGen {
				s.mu.Unlock()
				return nil
			}
		}
	}
	inst, hasInst := s.boxes[branchID]
	if goalID == "" {
		goalID = s.boxGoals[branchID]
	}
	delete(s.boxes, branchID)
	delete(s.branchGen, branchID)
	delete(s.branchForkRev, branchID)
	delete(s.branchForkBase, branchID)
	s.nextBranchGen++
	tombGen := s.nextBranchGen
	delete(s.boxGoals, branchID)
	delete(s.candidates, branchID)
	invalidated := s.invalidateCompositesReferencingLocked(branchID)
	s.Gate.PurgeBoxDrafts(branchID)
	s.Gate.ClearBoxTaint(branchID)
	var rewindErr error
	if s.Tree.HasBranch(branchID) {
		rewindErr = s.Tree.Rewind(branchID)
	}
	s.mu.Unlock()

	s.markInvalidatedCompositesPruned(invalidated, "constituent branch "+branchID+" pruned")
	s.recordBranchPhase(branchID, expectedGen, branchProgressPatch{
		goalID:       goalID,
		phase:        phase,
		scarReason:   reason,
		onlyIfActive: onlyIfActive,
		setGen:       tombGen,
	})

	if hasInst {
		_ = inst.Driver.Destroy(context.Background(), branchID)
	}
	return rewindErr
}
