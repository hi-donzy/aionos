package core

import (
	"sort"
	"time"
)

const (
	PhaseForking   = "forking"
	PhaseRunning   = "running"
	PhaseJudging   = "judging"
	PhaseVerified  = "verified"
	PhaseFrozen    = "frozen"
	PhasePruned    = "pruned"
	PhaseCollapsed = "collapsed"
	PhaseDiscarded = "discarded"
	PhaseError     = "error"

	maxRetainedTerminalBranches = 64
)

// BranchProgress captures the live or terminal lifecycle state of a speculative Box branch.
type BranchProgress struct {
	BranchID     string    `json:"branch_id"`
	GoalID       string    `json:"goal_id,omitempty"`
	Driver       string    `json:"driver,omitempty"`
	Phase        string    `json:"phase"` // "forking" | "running" | "judging" | "verified" | "frozen" | "pruned" | "collapsed" | "discarded" | "error"
	Base         string    `json:"base,omitempty"`
	StartedAt    time.Time `json:"started_at"`
	UpdatedAt    time.Time `json:"updated_at"`
	DurationMS   int64     `json:"duration_ms"`
	ScarReason   string    `json:"scar_reason,omitempty"`
	TaintLevel   int       `json:"taint_level"`
	FilesChanged int       `json:"files_changed"`
}

type branchProgressRecord struct {
	gen      uint64
	progress BranchProgress
}

type branchProgressPatch struct {
	goalID          string
	driver          string
	base            string
	phase           string
	scarReason      string
	clearScarReason bool
	setTaint        bool
	taintLevel      int
	setFilesChanged bool
	filesChanged    int
	onlyIfActive    bool
	setGen          uint64
}

func isTerminalBranchPhase(phase string) bool {
	switch phase {
	case PhasePruned, PhaseCollapsed, PhaseDiscarded, PhaseError:
		return true
	default:
		return false
	}
}

func isInFlightBranchPhase(phase string) bool {
	switch phase {
	case PhaseForking, PhaseRunning, PhaseJudging:
		return true
	default:
		return false
	}
}

type invalidatedBranch struct {
	id           string
	gen          uint64
	tombstoneGen uint64
}

func (s *Spine) recordBranchStart(branchID, goalID, driver, base, phase string, taint int, gen uint64) {
	if branchID == "" || gen == 0 {
		return
	}
	now := time.Now().UTC()

	s.progressMu.Lock()
	defer s.progressMu.Unlock()
	if s.branchProgress == nil {
		s.branchProgress = make(map[string]*branchProgressRecord)
	}
	if existing, ok := s.branchProgress[branchID]; ok && existing.gen != 0 && gen < existing.gen {
		return
	}
	s.branchProgress[branchID] = &branchProgressRecord{
		gen: gen,
		progress: BranchProgress{
			BranchID:   branchID,
			GoalID:     goalID,
			Driver:     driver,
			Phase:      phase,
			Base:       base,
			StartedAt:  now,
			UpdatedAt:  now,
			DurationMS: 0,
			TaintLevel: taint,
		},
	}
	if isTerminalBranchPhase(phase) {
		s.pruneRetainedTerminalBranchesLocked()
	}
}

func (s *Spine) recordBranchPhase(branchID string, gen uint64, patch branchProgressPatch) {
	if branchID == "" || gen == 0 {
		return
	}
	now := time.Now().UTC()

	s.progressMu.Lock()
	defer s.progressMu.Unlock()
	if s.branchProgress == nil {
		s.branchProgress = make(map[string]*branchProgressRecord)
	}
	rec, ok := s.branchProgress[branchID]
	if ok {
		if rec.gen != gen {
			return
		}
		if isTerminalBranchPhase(rec.progress.Phase) {
			// Never allow an already-terminal record to resurrect to a non-terminal phase
			// or to be overwritten when patch.onlyIfActive is requested.
			if patch.onlyIfActive || !isTerminalBranchPhase(patch.phase) {
				return
			}
		}
	} else {
		if patch.onlyIfActive {
			return
		}
		rec = &branchProgressRecord{
			gen: gen,
			progress: BranchProgress{
				BranchID:  branchID,
				StartedAt: now,
				UpdatedAt: now,
			},
		}
		s.branchProgress[branchID] = rec
	}

	if patch.setGen != 0 {
		rec.gen = patch.setGen
	}
	if patch.goalID != "" {
		rec.progress.GoalID = patch.goalID
	}
	if patch.driver != "" {
		rec.progress.Driver = patch.driver
	}
	if patch.base != "" {
		rec.progress.Base = patch.base
	}
	if patch.phase != "" {
		rec.progress.Phase = patch.phase
	}
	if patch.clearScarReason {
		rec.progress.ScarReason = ""
	}
	if patch.scarReason != "" {
		rec.progress.ScarReason = patch.scarReason
	}
	if patch.setTaint {
		rec.progress.TaintLevel = patch.taintLevel
	}
	if patch.setFilesChanged {
		rec.progress.FilesChanged = patch.filesChanged
	}
	rec.progress.UpdatedAt = now
	if dur := now.Sub(rec.progress.StartedAt).Milliseconds(); dur >= 0 {
		rec.progress.DurationMS = dur
	}

	if isTerminalBranchPhase(rec.progress.Phase) {
		s.pruneRetainedTerminalBranchesLocked()
	}
}

func (s *Spine) markInvalidatedCompositesPruned(items []invalidatedBranch, reason string) {
	for _, it := range items {
		s.recordBranchPhase(it.id, it.gen, branchProgressPatch{
			phase:        PhasePruned,
			scarReason:   reason,
			onlyIfActive: true,
			setGen:       it.tombstoneGen,
		})
	}
}

func (s *Spine) pruneRetainedTerminalBranchesLocked() {
	var terminals []*branchProgressRecord
	for _, rec := range s.branchProgress {
		if isTerminalBranchPhase(rec.progress.Phase) {
			terminals = append(terminals, rec)
		}
	}
	if len(terminals) <= maxRetainedTerminalBranches {
		return
	}
	sort.Slice(terminals, func(i, j int) bool {
		ti, tj := terminals[i].progress.UpdatedAt, terminals[j].progress.UpdatedAt
		if !ti.Equal(tj) {
			return ti.After(tj)
		}
		return terminals[i].progress.BranchID < terminals[j].progress.BranchID
	})
	for _, old := range terminals[maxRetainedTerminalBranches:] {
		delete(s.branchProgress, old.progress.BranchID)
	}
}

// ListBranches returns a deterministic, non-nil snapshot of active/pending and recently completed branches.
// Active/pending branches are ordered first by StartedAt desc then BranchID; terminal branches follow
// ordered by UpdatedAt desc then BranchID. Acquires only the leaf progressMu lock.
func (s *Spine) ListBranches() []BranchProgress {
	now := time.Now().UTC()

	s.progressMu.Lock()
	active := make([]BranchProgress, 0, len(s.branchProgress))
	terminal := make([]BranchProgress, 0, len(s.branchProgress))
	for _, rec := range s.branchProgress {
		cp := rec.progress
		if isInFlightBranchPhase(cp.Phase) {
			if dur := now.Sub(cp.StartedAt).Milliseconds(); dur > cp.DurationMS {
				cp.DurationMS = dur
			}
		}
		if isTerminalBranchPhase(cp.Phase) {
			terminal = append(terminal, cp)
		} else {
			active = append(active, cp)
		}
	}
	s.progressMu.Unlock()

	sort.Slice(active, func(i, j int) bool {
		if !active[i].StartedAt.Equal(active[j].StartedAt) {
			return active[i].StartedAt.After(active[j].StartedAt)
		}
		return active[i].BranchID < active[j].BranchID
	})
	sort.Slice(terminal, func(i, j int) bool {
		if !terminal[i].UpdatedAt.Equal(terminal[j].UpdatedAt) {
			return terminal[i].UpdatedAt.After(terminal[j].UpdatedAt)
		}
		return terminal[i].BranchID < terminal[j].BranchID
	})

	out := make([]BranchProgress, 0, len(active)+len(terminal))
	out = append(out, active...)
	out = append(out, terminal...)
	return out
}
