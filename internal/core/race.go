package core

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/ring"
	"github.com/hi-donzy/aionos/internal/tree"
)

// RaceCandidate defines one parallel world branch in an N-way speculative race.
type RaceCandidate struct {
	BranchID  string `json:"branch_id"`
	ImageName string `json:"image_name"`
	Command   string `json:"command"`
}

// RaceRequest dispatches N competing branches from the same Base in parallel.
// When KeepAllSurvivors is true (Human Judge mode), all branches passing clean-room safety
// are preserved and 43ms-frozen to 0 RAM so the human can compare and seal their preferred one.
type RaceRequest struct {
	Goal             ring.Goal       `json:"goal"`
	Candidates       []RaceCandidate `json:"candidates"`
	Count            int             `json:"count,omitempty"`              // Optional: replicate single candidate across 1..8 parallel boxes
	KeepAllSurvivors bool            `json:"keep_all_survivors,omitempty"` // true = Human Judge mode (keep all clean survivors)
	FreezeWinner     bool            `json:"freeze_winner"`                // Immediately freeze surviving Box(es) to 0 RAM while awaiting Ring Seal
}

// SurvivorCandidate holds one clean-room-verified branch ready for human side-by-side comparison & Seal.
type SurvivorCandidate struct {
	BranchID   string      `json:"branch_id"`
	Driver     string      `json:"driver"`
	DurationMS int64       `json:"duration_ms"`
	Output     string      `json:"output"`
	Frozen     bool        `json:"frozen"`
	FreezeMS   int64       `json:"freeze_ms,omitempty"`
	Proof      judge.Proof `json:"proof"`
}

// BranchOutcome summarizes what happened to one competing branch during Race.
type BranchOutcome struct {
	BranchID   string `json:"branch_id"`
	Driver     string `json:"driver"`
	Status     string `json:"status"` // "winner" | "survivor" | "pruned" | "discarded_surplus" | "step_error"
	DurationMS int64  `json:"duration_ms"`
	Output     string `json:"output,omitempty"`
	ScarReason string `json:"scar_reason,omitempty"`
}

// RaceResult reports the winning Proof (auto mode) or all surviving candidates (human-judge mode) plus pruned counts.
type RaceResult struct {
	GoalID         string              `json:"goal_id"`
	JudgeMode      string              `json:"judge_mode"` // "auto" | "human"
	WinnerBranchID string              `json:"winner_branch_id,omitempty"`
	WinnerFrozen   bool                `json:"winner_frozen"`
	FreezeMS       int64               `json:"freeze_ms,omitempty"`
	WinnerProof    *judge.Proof        `json:"winner_proof,omitempty"`
	Survivors      []SurvivorCandidate `json:"survivors,omitempty"`
	PrunedCount    int                 `json:"pruned_count"`
	Outcomes       []BranchOutcome     `json:"outcomes"`
	DurationMS     int64               `json:"duration_ms"`
}

// Race executes N parallel Box branches concurrently, verifies each inside 100% air-gapped Judge,
// prunes failed branches into Log Scars, and either keeps the best 1 (auto) or all clean survivors (human).
func (s *Spine) Race(ctx context.Context, req RaceRequest) (*RaceResult, error) {
	candidates := expandCandidates(req)
	if len(candidates) == 0 {
		return nil, fmt.Errorf("race requires at least one candidate branch")
	}
	if err := s.Bind(req.Goal); err != nil {
		return nil, err
	}

	startAll := time.Now()
	type evalResult struct {
		idx     int
		gen     uint64
		outcome BranchOutcome
		proof   *judge.Proof
		scarErr error
	}

	results := make([]evalResult, len(candidates))
	var wg sync.WaitGroup

	for i, cand := range candidates {
		wg.Add(1)
		go func(idx int, c RaceCandidate) {
			defer wg.Done()
			t0 := time.Now()
			branchID := c.BranchID
			if branchID == "" {
				branchID = fmt.Sprintf("%s-box-%d", req.Goal.ID, idx+1)
			}
			img := c.ImageName
			if img == "" {
				img = "dev-alpine"
			}

			inst, gen, err := s.forkBoxWithGen(req.Goal.ID, branchID, img)
			if err != nil {
				if gen == 0 && tree.ValidateBranchID(branchID) == nil {
					s.mu.Lock()
					_, hasBox := s.boxes[branchID]
					_, hasCand := s.candidates[branchID]
					var errGen uint64
					if !hasBox && !hasCand {
						s.nextBranchGen++
						errGen = s.nextBranchGen
					}
					s.mu.Unlock()
					if errGen != 0 {
						s.recordBranchStart(branchID, req.Goal.ID, "", s.Tree.CurrentBase(), PhaseError, 0, errGen)
						s.recordBranchPhase(branchID, errGen, branchProgressPatch{
							phase:      PhaseError,
							scarReason: err.Error(),
						})
					}
				}
				results[idx] = evalResult{
					idx: idx,
					gen: gen,
					outcome: BranchOutcome{
						BranchID:   branchID,
						Status:     "step_error",
						DurationMS: time.Since(t0).Milliseconds(),
						ScarReason: err.Error(),
					},
				}
				return
			}
			drvKind := string(inst.Driver.Kind())
			out, stepErr := s.StepBox(ctx, branchID, c.Command, 200, 50)
			if stepErr != nil {
				if errors.Is(stepErr, ErrScarPersistence) {
					results[idx] = evalResult{
						idx:     idx,
						scarErr: stepErr,
						outcome: BranchOutcome{
							BranchID:   branchID,
							Driver:     drvKind,
							Status:     "step_error",
							DurationMS: time.Since(t0).Milliseconds(),
							Output:     out,
							ScarReason: stepErr.Error(),
						},
					}
					return
				}
				if !errors.Is(stepErr, box.ErrQuotaExhausted) {
					if _, sErr := s.Log.RecordScar(req.Goal.ID, s.Tree.CurrentBase(), "", fmt.Sprintf("race branch %s step failed: %v", branchID, stepErr)); sErr != nil {
						wrapped := fmt.Errorf("%w: race step scar: %w", ErrScarPersistence, sErr)
						results[idx] = evalResult{
							idx:     idx,
							scarErr: wrapped,
							outcome: BranchOutcome{
								BranchID:   branchID,
								Driver:     drvKind,
								Status:     "step_error",
								DurationMS: time.Since(t0).Milliseconds(),
								Output:     out,
								ScarReason: wrapped.Error(),
							},
						}
						return
					}
					_ = s.pruneBoxIfGenWithPhase(branchID, gen, req.Goal.ID, PhasePruned, stepErr.Error(), false)
				}
				results[idx] = evalResult{
					idx: idx,
					gen: gen,
					outcome: BranchOutcome{
						BranchID:   branchID,
						Driver:     drvKind,
						Status:     "pruned",
						DurationMS: time.Since(t0).Milliseconds(),
						Output:     out,
						ScarReason: stepErr.Error(),
					},
				}
				return
			}

			proof, scar, vErr := s.VerifyBranch(ctx, branchID)
			if vErr != nil {
				if errors.Is(vErr, ErrScarPersistence) {
					results[idx] = evalResult{
						idx:     idx,
						scarErr: vErr,
						outcome: BranchOutcome{
							BranchID:   branchID,
							Driver:     drvKind,
							Status:     "step_error",
							DurationMS: time.Since(t0).Milliseconds(),
							Output:     out,
							ScarReason: vErr.Error(),
						},
					}
					return
				}
				_ = s.pruneBoxIfGenWithPhase(branchID, gen, req.Goal.ID, PhaseError, vErr.Error(), false)
				results[idx] = evalResult{
					idx: idx,
					gen: gen,
					outcome: BranchOutcome{
						BranchID:   branchID,
						Driver:     drvKind,
						Status:     "step_error",
						DurationMS: time.Since(t0).Milliseconds(),
						Output:     out,
						ScarReason: vErr.Error(),
					},
				}
				return
			}
			if scar != nil {
				results[idx] = evalResult{
					idx: idx,
					outcome: BranchOutcome{
						BranchID:   branchID,
						Driver:     drvKind,
						Status:     "pruned",
						DurationMS: time.Since(t0).Milliseconds(),
						Output:     out,
						ScarReason: scar.Reason,
					},
				}
				return
			}
			results[idx] = evalResult{
				idx:   idx,
				gen:   gen,
				proof: proof,
				outcome: BranchOutcome{
					BranchID:   branchID,
					Driver:     drvKind,
					Status:     "verified",
					DurationMS: time.Since(t0).Milliseconds(),
					Output:     out,
				},
			}
		}(i, cand)
	}
	wg.Wait()

	for _, r := range results {
		if r.scarErr != nil {
			return nil, r.scarErr
		}
	}

	mode := "auto"
	if req.KeepAllSurvivors {
		mode = "human"
	}
	res := &RaceResult{
		GoalID:    req.Goal.ID,
		JudgeMode: mode,
		Outcomes:  make([]BranchOutcome, len(results)),
	}

	winnerIdx := -1
	for i, r := range results {
		res.Outcomes[i] = r.outcome
		if r.outcome.Status == "pruned" || r.outcome.Status == "step_error" {
			res.PrunedCount++
			continue
		}
		if r.proof == nil {
			continue
		}

		if req.KeepAllSurvivors {
			// Human Judge mode: keep EVERY clean-room-safe candidate and freeze to 0 RAM!
			surv := SurvivorCandidate{
				BranchID:   r.outcome.BranchID,
				Driver:     r.outcome.Driver,
				DurationMS: r.outcome.DurationMS,
				Output:     r.outcome.Output,
				Proof:      *r.proof,
			}
			if req.FreezeWinner {
				snapDir := filepath.Join(os.TempDir(), "aios-snaps", r.outcome.BranchID)
				ft0 := time.Now()
				if err := s.FreezeBox(ctx, r.outcome.BranchID, snapDir); err == nil {
					surv.Frozen = true
					surv.FreezeMS = time.Since(ft0).Milliseconds()
				}
			}
			res.Survivors = append(res.Survivors, surv)
			res.Outcomes[i].Status = "survivor"
			if winnerIdx == -1 {
				winnerIdx = i
				res.WinnerBranchID = r.outcome.BranchID
				res.WinnerProof = r.proof
				res.WinnerFrozen = surv.Frozen
				res.FreezeMS = surv.FreezeMS
			}
		} else {
			// Auto Judge mode: pick first verified survivor and discard surplus branches.
			if winnerIdx == -1 {
				winnerIdx = i
				res.WinnerBranchID = r.outcome.BranchID
				res.WinnerProof = r.proof
				res.Outcomes[i].Status = "winner"
			} else {
				_ = s.pruneBoxIfGenWithPhase(r.outcome.BranchID, r.gen, req.Goal.ID, PhaseDiscarded, "discarded surplus branch in race", false)
				res.Outcomes[i].Status = "discarded_surplus"
			}
		}
	}

	if !req.KeepAllSurvivors && winnerIdx != -1 && req.FreezeWinner {
		snapDir := filepath.Join(os.TempDir(), "aios-snaps", res.WinnerBranchID)
		ft0 := time.Now()
		if err := s.FreezeBox(ctx, res.WinnerBranchID, snapDir); err == nil {
			res.WinnerFrozen = true
			res.FreezeMS = time.Since(ft0).Milliseconds()
		}
	}
	res.DurationMS = time.Since(startAll).Milliseconds()
	return res, nil
}

func expandCandidates(req RaceRequest) []RaceCandidate {
	if len(req.Candidates) == 0 {
		return nil
	}
	if len(req.Candidates) > 1 || req.Count <= 1 {
		return req.Candidates
	}
	n := req.Count
	if n > 8 {
		n = 8
	}
	tpl := req.Candidates[0]
	prefix := tpl.BranchID
	if prefix == "" {
		prefix = req.Goal.ID + "-kvm"
	}
	out := make([]RaceCandidate, n)
	for i := 0; i < n; i++ {
		out[i] = RaceCandidate{
			BranchID:  fmt.Sprintf("%s-%d", prefix, i+1),
			ImageName: tpl.ImageName,
			Command:   tpl.Command,
		}
	}
	return out
}
