package log

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// BudgetSnapshot captures remaining Goal-level physical quota & taint state projected into .aios/memory/budget.json.
type BudgetSnapshot struct {
	GoalID              string `json:"goal_id"`
	ActiveAgent         string `json:"active_agent"`
	PreviousAgent       string `json:"previous_agent,omitempty"`
	Generation          int    `json:"generation"`
	BaseState           string `json:"base_state"`
	TaintWatermark      int    `json:"taint_watermark"`
	StepsUsed           int    `json:"steps_used"`
	MaxSteps            int    `json:"max_steps"`
	TokensUsed          int    `json:"tokens_used"`
	MaxTokens           int    `json:"max_tokens"`
	CostMicrosUsed      int64  `json:"cost_micros_used"`
	MaxCostMicros       int64  `json:"max_cost_micros"`
}

// MaterializeMemoryDir projects a clearance-filtered HandoffView and BudgetSnapshot into
// <workDir>/.aios/memory/ as read-only files (facts.json, scars.json, pending.json, budget.json, handoff.md).
// Because ".aios" is part of Tree's nullspace, this projection never leaks into Diff or Base.
func (l *Ledger) MaterializeMemoryDir(workDir, taskID string, maxClearance int, budget BudgetSnapshot) (string, error) {
	view := l.ProjectHandoff(taskID, maxClearance)
	memDir := filepath.Join(workDir, ".aios", "memory")

	// Clear any prior read-only projection before rewriting cleanly.
	if entries, err := os.ReadDir(memDir); err == nil {
		for _, e := range entries {
			_ = os.Chmod(filepath.Join(memDir, e.Name()), 0o600)
		}
		_ = os.RemoveAll(memDir)
	}
	if err := os.MkdirAll(memDir, 0o755); err != nil {
		return "", fmt.Errorf("create .aios/memory dir: %w", err)
	}

	writeROJSON := func(name string, v any) error {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		p := filepath.Join(memDir, name)
		if err := os.WriteFile(p, b, 0o444); err != nil {
			return err
		}
		return os.Chmod(p, 0o444)
	}

	facts := view.Facts
	if facts == nil {
		facts = []Entry{}
	}
	scars := view.Scars
	if scars == nil {
		scars = []Entry{}
	}
	pending := view.PendingActs
	if pending == nil {
		pending = []Entry{}
	}

	if err := writeROJSON("facts.json", facts); err != nil {
		return "", err
	}
	if err := writeROJSON("scars.json", scars); err != nil {
		return "", err
	}
	if err := writeROJSON("pending.json", pending); err != nil {
		return "", err
	}
	if err := writeROJSON("budget.json", budget); err != nil {
		return "", err
	}

	md := renderHandoffMarkdown(view, budget)
	mdPath := filepath.Join(memDir, "handoff.md")
	if err := os.WriteFile(mdPath, []byte(md), 0o444); err != nil {
		return "", err
	}
	_ = os.Chmod(mdPath, 0o444)
	return memDir, nil
}

func renderHandoffMarkdown(view HandoffView, b BudgetSnapshot) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# AIOS Cognitive Handoff View (Read-Only)\n\n")
	fmt.Fprintf(&sb, "- **Goal ID**: `%s`\n", b.GoalID)
	fmt.Fprintf(&sb, "- **Base State**: `%s` | **Log Cursor**: `#%d`\n", b.BaseState, view.CursorSeq)
	fmt.Fprintf(&sb, "- **Active Agent**: `%s` (Generation %d", b.ActiveAgent, b.Generation)
	if b.PreviousAgent != "" {
		fmt.Fprintf(&sb, ", handed off from `%s`", b.PreviousAgent)
	}
	fmt.Fprintf(&sb, ")\n")
	fmt.Fprintf(&sb, "- **Taint Watermark**: `%d` (View Clearance Cap: `%d`)\n", b.TaintWatermark, view.MaxClearance)
	fmt.Fprintf(&sb, "- **Remaining Quota**: steps %d/%d | tokens %d/%d | cost %d/%d micro-USD\n\n",
		b.MaxSteps-b.StepsUsed, b.MaxSteps,
		b.MaxTokens-b.TokensUsed, b.MaxTokens,
		b.MaxCostMicros-b.CostMicrosUsed, b.MaxCostMicros)

	sb.WriteString("## Failure Scars (Dead Ends - DO NOT REPEAT)\n")
	if len(view.Scars) == 0 {
		sb.WriteString("- (none)\n")
	} else {
		for _, s := range view.Scars {
			fmt.Fprintf(&sb, "- [Log #%d] %s\n", s.Seq, s.Summary)
		}
	}

	sb.WriteString("\n## Verified Facts\n")
	if len(view.Facts) == 0 {
		sb.WriteString("- (none)\n")
	} else {
		for _, f := range view.Facts {
			fmt.Fprintf(&sb, "- [Log #%d | taint=%d] %s (provenance=%s)\n", f.Seq, f.TaintLevel, f.Summary, f.Provenance)
		}
	}

	sb.WriteString("\n## Pending Point-A External Actions\n")
	if len(view.PendingActs) == 0 {
		sb.WriteString("- (none)\n")
	} else {
		for _, p := range view.PendingActs {
			fmt.Fprintf(&sb, "- [Action %s | status=%s] %s\n", p.ActionID, p.Status, p.Summary)
		}
	}
	return sb.String()
}
