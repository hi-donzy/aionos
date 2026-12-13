package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/core"
	"github.com/hi-donzy/aionos/internal/gate"
	"github.com/hi-donzy/aionos/internal/judge"
	aioslog "github.com/hi-donzy/aionos/internal/log"
	"github.com/hi-donzy/aionos/internal/remote"
	"github.com/hi-donzy/aionos/internal/ring"
)

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, "; ") }
func (m *multiFlag) Set(v string) error {
	if s := strings.TrimSpace(v); s != "" {
		*m = append(*m, s)
	}
	return nil
}

type optionalCSVFlag struct {
	set    bool
	values []string
}

func (f *optionalCSVFlag) String() string { return strings.Join(f.values, ",") }
func (f *optionalCSVFlag) Set(v string) error {
	f.set = true
	if f.values == nil {
		f.values = []string{}
	}
	if strings.TrimSpace(v) == "" {
		return nil
	}
	for _, part := range strings.Split(v, ",") {
		if p := strings.TrimSpace(part); p != "" {
			f.values = append(f.values, p)
		}
	}
	return nil
}
func (f *optionalCSVFlag) Ptr() *[]string {
	if !f.set {
		return nil
	}
	cp := append([]string{}, f.values...)
	return &cp
}

func newSpineClient(endpoint, token string, timeout time.Duration) *remote.Client {
	c := remote.NewClient(endpoint)
	if token != "" {
		c.Token = token
	}
	if timeout > 0 {
		c.HTTP.Timeout = timeout
	}
	return c
}

func resolveRepoPath(repo string) (string, error) {
	if strings.TrimSpace(repo) == "" {
		repo = "."
	}
	return filepath.Abs(repo)
}

func resolveRingID(ctx context.Context, client *remote.Client, explicit string) (string, error) {
	if strings.TrimSpace(explicit) != "" {
		return strings.TrimSpace(explicit), nil
	}
	raw, err := client.DoJSON(ctx, http.MethodGet, "/v2/rings", nil)
	if err != nil {
		return "", fmt.Errorf("query enrolled rings: %w", err)
	}
	var rings []ring.PublicIdentity
	if err := json.Unmarshal(raw, &rings); err != nil {
		return "", fmt.Errorf("decode /v2/rings: %w", err)
	}
	switch len(rings) {
	case 0:
		return "", fmt.Errorf("no Ring enrolled on boled; run `bole-ring enroll` first")
	case 1:
		return rings[0].RingID, nil
	default:
		ids := make([]string, 0, len(rings))
		for _, r := range rings {
			ids = append(ids, r.RingID)
		}
		return "", fmt.Errorf("multiple Rings enrolled (%s); specify --ring", strings.Join(ids, ", "))
	}
}

func printJudgeBrief(w io.Writer, branchID, driver string, p judge.Proof) {
	rev := p.Revision
	if rev == "" {
		rev = p.Brief.Revision
	}
	fmt.Fprintf(w, "[bole] VERIFIED branch=%s driver=%s rev=%s base=%s\n", branchID, driver, rev, shortDigest(p.Base))
	printJudgeBriefDetails(w, p)
}

func printJudgeBriefDetails(w io.Writer, p judge.Proof) {
	fmt.Fprintf(w, "  DisplayDigest : %s\n", shortDigest(p.Brief.DisplayDigest))
	fmt.Fprintf(w, "  Taint / Resid : taint=%d residual=%d\n", p.Brief.TaintLevel, p.Brief.ResidualCount)
	fmt.Fprintf(w, "  Files (%d):\n", len(p.Brief.FilesChanged))
	for _, f := range p.Brief.FilesChanged {
		fmt.Fprintf(w, "    - %s\n", f)
	}
	if len(p.Brief.DraftPreviews) > 0 {
		fmt.Fprintf(w, "  Outbox (%d):\n", len(p.Brief.DraftPreviews))
		for _, dr := range p.Brief.DraftPreviews {
			fmt.Fprintf(w, "    ! %s\n", dr)
		}
	}
}

func evolveCommand(args []string) error {
	return runEvolve(args, os.Stdout, os.Stderr)
}

func runEvolve(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("evolve", flag.ContinueOnError)
	fs.SetOutput(errOut)
	endpoint := fs.String("remote", "http://127.0.0.1:49983", "boled HTTP URL")
	token := fs.String("token", "", "API Bearer token (or set BOLE_TOKEN)")
	repo := fs.String("repo", ".", "Workspace repository path on boled host")
	ringID := fs.String("ring", "", "Enrolled Ring ID (auto-selected when exactly one Ring is enrolled)")
	branchID := fs.String("branch", "", "Optional branch ID")
	imageName := fs.String("image", "dev-alpine", "Read-only image layer name")
	objective := fs.String("objective", "", "Goal description (defaults to command)")
	ruleCmd := fs.String("rule", "", "Air-gapped clean-room verification command")
	explicitNA := fs.Bool("explicit-na", false, "Explicitly opt out of mandatory clean-room check command")
	highRisk := fs.Bool("high-risk", false, "Require hardware KVM MicroVM isolation")
	jsonOut := fs.Bool("json", false, "Print raw JSON response")
	outProof := fs.String("out-proof", "", "Write verified Judge Proof JSON to file")
	timeout := fs.Duration("timeout", 180*time.Second, "Operation timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		return fmt.Errorf("missing command (example: bole evolve --repo . --rule 'go test ./...' -- 'echo ok > out.txt')")
	}
	userCmd := strings.Join(cmdArgs, " ")
	repoDir, err := resolveRepoPath(*repo)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	client := newSpineClient(*endpoint, *token, *timeout)
	resolvedRing, err := resolveRingID(ctx, client, *ringID)
	if err != nil {
		return err
	}
	obj := *objective
	if obj == "" {
		obj = userCmd
	}
	raw, err := client.DoJSON(ctx, http.MethodPost, "/v2/evolve", map[string]any{
		"repo_dir":   repoDir,
		"branch_id":  *branchID,
		"image_name": *imageName,
		"command":    userCmd,
		"goal": ring.Goal{
			Objective:    obj,
			IssuedByRing: resolvedRing,
			HighRisk:     *highRisk,
			Quota:        box.DefaultQuota(),
			Rules: judge.RuleSuite{
				ID:         "cli-rule",
				Command:    *ruleCmd,
				ExplicitNA: *explicitNA,
			},
		},
	})
	if err != nil {
		return err
	}
	var resp struct {
		Status   string       `json:"status"`
		BranchID string       `json:"branch_id"`
		Driver   string       `json:"driver"`
		Output   string       `json:"output"`
		Proof    *judge.Proof `json:"proof"`
		Scar     *judge.Scar  `json:"scar"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return err
	}
	if resp.Proof != nil && *outProof != "" {
		pBytes, _ := json.MarshalIndent(resp.Proof, "", "  ")
		if err := os.WriteFile(*outProof, pBytes, 0o600); err != nil {
			return fmt.Errorf("write proof file %s: %w", *outProof, err)
		}
	}
	if *jsonOut {
		fmt.Fprintln(out, strings.TrimSpace(string(raw)))
		if resp.Status == "pruned" {
			return fmt.Errorf("branch %s pruned by Judge", resp.BranchID)
		}
		return nil
	}
	if resp.Status == "pruned" && resp.Scar != nil {
		fmt.Fprintf(errOut, "[bole] PRUNED branch=%s driver=%s reason=%s\n", resp.BranchID, resp.Driver, resp.Scar.Reason)
		return fmt.Errorf("branch %s pruned: %s", resp.BranchID, resp.Scar.Reason)
	}
	if resp.Proof != nil {
		printJudgeBrief(out, resp.BranchID, resp.Driver, *resp.Proof)
		fmt.Fprintf(out, "  Next: bole pending --remote %s --repo %q --proof %s | bole-ring seal --proof - | bole collapse --remote %s --repo %q --branch %s --seal -\n",
			*endpoint, repoDir, resp.BranchID, *endpoint, repoDir, resp.BranchID)
	}
	return nil
}

func raceCommand(args []string) error {
	return runRace(args, os.Stdout, os.Stderr)
}

func runRace(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("race", flag.ContinueOnError)
	fs.SetOutput(errOut)
	endpoint := fs.String("remote", "http://127.0.0.1:49983", "boled HTTP URL")
	token := fs.String("token", "", "API Bearer token (or set BOLE_TOKEN)")
	repo := fs.String("repo", ".", "Workspace repository path on boled host")
	ringID := fs.String("ring", "", "Enrolled Ring ID (auto-selected when exactly one Ring is enrolled)")
	imageName := fs.String("image", "dev-alpine", "Read-only image layer name")
	objective := fs.String("objective", "", "Goal description")
	ruleCmd := fs.String("rule", "", "Air-gapped clean-room verification command")
	explicitNA := fs.Bool("explicit-na", false, "Explicitly opt out of mandatory clean-room check command")
	highRisk := fs.Bool("high-risk", false, "Require hardware KVM MicroVM isolation")
	count := fs.Int("count", 2, "Parallel branch count when replicating a single trailing command (1..8)")
	keepAll := fs.Bool("keep-all", false, "Keep all clean-room survivors for side-by-side human selection")
	freeze := fs.Bool("freeze", false, "Freeze winning/surviving Box(es) to 0 RAM while awaiting Ring Seal")
	jsonOut := fs.Bool("json", false, "Print raw JSON response")
	timeout := fs.Duration("timeout", 180*time.Second, "Operation timeout")
	var cmds multiFlag
	fs.Var(&cmds, "cmd", "Competing candidate command (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var candidates []core.RaceCandidate
	for i, c := range cmds {
		candidates = append(candidates, core.RaceCandidate{
			BranchID:  fmt.Sprintf("race-c%d", i+1),
			ImageName: *imageName,
			Command:   c,
		})
	}
	repCount := 0
	if len(candidates) == 0 {
		cmdArgs := fs.Args()
		if len(cmdArgs) == 0 {
			return fmt.Errorf("provide --cmd flags or a trailing command after --")
		}
		candidates = []core.RaceCandidate{{
			BranchID:  "race",
			ImageName: *imageName,
			Command:   strings.Join(cmdArgs, " "),
		}}
		repCount = *count
	}
	repoDir, err := resolveRepoPath(*repo)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	client := newSpineClient(*endpoint, *token, *timeout)
	resolvedRing, err := resolveRingID(ctx, client, *ringID)
	if err != nil {
		return err
	}
	obj := *objective
	if obj == "" {
		obj = candidates[0].Command
	}
	raw, err := client.DoJSON(ctx, http.MethodPost, "/v2/race", map[string]any{
		"repo_dir": repoDir,
		"race": core.RaceRequest{
			Goal: ring.Goal{
				Objective:    obj,
				IssuedByRing: resolvedRing,
				HighRisk:     *highRisk,
				Quota:        box.DefaultQuota(),
				Rules: judge.RuleSuite{
					ID:         "cli-race-rule",
					Command:    *ruleCmd,
					ExplicitNA: *explicitNA,
				},
			},
			Candidates:       candidates,
			Count:            repCount,
			KeepAllSurvivors: *keepAll,
			FreezeWinner:     *freeze,
		},
	})
	if err != nil {
		return err
	}
	if *jsonOut {
		fmt.Fprintln(out, strings.TrimSpace(string(raw)))
		return nil
	}
	var res core.RaceResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return err
	}
	fmt.Fprintf(out, "[bole] RACE goal=%s mode=%s duration=%dms pruned=%d\n",
		res.GoalID, res.JudgeMode, res.DurationMS, res.PrunedCount)
	if res.WinnerBranchID != "" && res.WinnerProof != nil {
		fmt.Fprintf(out, "  Winner: %s (rev=%s display=%s frozen=%v)\n",
			res.WinnerBranchID, res.WinnerProof.Revision, shortDigest(res.WinnerProof.Brief.DisplayDigest), res.WinnerFrozen)
	}
	for _, sv := range res.Survivors {
		fmt.Fprintf(out, "  Survivor: %s driver=%s %dms files=%d display=%s frozen=%v\n",
			sv.BranchID, sv.Driver, sv.DurationMS, len(sv.Proof.Brief.FilesChanged), shortDigest(sv.Proof.Brief.DisplayDigest), sv.Frozen)
	}
	for _, oc := range res.Outcomes {
		if oc.Status == "pruned" || oc.Status == "step_error" {
			fmt.Fprintf(out, "  [%s] %s: %s\n", oc.Status, oc.BranchID, oc.ScarReason)
		}
	}
	return nil
}

func pendingCommand(args []string) error {
	return runPending(args, os.Stdout, os.Stderr)
}

func runPending(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("pending", flag.ContinueOnError)
	fs.SetOutput(errOut)
	endpoint := fs.String("remote", "http://127.0.0.1:49983", "boled HTTP URL")
	token := fs.String("token", "", "API Bearer token (or set BOLE_TOKEN)")
	repo := fs.String("repo", ".", "Workspace repository path on boled host")
	proofBranch := fs.String("proof", "", "Emit raw Judge Proof JSON for one branch ID (pipeable into bole-ring seal --proof -)")
	jsonOut := fs.Bool("json", false, "Print raw JSON response")
	timeout := fs.Duration("timeout", 30*time.Second, "Operation timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	repoDir, err := resolveRepoPath(*repo)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	client := newSpineClient(*endpoint, *token, *timeout)
	raw, err := client.DoJSON(ctx, http.MethodGet, "/v2/pending?repoDir="+url.QueryEscape(repoDir), nil)
	if err != nil {
		return err
	}
	var resp struct {
		Revision    string                  `json:"revision"`
		Base        string                  `json:"base"`
		Candidates  []core.CandidateSummary `json:"candidates"`
		Obligations []gate.Draft            `json:"obligations"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return err
	}
	if *proofBranch != "" {
		for _, c := range resp.Candidates {
			if c.BranchID == *proofBranch {
				pBytes, _ := json.MarshalIndent(c.Proof, "", "  ")
				fmt.Fprintln(out, string(pBytes))
				return nil
			}
		}
		return fmt.Errorf("no verified candidate branch %q awaiting seal", *proofBranch)
	}
	if *jsonOut {
		fmt.Fprintln(out, strings.TrimSpace(string(raw)))
		return nil
	}
	fmt.Fprintf(out, "[bole] rev=%s base=%s candidates=%d obligations=%d\n",
		resp.Revision, shortDigest(resp.Base), len(resp.Candidates), len(resp.Obligations))
	for _, c := range resp.Candidates {
		readsStr := "unknown"
		if c.ReadSetKnown {
			readsStr = fmt.Sprintf("known(%d)", len(c.ReadSet))
		}
		fmt.Fprintf(out, "  candidate %-16s goal=%-12s rev=%s files=%d reads=%s drafts=%d taint=%d display=%s\n",
			c.BranchID, c.GoalID, c.Proof.Revision, len(c.Proof.Brief.FilesChanged),
			readsStr, len(c.Proof.Brief.DraftPreviews), c.Proof.Brief.TaintLevel, shortDigest(c.Proof.Brief.DisplayDigest))
	}
	for _, ob := range resp.Obligations {
		fmt.Fprintf(out, "  obligation %-15s status=%-9s connector=%s target=%s slot=%s\n",
			ob.ID, ob.Status, ob.Connector, ob.Target, ob.SlotKey)
	}
	return nil
}

func composeCommand(args []string) error {
	return runCompose(args, os.Stdout, os.Stderr)
}

func runCompose(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("compose", flag.ContinueOnError)
	fs.SetOutput(errOut)
	endpoint := fs.String("remote", "http://127.0.0.1:49983", "boled HTTP URL")
	token := fs.String("token", "", "API Bearer token (or set BOLE_TOKEN)")
	repo := fs.String("repo", ".", "Workspace repository path on boled host")
	b1 := fs.String("b1", "", "First verified candidate branch ID")
	b2 := fs.String("b2", "", "Second verified candidate branch ID")
	into := fs.String("into", "", "Optional merged candidate branch ID")
	jsonOut := fs.Bool("json", false, "Print raw JSON response")
	timeout := fs.Duration("timeout", 60*time.Second, "Operation timeout")
	var read1, read2 optionalCSVFlag
	fs.Var(&read1, "read1", "Optional comma-separated read footprint for --b1 (omitted uses kernel-tracked footprint; '' for explicit empty)")
	fs.Var(&read2, "read2", "Optional comma-separated read footprint for --b2 (omitted uses kernel-tracked footprint; '' for explicit empty)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*b1) == "" || strings.TrimSpace(*b2) == "" {
		return fmt.Errorf("--b1 and --b2 are required")
	}
	repoDir, err := resolveRepoPath(*repo)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	client := newSpineClient(*endpoint, *token, *timeout)
	payload := struct {
		RepoDir        string    `json:"repo_dir"`
		Branch1        string    `json:"branch_1"`
		Branch2        string    `json:"branch_2"`
		MergedBranchID string    `json:"merged_branch_id,omitempty"`
		ReadSet1       *[]string `json:"read_set_1"`
		ReadSet2       *[]string `json:"read_set_2"`
	}{
		RepoDir:        repoDir,
		Branch1:        *b1,
		Branch2:        *b2,
		MergedBranchID: *into,
		ReadSet1:       read1.Ptr(),
		ReadSet2:       read2.Ptr(),
	}
	raw, err := client.DoJSON(ctx, http.MethodPost, "/v2/compose", payload)
	if err != nil {
		return err
	}
	var resp struct {
		Status   string       `json:"status"`
		BranchID string       `json:"branch_id"`
		Proof    *judge.Proof `json:"proof"`
		Scar     *judge.Scar  `json:"scar"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return err
	}
	if *jsonOut {
		fmt.Fprintln(out, strings.TrimSpace(string(raw)))
		if resp.Status == "pruned" {
			return fmt.Errorf("composed candidate %s+%s pruned by Judge", *b1, *b2)
		}
		return nil
	}
	if resp.Status == "pruned" && resp.Scar != nil {
		fmt.Fprintf(errOut, "[bole] PRUNED compose=%s+%s reason=%s\n", *b1, *b2, resp.Scar.Reason)
		return fmt.Errorf("compose %s+%s pruned: %s", *b1, *b2, resp.Scar.Reason)
	}
	if resp.Proof != nil {
		rev := resp.Proof.Revision
		if rev == "" {
			rev = resp.Proof.Brief.Revision
		}
		fmt.Fprintf(out, "[bole] COMPOSED branch=%s from=%s+%s rev=%s base=%s\n",
			resp.BranchID, *b1, *b2, rev, shortDigest(resp.Proof.Base))
		printJudgeBriefDetails(out, *resp.Proof)
		fmt.Fprintf(out, "  Next: bole pending --remote %s --repo %q --proof %s | bole-ring seal --proof - | bole collapse --remote %s --repo %q --branch %s --seal -\n",
			*endpoint, repoDir, resp.BranchID, *endpoint, repoDir, resp.BranchID)
	}
	return nil
}

func collapseCommand(args []string) error {
	return runCollapse(args, os.Stdin, os.Stdout, os.Stderr)
}

func runCollapse(args []string, in io.Reader, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("collapse", flag.ContinueOnError)
	fs.SetOutput(errOut)
	endpoint := fs.String("remote", "http://127.0.0.1:49983", "boled HTTP URL")
	token := fs.String("token", "", "API Bearer token (or set BOLE_TOKEN)")
	repo := fs.String("repo", ".", "Workspace repository path on boled host")
	branchID := fs.String("branch", "", "Verified branch ID to collapse")
	sealPath := fs.String("seal", "", "Path to Ring Seal JSON file (or '-' for stdin)")
	txID := fs.String("tx", "", "Optional idempotent transaction ID")
	jsonOut := fs.Bool("json", false, "Print raw JSON response")
	timeout := fs.Duration("timeout", 60*time.Second, "Operation timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *branchID == "" || *sealPath == "" {
		return fmt.Errorf("--branch and --seal are required")
	}
	var rawSeal []byte
	var err error
	if *sealPath == "-" {
		rawSeal, err = io.ReadAll(in)
	} else {
		rawSeal, err = os.ReadFile(*sealPath)
	}
	if err != nil {
		return fmt.Errorf("read seal: %w", err)
	}
	var seal ring.Seal
	if err := json.Unmarshal(rawSeal, &seal); err != nil {
		return fmt.Errorf("parse Ring Seal JSON: %w", err)
	}
	repoDir, err := resolveRepoPath(*repo)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	client := newSpineClient(*endpoint, *token, *timeout)
	raw, err := client.DoJSON(ctx, http.MethodPost, "/v2/collapse", map[string]any{
		"repo_dir":  repoDir,
		"tx_id":     *txID,
		"branch_id": *branchID,
		"seal":      seal,
	})
	if err != nil {
		return err
	}
	if *jsonOut {
		fmt.Fprintln(out, strings.TrimSpace(string(raw)))
		return nil
	}
	var res core.CollapseResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return err
	}
	fmt.Fprintf(out, "[bole] COMMITTED tx=%s rev=%s base=%s receipts=%d errors=%d\n",
		res.TxID, res.NewRevision, shortDigest(res.NewBase), len(res.Receipts), len(res.Errors))
	for id, rcpt := range res.Receipts {
		fmt.Fprintf(out, "  receipt %s: %s\n", id, rcpt)
	}
	for id, msg := range res.Errors {
		fmt.Fprintf(errOut, "  delivery_error %s: %s\n", id, msg)
	}
	return nil
}

func statusCommand(args []string) error {
	return runStatus(args, os.Stdout, os.Stderr)
}

func runStatus(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(errOut)
	endpoint := fs.String("remote", "http://127.0.0.1:49983", "boled HTTP URL")
	token := fs.String("token", "", "API Bearer token (or set BOLE_TOKEN)")
	repo := fs.String("repo", ".", "Workspace repository path (used with --log)")
	showLog := fs.Bool("log", false, "Include ledger entries for --repo")
	limit := fs.Int("limit", 10, "Maximum recent ledger entries to print with --log")
	jsonOut := fs.Bool("json", false, "Print raw JSON response")
	timeout := fs.Duration("timeout", 30*time.Second, "Operation timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	client := newSpineClient(*endpoint, *token, *timeout)
	if *showLog {
		repoDir, err := resolveRepoPath(*repo)
		if err != nil {
			return err
		}
		raw, err := client.DoJSON(ctx, http.MethodGet, "/v2/log?repoDir="+url.QueryEscape(repoDir), nil)
		if err != nil {
			return err
		}
		if *jsonOut {
			fmt.Fprintln(out, strings.TrimSpace(string(raw)))
			return nil
		}
		var entries []aioslog.Entry
		if err := json.Unmarshal(raw, &entries); err != nil {
			return err
		}
		start := 0
		if *limit > 0 && len(entries) > *limit {
			start = len(entries) - *limit
		}
		fmt.Fprintf(out, "[bole] ledger entries=%d (showing %d)\n", len(entries), len(entries)-start)
		for _, e := range entries[start:] {
			fmt.Fprintf(out, "  #%d %-9s rev=%-4s status=%-9s %s\n", e.Seq, e.Kind, e.Revision, e.Status, e.Summary)
		}
		return nil
	}

	raw, err := client.DoJSON(ctx, http.MethodGet, "/v2/architecture", nil)
	if err != nil {
		return err
	}
	if *jsonOut {
		fmt.Fprintln(out, strings.TrimSpace(string(raw)))
		return nil
	}
	var arch struct {
		OS             string `json:"os"`
		Kernel         string `json:"kernel"`
		Version        string `json:"version"`
		MicroVMReady   bool   `json:"microVMReady"`
		ContainerReady bool   `json:"containerReady"`
		JudgeMode      string `json:"judgeMode"`
		PairedRings    int    `json:"pairedRings"`
		BaseState      string `json:"baseState"`
		LogEntries     int    `json:"logEntries"`
	}
	if err := json.Unmarshal(raw, &arch); err != nil {
		return err
	}
	fmt.Fprintf(out, "[bole] %s / %s %s | container=%v kvm=%v judge=%s | rings=%d base=%s log=%d\n",
		arch.OS, arch.Kernel, arch.Version, arch.ContainerReady, arch.MicroVMReady,
		arch.JudgeMode, arch.PairedRings, shortDigest(arch.BaseState), arch.LogEntries)
	return nil
}
