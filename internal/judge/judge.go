package judge

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/hi-donzy/aionos/internal/gate"
	"github.com/hi-donzy/aionos/internal/tree"
)

var (
	ErrInvalidJudgeProof     = errors.New("judge: invalid clean-room Proof signature")
	ErrRuleTampered          = errors.New("judge: Box attempted to modify protected acceptance rule I0")
	ErrNoIsolatedJudgeRunner = errors.New("judge: executable rule requires isolated clean-room VM runner (host-FS runner refused)")
	ErrInconclusiveRule      = errors.New("judge: inconclusive verdict (?) — missing rule command without ExplicitNA")
)

// DefaultPolicyVersion is the canonical decision policy identifier included in rendered Brief views.
const DefaultPolicyVersion = "policy-v3.1"

// RuleSuite defines the immutable acceptance standard guarded outside Box.
type RuleSuite struct {
	ID              string   `json:"id"`
	PolicyVersion   string   `json:"policy_version,omitempty"`   // Policy version π bound into V_π(x) and Seal
	Command         string   `json:"command"`                    // Deterministic check executed inside air-gapped clean room
	ExplicitNA      bool     `json:"explicit_na,omitempty"`      // Explicit N/A opt-in when no machine check command applies
	ProtectedPaths  []string `json:"protected_paths"`            // Test/rule files that Box is forbidden from altering
	AllowedPrefixes []string `json:"allowed_prefixes,omitempty"` // If non-empty, mutations outside these prefixes count as Residuals
}

// GoalContract contains the immutable terms of a Ring goal.
type GoalContract struct {
	GoalID        string    `json:"goal_id"`
	Objective     string    `json:"objective"`
	AllowedHosts  []string  `json:"allowed_hosts,omitempty"`
	HighRisk      bool      `json:"high_risk"`
	IssuedByRing  string    `json:"issued_by_ring"`
	MaxSteps      int       `json:"max_steps,omitempty"`
	MaxTokens     int       `json:"max_tokens,omitempty"`
	MaxCostMicros int64     `json:"max_cost_micros,omitempty"`
	MaxWallTimeNS int64     `json:"max_wall_time_ns,omitempty"`
	MaxDiskBytes  int64     `json:"max_disk_bytes,omitempty"`
	Rules         RuleSuite `json:"rules"`
}

func canonicalDigest(domain string, value any) string {
	data, err := json.Marshal(value)
	if err != nil {
		panic(err)
	} // Only fixed JSON-compatible types are hashed.
	sum := sha256.Sum256(append([]byte(domain), data...))
	return hex.EncodeToString(sum[:])
}

func sortedCopy(values []string) []string {
	out := append([]string{}, values...)
	sort.Strings(out)
	return out
}

func ComputeRuleSuiteDigest(rules RuleSuite) string {
	if rules.PolicyVersion == "" {
		rules.PolicyVersion = DefaultPolicyVersion
	}
	rules.ProtectedPaths = sortedCopy(rules.ProtectedPaths)
	rules.AllowedPrefixes = sortedCopy(rules.AllowedPrefixes)
	return canonicalDigest("aios-rule-suite-v1|", rules)
}

func ComputeGoalContractDigest(c GoalContract) string {
	return canonicalDigest("aios-goal-contract-v1|", struct {
		GoalID          string   `json:"goal_id"`
		Objective       string   `json:"objective"`
		AllowedHosts    []string `json:"allowed_hosts,omitempty"`
		HighRisk        bool     `json:"high_risk"`
		IssuedByRing    string   `json:"issued_by_ring"`
		MaxSteps        int      `json:"max_steps,omitempty"`
		MaxTokens       int      `json:"max_tokens,omitempty"`
		MaxCostMicros   int64    `json:"max_cost_micros,omitempty"`
		MaxWallTimeNS   int64    `json:"max_wall_time_ns,omitempty"`
		MaxDiskBytes    int64    `json:"max_disk_bytes,omitempty"`
		RuleSuiteDigest string   `json:"rule_suite_digest"`
	}{c.GoalID, c.Objective, sortedCopy(c.AllowedHosts), c.HighRisk, c.IssuedByRing,
		c.MaxSteps, c.MaxTokens, c.MaxCostMicros, c.MaxWallTimeNS, c.MaxDiskBytes, ComputeRuleSuiteDigest(c.Rules)})
}

func ComputeCompositeGoalDigest(goalDigests []string) string {
	switch len(goalDigests) {
	case 0:
		return ""
	case 1:
		return goalDigests[0]
	default:
		return canonicalDigest("aios-goal-composite-v1|", goalDigests)
	}
}

func ComputeEvidenceDigest(policyVer string, taintLevel, residuals int, rules RuleSuite, commandExecuted bool, probeOutput, draftDigest string) string {
	sum := sha256.Sum256([]byte(probeOutput))
	return canonicalDigest("aios-judge-evidence-v1|", struct {
		PolicyVersion     string `json:"policy_version"`
		TaintLevel        int    `json:"taint_level"`
		ResidualCount     int    `json:"residual_count"`
		ExplicitNA        bool   `json:"explicit_na"`
		CommandExecuted   bool   `json:"command_executed"`
		ProbeOutputSHA256 string `json:"probe_output_sha256"`
		DraftDigest       string `json:"draft_digest"`
	}{policyVer, taintLevel, residuals, rules.ExplicitNA, commandExecuted, hex.EncodeToString(sum[:]), draftDigest})
}

// Brief is the 5-second low-dimensional decision-injective view V_π(x) rendered on Ring (A5).
// Any change to policy version π, revision, Base, files, ordered Draft previews, or taint changes DisplayDigest.
type Brief struct {
	PolicyVersion string   `json:"policy_version"`
	Revision      string   `json:"revision,omitempty"`
	Base          string   `json:"base"`
	FilesChanged  []string `json:"files_changed"`
	DraftPreviews []string `json:"draft_previews"`
	TaintLevel    int      `json:"taint_level"`
	RuleID        string   `json:"rule_id"`
	ResidualCount int      `json:"residual_count"`
	DisplayDigest string   `json:"display_digest"`
	SummaryDigest string   `json:"summary_digest"`
}

// Proof is emitted by Judge ONLY when blank clean-room reconstruction passes I0 with 0 residuals (A4).
type Proof struct {
	GoalID          string    `json:"goal_id,omitempty"`
	GoalDigest      string    `json:"goal_digest,omitempty"`
	RuleSuiteDigest string    `json:"rule_suite_digest,omitempty"`
	EvidenceDigest  string    `json:"evidence_digest,omitempty"`
	JudgeID         string    `json:"judge_id"`
	Revision        string    `json:"revision,omitempty"`
	Base            string    `json:"base"`
	DiffDigest      string    `json:"diff_digest"`
	DraftDigest     string    `json:"draft_digest"`
	ProposalDigest  string    `json:"proposal_digest"`
	Brief           Brief     `json:"brief"`
	ProbeOutput     string    `json:"probe_output"`
	SignatureHex    string    `json:"signature_hex"`
	VerifiedAt      time.Time `json:"verified_at"`
}

// Scar captures why Judge pruned a failed branch so Core can persist the lesson in Log (Axiom 1, Theorem C).
type Scar struct {
	Base           string    `json:"base"`
	DiffDigest     string    `json:"diff_digest"`
	ProposalDigest string    `json:"proposal_digest,omitempty"`
	Reason         string    `json:"reason"`
	Output         string    `json:"output,omitempty"`
	PrunedAt       time.Time `json:"pruned_at"`
}

// CleanRoomRunner executes cmd inside an air-gapped clean-room directory (e.g. networkless MicroVM or unshare --net).
type CleanRoomRunner func(ctx context.Context, cleanDir string, cmd string) (string, error)

// Verifier implements the offline Clean-Room Judge.
type Verifier struct {
	JudgeID string
	priv    ed25519.PrivateKey
	pub     ed25519.PublicKey
	runner  CleanRoomRunner
}

type storedJudgeKey struct {
	JudgeID string `json:"judge_id"`
	SeedHex string `json:"seed_hex"`
}

func fromSeed(seed []byte, runner CleanRoomRunner) (*Verifier, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("judge: invalid seed length %d", len(seed))
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(pub)
	return &Verifier{
		JudgeID: "judge-" + hex.EncodeToString(sum[:6]),
		priv:    priv,
		pub:     pub,
		runner:  runner,
	}, nil
}

// New creates a Judge verifier with its own dedicated attestation keypair.
// Fail closed: runner is NOT silently defaulted to a host-FS shell; executable rules require
// an explicit isolated clean-room runner (e.g. RunInCleanRoomVM, or HostTestRunner in unit tests).
func New(runner CleanRoomRunner) (*Verifier, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	return fromSeed(seed, runner)
}

// LoadOrCreate loads a persistent Judge signing key from keyPath (mode 0600) or creates one atomically
// so Proof signatures remain stable across host restarts while keeping the key outside any Box workspace.
func LoadOrCreate(keyPath string, runner CleanRoomRunner) (*Verifier, error) {
	if raw, err := os.ReadFile(keyPath); err == nil {
		var sk storedJudgeKey
		if err := json.Unmarshal(raw, &sk); err != nil {
			return nil, fmt.Errorf("parse judge key %s: %w", keyPath, err)
		}
		seed, err := hex.DecodeString(sk.SeedHex)
		if err != nil {
			return nil, fmt.Errorf("decode judge key %s: %w", keyPath, err)
		}
		return fromSeed(seed, runner)
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read judge key %s: %w", keyPath, err)
	}

	v, err := New(runner)
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(keyPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create judge key dir: %w", err)
	}
	raw, err := json.MarshalIndent(storedJudgeKey{
		JudgeID: v.JudgeID,
		SeedHex: hex.EncodeToString(v.priv.Seed()),
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(dir, ".judge-key-*")
	if err != nil {
		return nil, err
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return nil, err
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return nil, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return nil, err
	}
	if err := os.Rename(tmpName, keyPath); err != nil {
		_ = os.Remove(tmpName)
		return nil, err
	}
	return v, nil
}

// HostTestRunner executes rules inside an isolated directory for local unit tests without KVM.
func HostTestRunner(ctx context.Context, cleanDir, command string) (string, error) {
	return defaultAirGappedRunner(ctx, cleanDir, command)
}

// Verify reconstructs Base + Diff in a fresh empty directory at default revision "r0".
func (v *Verifier) Verify(
	ctx context.Context,
	baseDir string,
	baseHash string,
	diffs []tree.FileDiff,
	drafts []gate.Draft,
	taintLevel int,
	rules RuleSuite,
) (*Proof, *Scar, error) {
	return v.VerifyAtRevision(ctx, baseDir, "r0", baseHash, diffs, drafts, taintLevel, rules)
}

// VerifyAtRevision reconstructs Base + Diff at revision in a fresh empty directory,
// checks residual boundaries and protected I0 paths, runs the air-gapped probe, and returns Proof, Scar, or Inconclusive error.
func (v *Verifier) VerifyAtRevision(
	ctx context.Context,
	baseDir string,
	revision string,
	baseHash string,
	diffs []tree.FileDiff,
	drafts []gate.Draft,
	taintLevel int,
	rules RuleSuite,
) (*Proof, *Scar, error) {
	return v.VerifyWithContract(ctx, baseDir, revision, baseHash, diffs, drafts, taintLevel, rules, "", "")
}

// VerifyWithContract binds the goal and full verification evidence to the signed decision.
func (v *Verifier) VerifyWithContract(ctx context.Context, baseDir, revision, baseHash string, diffs []tree.FileDiff, drafts []gate.Draft, taintLevel int, rules RuleSuite, goalID, goalDigest string) (*Proof, *Scar, error) {
	if revision == "" {
		revision = "r0"
	}
	diffDigest := tree.ComputeDiffDigest(baseHash, diffs)
	draftDigest := ComputeDraftDigest(drafts)
	propDigest := ComputeProposalDigest(baseHash, diffDigest, draftDigest)

	// 1. Validate draft destination bindings, protected rule files, and dark-matter residuals BEFORE executing any code.
	for _, dr := range drafts {
		if err := gate.ValidateDraftTarget(dr); err != nil {
			return nil, &Scar{
				Base:           baseHash,
				DiffDigest:     diffDigest,
				ProposalDigest: propDigest,
				Reason:         err.Error(),
				PrunedAt:       time.Now().UTC(),
			}, nil
		}
	}
	residuals := countResiduals(diffs, rules)
	for _, d := range diffs {
		if isProtectedRule(d.Path, rules.ProtectedPaths) {
			return nil, &Scar{
				Base:           baseHash,
				DiffDigest:     diffDigest,
				ProposalDigest: propDigest,
				Reason:         fmt.Sprintf("%v: %s", ErrRuleTampered, d.Path),
				PrunedAt:       time.Now().UTC(),
			}, nil
		}
	}
	if residuals > 0 {
		return nil, &Scar{
			Base:           baseHash,
			DiffDigest:     diffDigest,
			ProposalDigest: propDigest,
			Reason:         fmt.Sprintf("unexplained residual files detected (%d)", residuals),
			PrunedAt:       time.Now().UTC(),
		}, nil
	}

	// 2. Rebuild Base + Diff in a brand-new blank directory (Axiom 4: Rebuild(B, Diff) with zero /tmp debris).
	cleanDir, err := os.MkdirTemp("", "aios-judge-cleanroom-*")
	if err != nil {
		return nil, nil, fmt.Errorf("create clean-room dir: %w", err)
	}
	defer os.RemoveAll(cleanDir)

	if err := rebuildCleanState(baseDir, cleanDir, diffs); err != nil {
		return nil, &Scar{
			Base:           baseHash,
			DiffDigest:     diffDigest,
			ProposalDigest: propDigest,
			Reason:         "clean-room rebuild failed: " + err.Error(),
			PrunedAt:       time.Now().UTC(),
		}, nil
	}

	// 3. Execute read-only rule command I0 with 0 network access (three-valued verdict: 1 / 0 / ?).
	var probeOut string
	executed := strings.TrimSpace(rules.Command) != ""
	if !executed {
		if !rules.ExplicitNA {
			return nil, nil, ErrInconclusiveRule
		}
	} else {
		if v.runner == nil {
			return nil, nil, ErrNoIsolatedJudgeRunner
		}
		out, runErr := v.runner(ctx, cleanDir, rules.Command)
		probeOut = out
		if runErr != nil {
			return nil, &Scar{
				Base:           baseHash,
				DiffDigest:     diffDigest,
				ProposalDigest: propDigest,
				Reason:         "air-gapped clean-room rule failed: " + runErr.Error(),
				Output:         truncateOut(out, 512),
				PrunedAt:       time.Now().UTC(),
			}, nil
		}
	}

	// 4. Construct rendered-decision injective Brief V_π(x) and sign proof-v3.
	policyVer := rules.PolicyVersion
	if policyVer == "" {
		policyVer = DefaultPolicyVersion
	}
	brief := buildBrief(policyVer, revision, baseHash, diffs, drafts, taintLevel, rules.ID, residuals)
	now := time.Now().UTC()
	ruleDigest := ComputeRuleSuiteDigest(rules)
	evidence := ComputeEvidenceDigest(policyVer, taintLevel, residuals, rules, executed, probeOut, draftDigest)
	sig := ed25519.Sign(v.priv, proofSignBytes(v.JudgeID, revision, propDigest, brief.SummaryDigest, goalDigest, ruleDigest, evidence))

	return &Proof{
		GoalID:          goalID,
		GoalDigest:      goalDigest,
		RuleSuiteDigest: ruleDigest,
		EvidenceDigest:  evidence,
		JudgeID:         v.JudgeID,
		Revision:        revision,
		Base:            baseHash,
		DiffDigest:      diffDigest,
		DraftDigest:     draftDigest,
		ProposalDigest:  propDigest,
		Brief:           brief,
		ProbeOutput:     truncateOut(probeOut, 512),
		SignatureHex:    hex.EncodeToString(sig),
		VerifiedAt:      now,
	}, nil, nil
}

// VerifyProof checks the rendered decision and the signed proposal, contract, rules and evidence.
func (v *Verifier) VerifyProof(p Proof) error {
	sig, err := hex.DecodeString(p.SignatureHex)
	if err != nil {
		return ErrInvalidJudgeProof
	}
	rev := p.Revision
	if rev == "" {
		rev = p.Brief.Revision
	}
	if rev == "" {
		rev = "r0"
	}
	brief := p.Brief
	if brief.Revision == "" {
		brief.Revision = rev
	}
	expectedDisplay := ComputeDisplayDigest(brief)
	if brief.Revision != rev || brief.DisplayDigest != expectedDisplay || brief.SummaryDigest != expectedDisplay ||
		p.RuleSuiteDigest == "" || p.EvidenceDigest == "" {
		return ErrInvalidJudgeProof
	}
	if !ed25519.Verify(v.pub, proofSignBytes(v.JudgeID, rev, p.ProposalDigest, p.Brief.SummaryDigest, p.GoalDigest, p.RuleSuiteDigest, p.EvidenceDigest), sig) {
		return ErrInvalidJudgeProof
	}
	return nil
}

// ComputeDraftDigest hashes ordered Draft intents including exact target, connector, slot, and payload SHA-256.
func ComputeDraftDigest(drafts []gate.Draft) string {
	h := sha256.New()
	for _, d := range drafts {
		fmt.Fprintf(h, "%s|%s|%s|%s|%s|%s\n",
			d.ID, d.Connector, d.Operation, d.Target, d.SlotKey, d.PayloadSHA256)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ComputeProposalDigest binds Base, DiffDigest, and DraftDigest into one immutable proposal identity H(P).
func ComputeProposalDigest(base, diffDigest, draftDigest string) string {
	h := sha256.New()
	fmt.Fprintf(h, "base=%s|diff=%s|draft=%s", base, diffDigest, draftDigest)
	return hex.EncodeToString(h.Sum(nil))
}

// CanonicalRenderedView produces the canonical text representation of V_π(x) rendered on Ring (A5).
// Identical logic runs in browser ring_crypto.ts so Ring hashes what the human actually sees on screen.
func CanonicalRenderedView(b Brief) string {
	policyVer := b.PolicyVersion
	if policyVer == "" {
		policyVer = DefaultPolicyVersion
	}
	rev := b.Revision
	if rev == "" {
		rev = "r0"
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "policy=%s\nrevision=%s\nbase=%s\ntaint=%d\nrule=%s\nresidual=%d\n",
		policyVer, rev, b.Base, b.TaintLevel, b.RuleID, b.ResidualCount)
	fmt.Fprintf(&sb, "files=%d\n", len(b.FilesChanged))
	for _, f := range b.FilesChanged {
		fmt.Fprintf(&sb, "f:%s\n", f)
	}
	fmt.Fprintf(&sb, "outbox=%d\n", len(b.DraftPreviews))
	for _, p := range b.DraftPreviews {
		fmt.Fprintf(&sb, "d:%s\n", p)
	}
	return sb.String()
}

// ComputeDisplayDigest hashes CanonicalRenderedView(b) into H(V_π(x)).
func ComputeDisplayDigest(b Brief) string {
	sum := sha256.Sum256([]byte(CanonicalRenderedView(b)))
	return hex.EncodeToString(sum[:])
}

func buildBrief(policyVer, revision, base string, diffs []tree.FileDiff, drafts []gate.Draft, taint int, ruleID string, residuals int) Brief {
	files := make([]string, 0, len(diffs))
	for _, d := range diffs {
		sumPrefix := d.SHA256
		if len(sumPrefix) > 12 {
			sumPrefix = sumPrefix[:12]
		}
		files = append(files, fmt.Sprintf("%s %s (%s)", d.Op, filepath.ToSlash(d.Path), sumPrefix))
	}
	sort.Strings(files)

	previews := make([]string, 0, len(drafts))
	for _, dr := range drafts {
		sumPrefix := dr.PayloadSHA256
		if len(sumPrefix) > 12 {
			sumPrefix = sumPrefix[:12]
		}
		previews = append(previews, fmt.Sprintf("[%s:%s] -> %s (slot=%s sha256=%s)",
			dr.Connector, dr.Operation, dr.Target, dr.SlotKey, sumPrefix))
	}

	b := Brief{
		PolicyVersion: policyVer,
		Revision:      revision,
		Base:          base,
		FilesChanged:  files,
		DraftPreviews: previews,
		TaintLevel:    taint,
		RuleID:        ruleID,
		ResidualCount: residuals,
	}
	displayDigest := ComputeDisplayDigest(b)
	b.DisplayDigest = displayDigest
	b.SummaryDigest = displayDigest
	return b
}

func countResiduals(diffs []tree.FileDiff, rules RuleSuite) int {
	count := 0
	for _, d := range diffs {
		slash := filepath.ToSlash(d.Path)
		// Forbidden hidden/control paths always count as dark-matter residuals.
		if strings.HasPrefix(slash, ".git/") || slash == ".git" ||
			strings.HasPrefix(slash, ".env") || strings.Contains(slash, "/.env") ||
			strings.HasPrefix(slash, ".aionos") {
			count++
			continue
		}
		if len(rules.AllowedPrefixes) > 0 {
			matched := false
			for _, pref := range rules.AllowedPrefixes {
				if strings.HasPrefix(slash, filepath.ToSlash(pref)) {
					matched = true
					break
				}
			}
			if !matched {
				count++
			}
		}
	}
	return count
}

func isProtectedRule(relPath string, protected []string) bool {
	slash := filepath.ToSlash(relPath)
	for _, p := range protected {
		cleanP := strings.TrimSuffix(filepath.ToSlash(p), "/")
		if slash == cleanP || strings.HasPrefix(slash, cleanP+"/") {
			return true
		}
	}
	return false
}

func rebuildCleanState(baseDir, cleanDir string, diffs []tree.FileDiff) error {
	// Copy clean Base (excluding nullspace) then apply pure FileDiffs.
	entries, err := os.ReadDir(baseDir)
	if err != nil {
		return err
	}
	for _, ent := range entries {
		if tree.IsNullspacePath(ent.Name()) {
			continue
		}
		if err := copyPath(filepath.Join(baseDir, ent.Name()), filepath.Join(cleanDir, ent.Name())); err != nil {
			return err
		}
	}
	for _, d := range diffs {
		target := filepath.Join(cleanDir, filepath.FromSlash(d.Path))
		switch d.Op {
		case "delete":
			if err := os.RemoveAll(target); err != nil {
				return err
			}
		case "add", "modify":
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(target, d.Data, 0o644); err != nil {
				return err
			}
		}
	}
	return nil
}

func copyPath(src, dst string) error {
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	if info.IsDir() {
		if err := os.MkdirAll(dst, 0o755); err != nil {
			return err
		}
		children, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, c := range children {
			if tree.IsNullspacePath(c.Name()) {
				continue
			}
			if err := copyPath(filepath.Join(src, c.Name()), filepath.Join(dst, c.Name())); err != nil {
				return err
			}
		}
		return nil
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, data, 0o644)
}

func defaultAirGappedRunner(ctx context.Context, cleanDir, command string) (string, error) {
	var cmd *exec.Cmd
	if runtime.GOOS == "linux" {
		if _, err := exec.LookPath("unshare"); err == nil {
			probe := exec.Command("unshare", "--user", "--map-root-user", "--net", "true")
			if probe.Run() == nil {
				// 100% networkless namespace (not even loopback up, zero Gate proxy env!).
				cmd = exec.CommandContext(ctx, "unshare", "--user", "--map-root-user", "--net", "--pid", "--fork", "sh", "-c", command)
			}
		}
	}
	if cmd == nil {
		cmd = exec.CommandContext(ctx, "sh", "-c", command)
	}
	cmd.Dir = cleanDir
	// Zero proxy, zero secrets, isolated clean-room TMPDIR.
	cmd.Env = []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=" + cleanDir,
		"TMPDIR=" + cleanDir,
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.String(), err
}

func proofSignBytes(judgeID, revision, propDigest, summaryDigest, goalDigest, ruleSuiteDigest, evidenceDigest string) []byte {
	if revision == "" {
		revision = "r0"
	}
	return []byte(fmt.Sprintf("aios-judge-proof-v3|%s|%s|%s|%s|%s|%s|%s", judgeID, revision, propDigest, summaryDigest, goalDigest, ruleSuiteDigest, evidenceDigest))
}

func truncateOut(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
