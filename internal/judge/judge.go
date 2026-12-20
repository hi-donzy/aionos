package judge

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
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
	ErrInvalidPinnedRule     = errors.New("judge: invalid pinned base rule path")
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
	PinnedBasePaths []string `json:"pinned_base_paths,omitempty"`  // Clean-room verifier files/dirs re-overlaid from Base before running Command
	AllowedPrefixes []string `json:"allowed_prefixes,omitempty"`   // If non-empty, mutations outside these prefixes count as Residuals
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

// canonicalBytes encodes fixed schemas without normalizing string bytes.
type canonicalBytes []byte

func (b *canonicalBytes) number(n int64) {
	*b = binary.BigEndian.AppendUint64(*b, uint64(n))
}

func (b *canonicalBytes) field(s string) {
	b.number(int64(len(s)))
	*b = append(*b, s...)
}

func (b *canonicalBytes) list(values []string) {
	b.number(int64(len(values)))
	for _, v := range values {
		b.field(v)
	}
}

func (b *canonicalBytes) boolean(v bool) {
	var bit byte
	if v {
		bit = 1
	}
	*b = append(*b, bit)
}

func (b canonicalBytes) digest() string {
	sum := sha256.Sum256(b)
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
	var b canonicalBytes
	b.field("aios-rule-suite-v2")
	b.field(rules.ID)
	b.field(rules.PolicyVersion)
	b.field(rules.Command)
	b.boolean(rules.ExplicitNA)
	b.list(sortedCopy(rules.ProtectedPaths))
	b.list(sortedCopy(rules.PinnedBasePaths))
	b.list(sortedCopy(rules.AllowedPrefixes))
	return b.digest()
}

func ComputeGoalContractDigest(c GoalContract) string {
	var b canonicalBytes
	b.field("aios-goal-contract-v2")
	b.field(c.GoalID)
	b.field(c.Objective)
	b.list(sortedCopy(c.AllowedHosts))
	b.boolean(c.HighRisk)
	b.field(c.IssuedByRing)
	b.number(int64(c.MaxSteps))
	b.number(int64(c.MaxTokens))
	b.number(c.MaxCostMicros)
	b.number(c.MaxWallTimeNS)
	b.number(c.MaxDiskBytes)
	b.field(ComputeRuleSuiteDigest(c.Rules))
	return b.digest()
}

func ComputeCompositeGoalDigest(goalDigests []string) string {
	switch len(goalDigests) {
	case 0:
		return ""
	case 1:
		return goalDigests[0]
	}
	var b canonicalBytes
	b.field("aios-goal-composite-v2")
	b.list(goalDigests)
	return b.digest()
}

func ComputeEvidenceDigest(policyVer string, taintLevel, residuals int, rules RuleSuite, commandExecuted bool, probeOutput, draftDigest string) string {
	sum := sha256.Sum256([]byte(probeOutput))
	var b canonicalBytes
	b.field("aios-judge-evidence-v2")
	b.field(policyVer)
	b.number(int64(taintLevel))
	b.number(int64(residuals))
	b.boolean(rules.ExplicitNA)
	b.boolean(commandExecuted)
	b.field(hex.EncodeToString(sum[:]))
	b.field(draftDigest)
	return b.digest()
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

	// 1. Validate pinned Base paths, draft destination bindings, protected rule files, and dark-matter residuals BEFORE executing any code.
	pinnedPaths, err := validatePinnedBasePaths(baseDir, rules.PinnedBasePaths)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && baseHash != "" {
			if observed, hErr := tree.HashDirectory(baseDir); hErr == nil && observed != baseHash {
				return nil, nil, fmt.Errorf("%w: baseDir drifted during pinned validation (%s != %s): %v", tree.ErrBaseDriftConflict, observed, baseHash, err)
			}
		}
		return nil, nil, err
	}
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
		if isProtectedRule(d.Path, rules.ProtectedPaths) || isProtectedRule(d.Path, pinnedPaths) {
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

	if err := rebuildCleanState(baseDir, cleanDir, baseHash, diffs, pinnedPaths); err != nil {
		if errors.Is(err, tree.ErrBaseDriftConflict) || errors.Is(err, tree.ErrRevisionConflict) ||
			errors.Is(err, tree.ErrUnsafeDiffPath) || errors.Is(err, ErrInvalidPinnedRule) {
			return nil, nil, err
		}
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

	// 4. Construct rendered-decision injective Brief V_π(x) and sign proof-v4.
	policyVer := rules.PolicyVersion
	if policyVer == "" {
		policyVer = DefaultPolicyVersion
	}
	brief := buildBrief(policyVer, revision, baseHash, diffs, drafts, taintLevel, rules.ID, residuals)
	now := time.Now().UTC()
	ruleDigest := ComputeRuleSuiteDigest(rules)
	evidence := ComputeEvidenceDigest(policyVer, taintLevel, residuals, rules, executed, probeOut, draftDigest)
	sig := ed25519.Sign(v.priv, proofSignBytes(v.JudgeID, revision, propDigest, brief.SummaryDigest, goalID, goalDigest, ruleDigest, evidence))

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
	return VerifyProofWithPublicKey(v.pub, v.JudgeID, p)
}

// VerifyProofWithPublicKey authenticates a proof against a trusted Judge key
// and, when supplied, a specific Judge identity.
func VerifyProofWithPublicKey(pub ed25519.PublicKey, expectedJudgeID string, p Proof) error {
	if len(pub) != ed25519.PublicKeySize || p.JudgeID == "" || (expectedJudgeID != "" && p.JudgeID != expectedJudgeID) ||
		p.Base == "" || p.Base != p.Brief.Base || p.ProposalDigest != ComputeProposalDigest(p.Base, p.DiffDigest, p.DraftDigest) {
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
	sig, err := hex.DecodeString(p.SignatureHex)
	if err != nil || !ed25519.Verify(pub, proofSignBytes(p.JudgeID, rev, p.ProposalDigest, p.Brief.SummaryDigest, p.GoalID, p.GoalDigest, p.RuleSuiteDigest, p.EvidenceDigest), sig) {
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

func cleanRulePath(s string) string {
	return path.Clean(strings.ReplaceAll(strings.TrimSpace(s), "\\", "/"))
}

func countResiduals(diffs []tree.FileDiff, rules RuleSuite) int {
	count := 0
	for _, d := range diffs {
		rawSlash := strings.ReplaceAll(d.Path, "\\", "/")
		slash := cleanRulePath(d.Path)
		// Reject escapes and paths where trimming changes the rebuild target.
		if slash == "." || slash == ".." || strings.HasPrefix(slash, "../") ||
			path.IsAbs(slash) || filepath.IsAbs(slash) || slash != path.Clean(rawSlash) {
			count++
			continue
		}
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
				prefix := cleanRulePath(pref)
				// Keep directory prefixes from matching sibling names.
				if strings.HasSuffix(strings.ReplaceAll(strings.TrimSpace(pref), "\\", "/"), "/") {
					prefix += "/"
				}
				if prefix != "." && strings.HasPrefix(slash, prefix) {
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

func matchRuleGlob(pattern, candidate string) (bool, error) {
	if !strings.Contains(pattern, "**") {
		return path.Match(pattern, candidate)
	}
	pSegs := strings.Split(pattern, "/")
	for _, seg := range pSegs {
		if seg == "**" {
			continue
		}
		if _, err := path.Match(seg, ""); err != nil {
			return false, err
		}
	}
	cSegs := strings.Split(candidate, "/")
	return matchGlobSegments(pSegs, cSegs)
}

func matchGlobSegments(pSegs, cSegs []string) (bool, error) {
	if len(pSegs) == 0 {
		return len(cSegs) == 0, nil
	}
	if pSegs[0] == "**" {
		if matched, err := matchGlobSegments(pSegs[1:], cSegs); err != nil || matched {
			return matched, err
		}
		if len(cSegs) > 0 {
			return matchGlobSegments(pSegs, cSegs[1:])
		}
		return false, nil
	}
	if len(cSegs) == 0 {
		return false, nil
	}
	matched, err := path.Match(pSegs[0], cSegs[0])
	if err != nil || !matched {
		return false, err
	}
	return matchGlobSegments(pSegs[1:], cSegs[1:])
}

func isProtectedRule(relPath string, protected []string) bool {
	slash := cleanRulePath(relPath)
	if slash == "" || slash == "." {
		return false
	}
	for _, p := range protected {
		rawP := strings.TrimSpace(p)
		if rawP == "" {
			continue
		}
		cleanP := cleanRulePath(rawP)
		if cleanP == "" || cleanP == "." {
			continue
		}
		// Exact path, descendant inside protected dir, or ancestor clobbering.
		if slash == cleanP || strings.HasPrefix(slash, cleanP+"/") || strings.HasPrefix(cleanP, slash+"/") {
			return true
		}
		if idx := strings.IndexAny(cleanP, "*?["); idx >= 0 {
			// Match against full path and every ancestor directory prefix so globs like
			// .github/workflows/* also catch nested files beneath matched directories.
			candidate := slash
			for {
				matched, err := matchRuleGlob(cleanP, candidate)
				if err != nil {
					// Fail closed on malformed glob patterns (e.g. path.ErrBadPattern).
					return true
				}
				if matched {
					return true
				}
				slashIdx := strings.LastIndex(candidate, "/")
				if slashIdx <= 0 {
					break
				}
				candidate = candidate[:slashIdx]
			}
			if !strings.Contains(cleanP, "/") {
				matched, err := path.Match(cleanP, path.Base(slash))
				if err != nil {
					return true
				}
				if matched {
					return true
				}
			}
			prefix := cleanP[:idx]
			if slashIdx := strings.LastIndex(prefix, "/"); slashIdx > 0 {
				dirPrefix := prefix[:slashIdx]
				if slash == dirPrefix || strings.HasPrefix(dirPrefix, slash+"/") {
					return true
				}
			}
		}
	}
	return false
}

func validatePinnedBasePaths(baseDir string, pinned []string) ([]string, error) {
	if len(pinned) == 0 {
		return nil, nil
	}
	validated := make([]string, 0, len(pinned))
	for _, raw := range pinned {
		if strings.TrimSpace(raw) == "" || strings.ContainsRune(raw, 0) {
			return nil, fmt.Errorf("%w: empty or null path %q", ErrInvalidPinnedRule, raw)
		}
		if strings.ContainsRune(raw, '\\') {
			return nil, fmt.Errorf("%w: backslash in path %q", ErrInvalidPinnedRule, raw)
		}
		if strings.ContainsAny(raw, "*?[") {
			return nil, fmt.Errorf("%w: glob wildcard in pinned path %q", ErrInvalidPinnedRule, raw)
		}
		trimmed := strings.TrimSpace(raw)
		if strings.HasPrefix(trimmed, "/") || path.IsAbs(trimmed) || filepath.IsAbs(trimmed) || filepath.VolumeName(trimmed) != "" {
			return nil, fmt.Errorf("%w: absolute path %q", ErrInvalidPinnedRule, raw)
		}
		rawRel := strings.TrimSuffix(trimmed, "/")
		clean := path.Clean(rawRel)
		if clean == "" || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || clean != rawRel {
			return nil, fmt.Errorf("%w: non-canonical relative path %q", ErrInvalidPinnedRule, raw)
		}
		if tree.IsNullspacePath(clean) {
			return nil, fmt.Errorf("%w: nullspace path %q", ErrInvalidPinnedRule, raw)
		}
		parts := strings.Split(clean, "/")
		cur := baseDir
		var targetInfo os.FileInfo
		for i, part := range parts {
			if part == "" || part == "." || part == ".." {
				return nil, fmt.Errorf("%w: invalid component in %q", ErrInvalidPinnedRule, raw)
			}
			cur = filepath.Join(cur, part)
			info, err := os.Lstat(cur)
			if err != nil {
				return nil, fmt.Errorf("%w: %q: %w", ErrInvalidPinnedRule, raw, err)
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return nil, fmt.Errorf("%w: symlink component %q in %q", ErrInvalidPinnedRule, part, raw)
			}
			if i < len(parts)-1 && !info.IsDir() {
				return nil, fmt.Errorf("%w: non-directory parent %q in %q", ErrInvalidPinnedRule, part, raw)
			}
			targetInfo = info
		}
		if targetInfo.IsDir() {
			if err := filepath.WalkDir(cur, func(p string, d os.DirEntry, walkErr error) error {
				if walkErr != nil {
					return walkErr
				}
				if p != cur && tree.IsNullspacePath(d.Name()) {
					if d.IsDir() {
						return filepath.SkipDir
					}
					return nil
				}
				if d.Type()&os.ModeSymlink != 0 {
					return fmt.Errorf("%w: symlink %q inside pinned directory %q", ErrInvalidPinnedRule, p, raw)
				}
				info, err := os.Lstat(p)
				if err != nil {
					return err
				}
				if info.Mode()&os.ModeSymlink != 0 {
					return fmt.Errorf("%w: symlink %q inside pinned directory %q", ErrInvalidPinnedRule, p, raw)
				}
				if !info.IsDir() && !info.Mode().IsRegular() {
					return fmt.Errorf("%w: non-regular file %q inside pinned directory %q", ErrInvalidPinnedRule, p, raw)
				}
				return nil
			}); err != nil {
				if errors.Is(err, ErrInvalidPinnedRule) {
					return nil, err
				}
				return nil, fmt.Errorf("%w: walk %q: %w", ErrInvalidPinnedRule, raw, err)
			}
		} else if !targetInfo.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: non-regular file %q", ErrInvalidPinnedRule, raw)
		}
		validated = append(validated, clean)
	}
	return validated, nil
}

func rebuildCleanState(baseDir, cleanDir, baseHash string, diffs []tree.FileDiff, pinnedPaths []string) error {
	// Copy clean Base (excluding nullspace) then verify Base hash before applying diffs.
	entries, err := os.ReadDir(baseDir)
	if err != nil {
		if baseHash != "" {
			if observed, hErr := tree.HashDirectory(baseDir); hErr == nil && observed != baseHash {
				return fmt.Errorf("%w: baseDir drifted during read (%s != %s): %v", tree.ErrBaseDriftConflict, observed, baseHash, err)
			}
		}
		return err
	}
	for _, ent := range entries {
		if tree.IsNullspacePath(ent.Name()) {
			continue
		}
		if err := copyPath(filepath.Join(baseDir, ent.Name()), filepath.Join(cleanDir, ent.Name())); err != nil {
			if baseHash != "" && !errors.Is(err, tree.ErrUnsafeDiffPath) {
				if observed, hErr := tree.HashDirectory(baseDir); hErr == nil && observed != baseHash {
					return fmt.Errorf("%w: baseDir drifted during copy (%s != %s): %v", tree.ErrBaseDriftConflict, observed, baseHash, err)
				}
			}
			return err
		}
	}
	if baseHash != "" {
		observed, err := tree.HashDirectory(cleanDir)
		if err != nil {
			return err
		}
		if observed != baseHash {
			return fmt.Errorf("%w: clean-room base hash %s != expected %s", tree.ErrBaseDriftConflict, observed, baseHash)
		}
	}

	// Snapshot pinned paths from the already-hash-verified cleanDir before applying diffs
	// so re-overlay never reads live mutable baseDir after the baseHash check.
	var pinnedDir string
	if len(pinnedPaths) > 0 {
		pinnedDir, err = os.MkdirTemp("", "aios-judge-pinned-*")
		if err != nil {
			return fmt.Errorf("create pinned staging dir: %w", err)
		}
		defer os.RemoveAll(pinnedDir)
		for _, rel := range pinnedPaths {
			src, err := resolveSafeCleanTarget(cleanDir, rel)
			if err != nil {
				return err
			}
			dst := filepath.Join(pinnedDir, filepath.FromSlash(rel))
			if err := os.RemoveAll(dst); err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return err
			}
			if err := copyPathNoSymlink(src, dst); err != nil {
				return err
			}
		}
	}

	// Pass 1: apply deletes and prune empty ancestor directories so dir-to-file
	// replacements do not fail with EISDIR in Pass 2.
	for _, d := range diffs {
		if d.Op != "delete" {
			continue
		}
		target, err := resolveSafeCleanTarget(cleanDir, d.Path)
		if err != nil {
			return err
		}
		if err := os.RemoveAll(target); err != nil {
			return err
		}
		pruneEmptyParents(cleanDir, filepath.Dir(target))
	}
	// Pass 2: apply adds and modifies.
	for _, d := range diffs {
		if d.Op != "add" && d.Op != "modify" {
			continue
		}
		target, err := resolveSafeCleanTarget(cleanDir, d.Path)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		perm := os.FileMode(0o644)
		if info, statErr := os.Lstat(target); statErr == nil {
			if info.IsDir() {
				if err := ensureDirOnlyEmptyOrNullspace(target, d.Path); err != nil {
					return err
				}
				if err := os.RemoveAll(target); err != nil {
					return err
				}
			} else if info.Mode().IsRegular() {
				perm = cleanRoomFileMode(info.Mode())
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return statErr
		}
		if err := os.WriteFile(target, d.Data, perm); err != nil {
			return err
		}
		if err := os.Chmod(target, perm); err != nil {
			return err
		}
	}
	// Re-overlay every validated pinned path from the staged snapshot without following symlinks.
	for _, rel := range pinnedPaths {
		src := filepath.Join(pinnedDir, filepath.FromSlash(rel))
		dst, err := resolveSafeCleanTarget(cleanDir, rel)
		if err != nil {
			return err
		}
		if err := os.RemoveAll(dst); err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		if err := copyPathNoSymlink(src, dst); err != nil {
			return err
		}
	}
	return nil
}

func resolveSafeCleanTarget(cleanDir, rawRel string) (string, error) {
	if strings.TrimSpace(rawRel) == "" || strings.ContainsRune(rawRel, 0) || strings.ContainsRune(rawRel, '\\') {
		return "", fmt.Errorf("%w: invalid diff path %q", tree.ErrUnsafeDiffPath, rawRel)
	}
	if strings.HasPrefix(rawRel, "/") || path.IsAbs(rawRel) || filepath.IsAbs(rawRel) || filepath.VolumeName(rawRel) != "" {
		return "", fmt.Errorf("%w: absolute diff path %q", tree.ErrUnsafeDiffPath, rawRel)
	}
	clean := path.Clean(rawRel)
	if clean == "" || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("%w: escaping diff path %q", tree.ErrUnsafeDiffPath, rawRel)
	}
	cur := cleanDir
	for _, part := range strings.Split(clean, "/") {
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%w: symlink target component %q in %q", tree.ErrUnsafeDiffPath, part, rawRel)
		}
	}
	return cur, nil
}

func cleanRoomFileMode(mode os.FileMode) os.FileMode {
	return mode.Perm() | 0o600
}

func ensureDirOnlyEmptyOrNullspace(target, relPath string) error {
	return filepath.WalkDir(target, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == target {
			return nil
		}
		rel, err := filepath.Rel(target, p)
		if err != nil {
			return err
		}
		if tree.IsNullspacePath(rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%w: cannot replace directory %q containing symlink %q", tree.ErrUnsafeDiffPath, relPath, filepath.ToSlash(rel))
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%w: cannot replace directory %q containing symlink %q", tree.ErrUnsafeDiffPath, relPath, filepath.ToSlash(rel))
		}
		if info.IsDir() {
			return nil
		}
		return fmt.Errorf("%w: cannot replace directory %q containing non-nullspace entry %q", tree.ErrUnsafeDiffPath, relPath, filepath.ToSlash(rel))
	})
}

func pruneEmptyParents(rootDir, dir string) {
	rootClean := filepath.Clean(rootDir)
	cur := filepath.Clean(dir)
	for cur != rootClean {
		rel, err := filepath.Rel(rootClean, cur)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			break
		}
		if err := os.Remove(cur); err != nil {
			break
		}
		cur = filepath.Dir(cur)
	}
}

func copyPath(src, dst string) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: symlink encountered at %q", tree.ErrUnsafeDiffPath, src)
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
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: non-regular file at %q", tree.ErrUnsafeDiffPath, src)
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	perm := cleanRoomFileMode(info.Mode())
	if err := os.WriteFile(dst, data, perm); err != nil {
		return err
	}
	return os.Chmod(dst, perm)
}

func copyPathNoSymlink(src, dst string) error {
	info, err := os.Lstat(src)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidPinnedRule, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: symlink encountered at %q", ErrInvalidPinnedRule, src)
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
			if err := copyPathNoSymlink(filepath.Join(src, c.Name()), filepath.Join(dst, c.Name())); err != nil {
				return err
			}
		}
		return nil
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: non-regular file at %q", ErrInvalidPinnedRule, src)
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	perm := cleanRoomFileMode(info.Mode())
	if err := os.WriteFile(dst, data, perm); err != nil {
		return err
	}
	return os.Chmod(dst, perm)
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

func proofSignBytes(judgeID, revision, propDigest, summaryDigest, goalID, goalDigest, ruleSuiteDigest, evidenceDigest string) []byte {
	var b canonicalBytes
	b.field("aios-judge-proof-v4")
	b.field(judgeID)
	b.field(revision)
	b.field(propDigest)
	b.field(summaryDigest)
	b.field(goalID)
	b.field(goalDigest)
	b.field(ruleSuiteDigest)
	b.field(evidenceDigest)
	return b
}

func truncateOut(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
