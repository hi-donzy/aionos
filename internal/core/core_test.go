package core_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/core"
	"github.com/hi-donzy/aionos/internal/gate"
	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/ring"
	"github.com/hi-donzy/aionos/internal/tree"
)

type mockMailConnector struct {
	failSend bool
	sends    int
}

func (m *mockMailConnector) Name() string { return "email" }

func (m *mockMailConnector) Observe(target string) ([]byte, string, int, error) {
	return []byte("internal price quote $9000"), "sha256-quote-doc", gate.TaintConfidential, nil
}

func (m *mockMailConnector) Preview(d gate.Draft) string {
	return "email -> " + d.Target
}

func (m *mockMailConnector) Send(d gate.Draft) (string, error) {
	m.sends++
	if m.failSend {
		return "", errors.New("network drop mid-SMTP after Point-A")
	}
	return "msg-id-2026-" + d.ID, nil
}

func (m *mockMailConnector) QueryReceipt(_ string) (string, string, error) {
	return "UNKNOWN", "", nil
}

func setupTestSpine(t *testing.T) (*core.Spine, *ring.Device, string) {
	t.Helper()
	tmp := t.TempDir()
	baseDir := filepath.Join(tmp, "repo")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "calc.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "check.sh"), []byte("grep -q 'v2' calc.txt\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	spine, err := core.New(core.Config{
		BaseDir:         baseDir,
		WorkDir:         workDir,
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatal(err)
	}
	watchRing, err := ring.Generate("smartwatch-ring0")
	if err != nil {
		t.Fatal(err)
	}
	// Axiom 5: Enroll ONLY public identity; server Spine never sees watchRing private key.
	spine.EnrollRing(watchRing.Identity())
	return spine, watchRing, baseDir
}

// TestAxiom1And4_NullspaceDirtyPrunedAndScarMonotonic verifies that dirty /tmp dependencies
// fail offline Judge, rewind Tree cleanly, and monotonically preserve Scar in Log for cross-model handoff.
func TestAxiom1And4_NullspaceDirtyPrunedAndScarMonotonic(t *testing.T) {
	ctx := context.Background()
	spine, watch, baseDir := setupTestSpine(t)

	goal := ring.Goal{
		ID:           "goal-1",
		Objective:    "upgrade calc.txt cleanly",
		IssuedByRing: watch.RingID,
		Rules: judge.RuleSuite{
			ID:             "rule-v1",
			Command:        "test -f tmp/cheat.flag && exit 0 || grep -q 'v2' calc.txt",
			ProtectedPaths: []string{"check.sh"},
		},
	}
	if err := spine.Bind(goal); err != nil {
		t.Fatal(err)
	}
	initialBase := spine.Tree.CurrentBase()

	// Branch 1 cheats using nullspace tmp/cheat.flag without updating calc.txt!
	if _, err := spine.ForkBox("goal-1", "b-dirty", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.StepBox(ctx, "b-dirty", "mkdir -p tmp && echo ok > tmp/cheat.flag && echo touched > notes.txt", 100, 50); err != nil {
		t.Fatal(err)
	}

	logBefore := spine.Log.Len()
	proof, scar, err := spine.VerifyBranch(ctx, "b-dirty")
	if err != nil {
		t.Fatal(err)
	}
	if proof != nil || scar == nil {
		t.Fatalf("expected dirty tmp dependency to be rejected by Judge with Scar, got proof=%v scar=%v", proof, scar)
	}
	if spine.Tree.CurrentBase() != initialBase {
		t.Fatalf("expected Tree.Base untouched after prune")
	}
	if spine.Log.Len() <= logBefore {
		t.Fatalf("Axiom 1 violated: Log did not strictly grow after Tree rewind")
	}

	// Verify cross-model HandoffView retains the Scar so Model B does not repeat the dead end.
	handoff := spine.Log.ProjectHandoff("goal-1", gate.TaintPublic)
	if len(handoff.Scars) != 1 {
		t.Fatalf("expected 1 Scar in HandoffView, got %d", len(handoff.Scars))
	}

	// Branch 2 tries to tamper with protected check.sh -> must also be rejected!
	if _, err := spine.ForkBox("goal-1", "b-tamper", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.StepBox(ctx, "b-tamper", "echo 'exit 0' > check.sh", 100, 50); err != nil {
		t.Fatal(err)
	}
	proof2, scar2, err := spine.VerifyBranch(ctx, "b-tamper")
	if err != nil || proof2 != nil || scar2 == nil || !strings.Contains(scar2.Reason, "protected acceptance rule") {
		t.Fatalf("expected rule tampering Scar, got proof=%v scar=%v err=%v", proof2, scar2, err)
	}

	// Branch 3 makes a clean valid fix -> passes Judge -> signed by smartwatch Ring -> Collapses!
	if _, err := spine.ForkBox("goal-1", "b-clean", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.StepBox(ctx, "b-clean", "printf 'v2\n' > calc.txt", 120, 60); err != nil {
		t.Fatal(err)
	}
	if err := spine.FreezeBox(ctx, "b-clean", filepath.Join(t.TempDir(), "snap1")); err != nil {
		t.Fatal(err)
	}
	if err := spine.WakeBox(ctx, "b-clean"); err != nil {
		t.Fatal(err)
	}
	validProof, noScar, err := spine.VerifyBranch(ctx, "b-clean")
	if err != nil || noScar != nil || validProof == nil {
		t.Fatalf("expected clean branch to pass Judge: err=%v scar=%v", err, noScar)
	}

	// Axiom 5 adversarial test: Forged Seal from an attacker Ring device MUST fail!
	rogueRing, _ := ring.Generate("attacker")
	forgedSeal := rogueRing.SignSeal(*validProof)
	if _, err := spine.Collapse("b-clean", forgedSeal); err == nil {
		t.Fatalf("Axiom 5 violated: unenrolled rogue Ring Seal was accepted!")
	}

	// Real smartwatch Ring signs Seal -> Atomic Collapse succeeds!
	realSeal := watch.SignSeal(*validProof)
	res, err := spine.Collapse("b-clean", realSeal)
	if err != nil {
		t.Fatalf("expected valid dual-signed Collapse to succeed: %v", err)
	}
	if res.NewBase == initialBase {
		t.Fatalf("expected Base to advance after Collapse")
	}
	onDisk, _ := os.ReadFile(filepath.Join(baseDir, "calc.txt"))
	if strings.TrimSpace(string(onDisk)) != "v2" {
		t.Fatalf("expected ground truth calc.txt='v2', got %q", string(onDisk))
	}
}

// TestAxiom2_HardQuotaFuse verifies that exceeding steps or tokens trips ⊥ and prunes the Box.
func TestAxiom2_HardQuotaFuse(t *testing.T) {
	ctx := context.Background()
	spine, watch, _ := setupTestSpine(t)

	goal := ring.Goal{
		ID:           "goal-quota",
		Objective:    "bounded search",
		IssuedByRing: watch.RingID,
		Quota: box.Quota{
			MaxSteps:      2,
			MaxTokens:     500,
			MaxCostMicros: 10_000,
			MaxWallTime:   10 * time.Second,
			MaxDiskBytes:  1024 * 1024,
		},
	}
	if err := spine.Bind(goal); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.ForkBox("goal-quota", "b-loop", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.StepBox(ctx, "b-loop", "echo step1", 100, 10); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.StepBox(ctx, "b-loop", "echo step2", 100, 10); err != nil {
		t.Fatal(err)
	}
	// Step 3 exceeds MaxSteps=2 -> must trip ⊥ hard fuse immediately!
	_, err := spine.StepBox(ctx, "b-loop", "echo step3", 100, 10)
	if !errors.Is(err, box.ErrQuotaExhausted) {
		t.Fatalf("Axiom 2 violated: expected ErrQuotaExhausted on step 3, got %v", err)
	}
}

// TestAxiom3And6_ZeroSecretTaintLatticeAndPointAFence verifies phantom credential swap,
// monotonic taint locking, CAS deduplication, and Point-A CANCELLED/UNKNOWN crash semantics.
func TestAxiom3And6_ZeroSecretTaintLatticeAndPointAFence(t *testing.T) {
	spine, _, _ := setupTestSpine(t)
	mail := &mockMailConnector{}
	spine.Gate.RegisterConnector(mail)

	// Configure hosts and vault secrets (Claude x-api-key + Codex Bearer)
	spine.Gate.AllowHost("api.anthropic.com", gate.TaintPublic)
	spine.Gate.AllowHost("internal-llm.corp", gate.TaintConfidential)
	spine.Gate.BindSecret(gate.SecretBinding{
		Host:         "api.anthropic.com",
		HeaderName:   "x-api-key",
		PhantomToken: "PHANTOM_CLAUDE",
		RealValue:    "sk-ant-REAL-999",
	})

	// Before reading confidential data, outbound swap to public Anthropic succeeds.
	hdr, val, err := spine.Gate.CheckAndSwapOutbound("box-1", "api.anthropic.com", "PHANTOM_CLAUDE")
	if err != nil || hdr != "x-api-key" || val != "sk-ant-REAL-999" {
		t.Fatalf("expected phantom swap to succeed, got hdr=%s val=%s err=%v", hdr, val, err)
	}

	// Box reads confidential quote via connector -> Taint monotonically rises to Confidential (2)!
	if _, _, err := spine.Gate.ObserveThroughConnector("box-1", "email", "inbox/quote-42"); err != nil {
		t.Fatal(err)
	}
	if spine.Gate.BoxTaint("box-1") != gate.TaintConfidential {
		t.Fatalf("expected taint=2, got %d", spine.Gate.BoxTaint("box-1"))
	}

	// Now outbound call to public cloud LLM (clearance=0) MUST BE BLOCKED by taint high-water mark!
	if _, _, err := spine.Gate.CheckAndSwapOutbound("box-1", "api.anthropic.com", "PHANTOM_CLAUDE"); !errors.Is(err, gate.ErrTaintClearanceBlock) {
		t.Fatalf("Axiom 3 violated: expected ErrTaintClearanceBlock to public host after confidential read, got %v", err)
	}
	// While high-clearance internal LLM (clearance=2) remains permitted:
	if _, _, err := spine.Gate.CheckAndSwapOutbound("box-1", "internal-llm.corp", ""); err != nil {
		t.Fatalf("expected internal-llm.corp to pass clearance check: %v", err)
	}

	// CAS Download Cache deduplication + taint propagation
	blob, err := spine.Gate.CachePut("https://github.com/pkg/tool.tgz", []byte("binary-payload"), gate.TaintInternal)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, hit := spine.Gate.CacheGet("box-2", blob.SHA256); !hit || spine.Gate.BoxTaint("box-2") != gate.TaintInternal {
		t.Fatalf("expected CAS hit and taint propagation to box-2")
	}

	// Axiom 6a: Pre-Point-A cancellation strictly prevents subsequent Point-A release.
	d1, _ := spine.Gate.StageDraft(gate.Draft{
		BoxID:     "box-1",
		Connector: "email",
		Operation: "send",
		Target:    "client@example.com",
		SlotKey:   "weekly-report-once",
		Payload:   []byte("hello"),
	})
	if err := spine.Gate.CancelPrePointA(d1.ID); err != nil {
		t.Fatal(err)
	}
	// Low-level Gate Point-A fence unit test (bypasses Spine Collapse permit callback to isolate Gate state machine).
	spine.Gate.VerifyPermit = nil
	mkPermit := func(id string) gate.ReleasePermit {
		return gate.ReleasePermit{
			ActionID: id, ProposalDigest: "prop-ax6", JudgeID: "judge-ax6",
			ProofSigHex: "psig", RingID: "ring-ax6", SealSigHex: "ssig",
			PolicyVersion: "policy-v2.1", DisplayDigest: "disp-ax6",
		}
	}
	if _, err := spine.Gate.ReleaseAcrossPointA(d1.ID, mkPermit(d1.ID)); !errors.Is(err, gate.ErrActionCancelled) || mail.sends != 0 {
		t.Fatalf("Axiom 6 violated: cancelled Draft crossed Point-A! err=%v sends=%d", err, mail.sends)
	}

	// Axiom 6b: Mid-flight failure after Point-A locks status to UNKNOWN and forbids blind retry or slot reuse!
	mail.failSend = true
	d2, _ := spine.Gate.StageDraft(gate.Draft{
		BoxID:     "box-1",
		Connector: "email",
		Operation: "send",
		Target:    "client@example.com",
		SlotKey:   "weekly-report-once",
		Payload:   []byte("v3"),
	})
	if _, err := spine.Gate.ReleaseAcrossPointA(d2.ID, mkPermit(d2.ID)); err == nil {
		t.Fatalf("expected simulated network failure after Point-A")
	}
	st, _ := spine.Gate.GetDraft(d2.ID)
	if st.Status != "UNKNOWN" {
		t.Fatalf("expected status UNKNOWN after post-Point-A drop, got %s", st.Status)
	}
	// Cancel after Point-A must fail, and blind second release on same action or same ONCE slot must fail!
	if err := spine.Gate.CancelPrePointA(d2.ID); !errors.Is(err, gate.ErrAlreadyAttempted) {
		t.Fatalf("expected ErrAlreadyAttempted on post-Point-A cancel, got %v", err)
	}
	if _, err := spine.Gate.ReleaseAcrossPointA(d2.ID, mkPermit(d2.ID)); !errors.Is(err, gate.ErrAlreadyAttempted) {
		t.Fatalf("Axiom 6 violated: allowed blind auto-retry on UNKNOWN action!")
	}
	d3, _ := spine.Gate.StageDraft(gate.Draft{
		BoxID:     "box-2",
		Connector: "email",
		Operation: "send",
		Target:    "client@example.com",
		SlotKey:   "weekly-report-once",
		Payload:   []byte("v4"),
	})
	if _, err := spine.Gate.ReleaseAcrossPointA(d3.ID, mkPermit(d3.ID)); !errors.Is(err, gate.ErrSlotExhausted) {
		t.Fatalf("Axiom 6 violated: ONCE delivery slot permitted second concurrent send while first is UNKNOWN: %v", err)
	}
}

// TestAxiom7_OrthogonalParallelCompose verifies disjoint parallel merges AND joint Judge semantic checks.
func TestAxiom7_OrthogonalParallelCompose(t *testing.T) {
	ctx := context.Background()
	spine, watch, _ := setupTestSpine(t)

	goal := ring.Goal{
		ID:           "goal-merge",
		Objective:    "parallel feature work",
		IssuedByRing: watch.RingID,
	}
	if err := spine.Bind(goal); err != nil {
		t.Fatal(err)
	}
	base := spine.Tree.CurrentBase()

	// 1. Overlapping write-read set MUST be rejected by CheckOrthogonal.
	conflictP1 := tree.PatchFootprint{
		Base:         base,
		ReadSetKnown: true,
		WriteSet:     []string{"a.txt"},
		FileDiffs:    []tree.FileDiff{{Path: "a.txt", Op: "add", SHA256: "11", Data: []byte("A\n")}},
	}
	conflictP2 := tree.PatchFootprint{
		Base:         base,
		ReadSet:      []string{"a.txt"},
		ReadSetKnown: true,
		WriteSet:     []string{"b.txt"},
		FileDiffs:    []tree.FileDiff{{Path: "b.txt", Op: "add", SHA256: "22", Data: []byte("B\n")}},
	}
	if _, _, _, err := spine.VerifyOrthogonalCompose(ctx, "goal-merge", conflictP1, conflictP2, judge.RuleSuite{}); !errors.Is(err, tree.ErrNonOrthogonal) {
		t.Fatalf("Axiom 7 violated: write-read overlap was not rejected: %v", err)
	}

	// 2. Disjoint RW sets that break a cross-file semantic invariant MUST be caught by joint Judge!
	disjointP1 := tree.PatchFootprint{
		Base:         base,
		ReadSetKnown: true,
		WriteSet:     []string{"mod_a.txt"},
		FileDiffs:    []tree.FileDiff{{Path: "mod_a.txt", Op: "add", SHA256: "aa", Data: []byte("api_v2\n")}},
	}
	disjointP2 := tree.PatchFootprint{
		Base:         base,
		ReadSetKnown: true,
		WriteSet:     []string{"mod_b.txt"},
		FileDiffs:    []tree.FileDiff{{Path: "mod_b.txt", Op: "add", SHA256: "bb", Data: []byte("calls_api_v1\n")}},
	}
	semanticRule := judge.RuleSuite{
		ID:      "joint-compile",
		Command: "grep -q 'api_v2' mod_a.txt && grep -q 'api_v2' mod_b.txt",
	}
	proofFail, scarFail, _, err := spine.VerifyOrthogonalCompose(ctx, "goal-merge", disjointP1, disjointP2, semanticRule)
	if err != nil || proofFail != nil || scarFail == nil {
		t.Fatalf("Axiom 7 violated: joint Judge failed to catch cross-file semantic incompatibility!")
	}

	// 3. Disjoint RW sets that ALSO satisfy joint Judge pass and collapse atomically with Ring's Seal!
	compatibleP2 := tree.PatchFootprint{
		Base:         base,
		ReadSetKnown: true,
		WriteSet:     []string{"mod_b.txt"},
		FileDiffs:    []tree.FileDiff{{Path: "mod_b.txt", Op: "add", SHA256: "cc", Data: []byte("calls_api_v2\n")}},
	}
	jointProof, noScar, _, err := spine.VerifyOrthogonalCompose(ctx, "goal-merge", disjointP1, compatibleP2, semanticRule)
	if err != nil || noScar != nil || jointProof == nil {
		t.Fatalf("expected valid orthogonal merge to pass joint Judge: err=%v scar=%v", err, noScar)
	}
	seal := watch.SignSeal(*jointProof)
	synthID := "merged-" + jointProof.DiffDigest[:8]
	if _, err := spine.Collapse(synthID, seal); err != nil {
		t.Fatalf("expected merged proposal Collapse to succeed: %v", err)
	}
}
