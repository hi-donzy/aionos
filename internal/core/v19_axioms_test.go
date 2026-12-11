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
	"github.com/hi-donzy/aionos/internal/gate"
	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/ring"
	"github.com/hi-donzy/aionos/internal/tree"
)

type orderedJournalConnector struct {
	entries []string
}

func (c *orderedJournalConnector) Name() string { return "journal" }
func (c *orderedJournalConnector) Observe(_ string) ([]byte, string, int, error) {
	return []byte(strings.Join(c.entries, "")), "prov-journal", gate.TaintPublic, nil
}
func (c *orderedJournalConnector) Preview(d gate.Draft) string {
	return "append:" + string(d.Payload)
}
func (c *orderedJournalConnector) Send(d gate.Draft) (string, error) {
	c.entries = append(c.entries, string(d.Payload))
	return "journal-rcpt-" + d.ID, nil
}
func (c *orderedJournalConnector) QueryReceipt(actionID string) (string, string, error) {
	return "ACKED", "journal-rcpt-" + actionID, nil
}

// TestV19_Axiom5_RenderedViewBindingRejectsOmission verifies Math-v2.1 Axiom 5:
// Seal binds PolicyVersion π and DisplayDigest H(D_π(P)), rejecting omitted Drafts or altered policy.
func TestV19_Axiom5_RenderedViewBindingRejectsOmission(t *testing.T) {
	ctx := context.Background()
	spine, watch, _ := setupTestSpine(t)
	defer spine.Close()

	jConn := &orderedJournalConnector{}
	spine.Gate.RegisterConnector(jConn)

	goal := ring.Goal{
		ID:           "g-ax5",
		Objective:    "render decision injectivity",
		IssuedByRing: watch.RingID,
		Quota:        box.Quota{MaxSteps: 5, MaxTokens: 1000, MaxCostMicros: 1000, MaxWallTime: 10 * time.Second, MaxDiskBytes: 1 << 20},
		Rules:        judge.RuleSuite{ID: "r-ax5", PolicyVersion: "policy-v2.1", Command: "test -f ok.txt"},
	}
	if err := spine.Bind(goal); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.ForkBox("g-ax5", "b-ax5", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.StepBox(ctx, "b-ax5", "echo hi > ok.txt", 10, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.Gate.StageDraft(gate.Draft{
		BoxID: "b-ax5", Connector: "journal", Operation: "append", Target: "ext-log", SlotKey: "s-ax5", Payload: []byte("A"),
	}); err != nil {
		t.Fatal(err)
	}

	proof, scar, err := spine.VerifyBranch(ctx, "b-ax5")
	if err != nil || scar != nil || proof == nil {
		t.Fatalf("VerifyBranch failed: proof=%v scar=%v err=%v", proof, scar, err)
	}
	if proof.Brief.PolicyVersion != "policy-v2.1" || proof.Brief.DisplayDigest == "" {
		t.Fatalf("expected PolicyVersion & DisplayDigest on Proof.Brief, got %+v", proof.Brief)
	}

	// Simulate a deceptive UI that omits the Outbox Draft from what the human saw before signing:
	deceptiveProof := *proof
	deceptiveProof.Brief.DraftPreviews = nil
	badSeal := watch.SignSeal(deceptiveProof)
	if _, err := spine.Collapse("b-ax5", badSeal); !errors.Is(err, ring.ErrInvalidSeal) {
		t.Fatalf("Axiom 5 violated: Seal signed over omitted-outbox view was accepted! got %v", err)
	}
	if len(jConn.entries) != 0 {
		t.Fatalf("Axiom 5/6 violated: deceptive Seal caused external send: %v", jConn.entries)
	}

	// Tampering with PolicyVersion π MUST also fail!
	wrongPolicyProof := *proof
	wrongPolicyProof.Brief.PolicyVersion = "policy-v1.0"
	wrongPolicySeal := watch.SignSeal(wrongPolicyProof)
	if _, err := spine.Collapse("b-ax5", wrongPolicySeal); !errors.Is(err, ring.ErrInvalidSeal) {
		t.Fatalf("Axiom 5 violated: Seal over wrong policy version was accepted! got %v", err)
	}

	// Genuine Seal over full rendered D_π(P) succeeds!
	goodSeal := watch.SignSeal(*proof)
	if _, err := spine.Collapse("b-ax5", goodSeal); err != nil {
		t.Fatalf("expected valid v2.1 Seal to collapse cleanly, got %v", err)
	}
	if len(jConn.entries) != 1 || jConn.entries[0] != "A" {
		t.Fatalf("expected 1 journal entry 'A', got %v", jConn.entries)
	}
}

// TestV19_Axiom6_GateRejectsUnauthorizedPointARelease verifies Math-v2.1 Axiom 6.1:
// Gate refuses Point-A release without Core-verified Proof + Seal authorization for that exact action.
func TestV19_Axiom6_GateRejectsUnauthorizedPointARelease(t *testing.T) {
	spine, _, _ := setupTestSpine(t)
	defer spine.Close()

	jConn := &orderedJournalConnector{}
	spine.Gate.RegisterConnector(jConn)

	d, err := spine.Gate.StageDraft(gate.Draft{
		BoxID: "b-unauth", Connector: "journal", Operation: "append", Target: "ext-log", SlotKey: "slot-unauth", Payload: []byte("EVIL"),
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Empty permit MUST fail with ErrUnauthorizedRelease and 0 external sends.
	if _, err := spine.Gate.ReleaseAcrossPointA(d.ID, gate.ReleasePermit{}); !errors.Is(err, gate.ErrUnauthorizedRelease) {
		t.Fatalf("Axiom 6.1 violated: empty permit accepted: %v", err)
	}
	// 2. Forged non-empty permit never authorized by Collapse MUST ALSO fail closed!
	forged := gate.ReleasePermit{
		ActionID: d.ID, ProposalDigest: "forged", JudgeID: "fake-judge",
		ProofSigHex: "deadbeef", RingID: "fake-ring", SealSigHex: "cafebabe",
		PolicyVersion: "policy-v2.1", DisplayDigest: "0000",
	}
	if _, err := spine.Gate.ReleaseAcrossPointA(d.ID, forged); !errors.Is(err, gate.ErrUnauthorizedRelease) {
		t.Fatalf("Axiom 6.1 violated: forged permit bypassed Core authorization! got %v", err)
	}
	if len(jConn.entries) != 0 {
		t.Fatalf("Axiom 6.1 violated: unauthorized send leaked %v", jConn.entries)
	}
}

// TestV19_Axiom7_OrderedOrthogonalCompose verifies Math-v2.1 Axiom 7:
// P1 ⊕ P2 checks footprint/slot orthogonality, preserves non-commutative order Draft1·Draft2,
// leaves Base untouched until a fresh Ring Seal signs the merged candidate, and delivers A strictly before B.
func TestV19_Axiom7_OrderedOrthogonalCompose(t *testing.T) {
	ctx := context.Background()
	spine, watch, baseDir := setupTestSpine(t)
	defer spine.Close()

	jConn := &orderedJournalConnector{}
	spine.Gate.RegisterConnector(jConn)

	goal := ring.Goal{
		ID:           "g-comp",
		Objective:    "ordered orthogonal compose",
		IssuedByRing: watch.RingID,
		Quota:        box.Quota{MaxSteps: 10, MaxTokens: 2000, MaxCostMicros: 2000, MaxWallTime: 10 * time.Second, MaxDiskBytes: 2 << 20},
		Rules:        judge.RuleSuite{ID: "r-comp", Command: "true"},
	}
	if err := spine.Bind(goal); err != nil {
		t.Fatal(err)
	}

	// Branch 1 modifies f1.txt and stages external append "A" (slot-1)
	if _, err := spine.ForkBox("g-comp", "b1", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.StepBox(ctx, "b1", "echo one > f1.txt", 10, 1); err != nil {
		t.Fatal(err)
	}
	_, _ = spine.Gate.StageDraft(gate.Draft{
		BoxID: "b1", Connector: "journal", Operation: "append", Target: "ext-log", SlotKey: "slot-1", Payload: []byte("A"),
	})
	p1, scar1, err := spine.VerifyBranch(ctx, "b1")
	if err != nil || scar1 != nil || p1 == nil {
		t.Fatalf("b1 verify failed: %v %v", scar1, err)
	}

	// Branch 2 modifies f2.txt and stages external append "B" (slot-2)
	if _, err := spine.ForkBox("g-comp", "b2", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := spine.StepBox(ctx, "b2", "echo two > f2.txt", 10, 1); err != nil {
		t.Fatal(err)
	}
	_, _ = spine.Gate.StageDraft(gate.Draft{
		BoxID: "b2", Connector: "journal", Operation: "append", Target: "ext-log", SlotKey: "slot-2", Payload: []byte("B"),
	})
	p2, scar2, err := spine.VerifyBranch(ctx, "b2")
	if err != nil || scar2 != nil || p2 == nil {
		t.Fatalf("b2 verify failed: %v %v", scar2, err)
	}

	// Read-write conflict (W2={f2.txt} ∩ R1={f2.txt}) MUST be rejected by Axiom 7!
	if _, _, err := spine.Compose(ctx, "b1", "b2", "bad-rw", []string{"f2.txt"}, nil); !errors.Is(err, tree.ErrNonOrthogonal) {
		t.Fatalf("Axiom 7 violated: expected ErrNonOrthogonal on W2∩R1 conflict, got %v", err)
	}

	origBase := spine.Tree.CurrentBase()
	// Ordered composition P1 ⊕ P2 (A then B) succeeds and MUST NOT advance Base yet!
	mergedProof, mergedScar, err := spine.Compose(ctx, "b1", "b2", "m-ab", []string{"f1.txt"}, []string{"f2.txt"})
	if err != nil || mergedScar != nil || mergedProof == nil {
		t.Fatalf("Compose(b1, b2) failed: scar=%v err=%v", mergedScar, err)
	}
	if spine.Tree.CurrentBase() != origBase {
		t.Fatalf("Axiom 5/7 violated: Compose mutated Base before Ring Seal!")
	}
	if len(mergedProof.Brief.DraftPreviews) != 2 ||
		!strings.Contains(mergedProof.Brief.DraftPreviews[0], "slot=slot-1") ||
		!strings.Contains(mergedProof.Brief.DraftPreviews[1], "slot=slot-2") {
		t.Fatalf("Axiom 7 violated: merged Brief did not preserve ordered Draft1·Draft2: %v", mergedProof.Brief.DraftPreviews)
	}

	// Order matters: P2 ⊕ P1 produces a DIFFERENT ProposalDigest & DisplayDigest than P1 ⊕ P2!
	revProof, _, err := spine.Compose(ctx, "b2", "b1", "m-ba", []string{"f2.txt"}, []string{"f1.txt"})
	if err != nil || revProof == nil {
		t.Fatalf("Compose(b2, b1) failed: %v", err)
	}
	if revProof.ProposalDigest == mergedProof.ProposalDigest || revProof.Brief.DisplayDigest == mergedProof.Brief.DisplayDigest {
		t.Fatalf("Axiom 7 violated: non-commutative Draft order produced identical digests!")
	}

	// Old individual branch Seal CANNOT collapse the composed candidate!
	oldSeal := watch.SignSeal(*p1)
	if _, err := spine.Collapse("m-ab", oldSeal); !errors.Is(err, ring.ErrInvalidSeal) {
		t.Fatalf("Axiom 7 violated: individual Seal collapsed composed candidate! got %v", err)
	}

	// Fresh Ring Seal over P1 ⊕ P2 atomically commits both f1.txt + f2.txt AND delivers strictly [A, B]!
	freshSeal := watch.SignSeal(*mergedProof)
	if _, err := spine.Collapse("m-ab", freshSeal); err != nil {
		t.Fatalf("Collapse(m-ab) failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(baseDir, "f1.txt")); err != nil {
		t.Fatalf("missing f1.txt after composed collapse: %v", err)
	}
	if _, err := os.Stat(filepath.Join(baseDir, "f2.txt")); err != nil {
		t.Fatalf("missing f2.txt after composed collapse: %v", err)
	}
	if strings.Join(jConn.entries, "") != "AB" {
		t.Fatalf("Axiom 7 violated: expected ordered external effects 'AB', got %q", strings.Join(jConn.entries, ""))
	}
}
