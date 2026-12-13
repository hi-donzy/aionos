package core_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/core"
	"github.com/hi-donzy/aionos/internal/gate"
	"github.com/hi-donzy/aionos/internal/judge"
	aioslog "github.com/hi-donzy/aionos/internal/log"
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

func TestRenderedViewBindingRejectsOmission(t *testing.T) {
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
		t.Fatalf("Seal signed over omitted-outbox view was accepted: %v", err)
	}
	if len(jConn.entries) != 0 {
		t.Fatalf("deceptive Seal caused external send: %v", jConn.entries)
	}

	wrongPolicyProof := *proof
	wrongPolicyProof.Brief.PolicyVersion = "policy-v1.0"
	wrongPolicySeal := watch.SignSeal(wrongPolicyProof)
	if _, err := spine.Collapse("b-ax5", wrongPolicySeal); !errors.Is(err, ring.ErrInvalidSeal) {
		t.Fatalf("Seal over wrong policy version was accepted: %v", err)
	}

	goodSeal := watch.SignSeal(*proof)
	if _, err := spine.Collapse("b-ax5", goodSeal); err != nil {
		t.Fatalf("expected valid Seal to collapse cleanly, got %v", err)
	}
	if len(jConn.entries) != 1 || jConn.entries[0] != "A" {
		t.Fatalf("expected 1 journal entry 'A', got %v", jConn.entries)
	}
}

func TestGateRejectsUnauthorizedPointARelease(t *testing.T) {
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

	if _, err := spine.Gate.ReleaseAcrossPointA(d.ID, gate.ReleasePermit{}); !errors.Is(err, gate.ErrUnauthorizedRelease) {
		t.Fatalf("empty permit accepted: %v", err)
	}
	forged := gate.ReleasePermit{
		ActionID: d.ID, ProposalDigest: "forged", JudgeID: "fake-judge",
		ProofSigHex: "deadbeef", RingID: "fake-ring", SealSigHex: "cafebabe",
		PolicyVersion: "policy-v2.1", DisplayDigest: "0000",
	}
	if _, err := spine.Gate.ReleaseAcrossPointA(d.ID, forged); !errors.Is(err, gate.ErrUnauthorizedRelease) {
		t.Fatalf("forged permit bypassed Core authorization: %v", err)
	}
	if len(jConn.entries) != 0 {
		t.Fatalf("unauthorized send leaked %v", jConn.entries)
	}
}

func TestOrderedOrthogonalCompose(t *testing.T) {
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

	if _, _, err := spine.Compose(ctx, "b1", "b2", "bad-rw", []string{"f2.txt"}, []string{}); !errors.Is(err, tree.ErrNonOrthogonal) {
		t.Fatalf("expected ErrNonOrthogonal on read-write conflict, got %v", err)
	}
	if _, _, err := spine.Compose(ctx, "b1", "b2", "unknown-rs", []string{"f1.txt"}, nil); !errors.Is(err, tree.ErrUnknownFootprint) {
		t.Fatalf("expected ErrUnknownFootprint when readSet is nil, got %v", err)
	}

	origBase := spine.Tree.CurrentBase()
	mergedProof, mergedScar, err := spine.Compose(ctx, "b1", "b2", "m-ab", []string{"f1.txt"}, []string{"f2.txt"})
	if err != nil || mergedScar != nil || mergedProof == nil {
		t.Fatalf("Compose(b1, b2) failed: scar=%v err=%v", mergedScar, err)
	}
	if spine.Tree.CurrentBase() != origBase {
		t.Fatalf("Compose mutated Base before Ring Seal")
	}
	if len(mergedProof.Brief.DraftPreviews) != 2 ||
		!strings.Contains(mergedProof.Brief.DraftPreviews[0], "slot=slot-1") ||
		!strings.Contains(mergedProof.Brief.DraftPreviews[1], "slot=slot-2") {
		t.Fatalf("merged Brief did not preserve ordered drafts: %v", mergedProof.Brief.DraftPreviews)
	}

	revProof, _, err := spine.Compose(ctx, "b2", "b1", "m-ba", []string{"f2.txt"}, []string{"f1.txt"})
	if err != nil || revProof == nil {
		t.Fatalf("Compose(b2, b1) failed: %v", err)
	}
	if revProof.ProposalDigest == mergedProof.ProposalDigest || revProof.Brief.DisplayDigest == mergedProof.Brief.DisplayDigest {
		t.Fatalf("non-commutative Draft order produced identical digests")
	}

	oldSeal := watch.SignSeal(*p1)
	if _, err := spine.Collapse("m-ab", oldSeal); !errors.Is(err, ring.ErrInvalidSeal) {
		t.Fatalf("individual Seal collapsed composed candidate: %v", err)
	}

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
		t.Fatalf("expected ordered external effects 'AB', got %q", strings.Join(jConn.entries, ""))
	}
}

func setupTrackedTestSpine(t *testing.T, trackReads bool) (*core.Spine, *ring.Device, string) {
	t.Helper()
	tmp := t.TempDir()
	baseDir := filepath.Join(tmp, "repo")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(filepath.Join(baseDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"a.txt":      "alpha\n",
		"b.txt":      "beta\n",
		"c.txt":      "gamma\n",
		"shared.txt": "orig\n",
		"sub/a.txt":  "sub-a\n",
		"sub/b.txt":  "sub-b\n",
	}
	for rel, content := range files {
		if err := os.WriteFile(filepath.Join(baseDir, rel), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	spine, err := core.New(core.Config{
		BaseDir:         baseDir,
		WorkDir:         workDir,
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true, TrackReads: trackReads},
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = spine.Close() })

	dev, err := ring.Generate("compose-auto-ring")
	if err != nil {
		t.Fatal(err)
	}
	spine.EnrollRing(dev.Identity())
	return spine, dev, baseDir
}

func TestComposeAuto_ZeroManualInputAndConflictEnforcement(t *testing.T) {
	ctx := context.Background()

	// 1. Untracked branch (AllowHostFS: true, TrackReads: false) fails closed when explicit readSets are nil.
	t.Run("UntrackedFailsClosed", func(t *testing.T) {
		spine, dev, _ := setupTrackedTestSpine(t, false)
		goal := ring.Goal{
			ID:           "g-untracked",
			Objective:    "untracked compose fail-closed",
			IssuedByRing: dev.RingID,
			Quota:        box.DefaultQuota(),
			Rules:        judge.RuleSuite{ID: "r-ut", Command: "true"},
		}
		if err := spine.Bind(goal); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct{ id, cmd string }{
			{"b1", "cat a.txt > out1.txt"},
			{"b2", "cat b.txt > out2.txt"},
		} {
			if _, err := spine.ForkBox(goal.ID, tc.id, "default"); err != nil {
				t.Fatal(err)
			}
			if _, err := spine.StepBox(ctx, tc.id, tc.cmd, 10, 1); err != nil {
				t.Fatal(err)
			}
			if proof, scar, err := spine.VerifyBranch(ctx, tc.id); err != nil || scar != nil || proof == nil {
				t.Fatalf("verify %s failed: scar=%v err=%v", tc.id, scar, err)
			}
		}
		for _, c := range spine.ListCandidates() {
			if c.ReadSetKnown {
				t.Fatalf("expected ReadSetKnown=false on untracked candidate %s", c.BranchID)
			}
		}
		if _, _, err := spine.ComposeAuto(ctx, "b1", "b2", "m-fail", nil, nil); !errors.Is(err, tree.ErrUnknownFootprint) {
			t.Fatalf("expected ErrUnknownFootprint for untracked ComposeAuto(nil, nil), got %v", err)
		}
	})

	if runtime.GOOS != "linux" {
		t.Skip("Linux inotify read-footprint tracking tests require linux")
	}

	// 2. Disjoint tracked reads compose with nil, nil (zero manual input) and support chained 3-way composition.
	t.Run("DisjointAutoAndChainedCompose", func(t *testing.T) {
		spine, dev, _ := setupTrackedTestSpine(t, true)
		goal := ring.Goal{
			ID:           "g-auto",
			Objective:    "auto compose disjoint",
			IssuedByRing: dev.RingID,
			Quota:        box.DefaultQuota(),
			Rules:        judge.RuleSuite{ID: "r-auto", Command: "true"},
		}
		if err := spine.Bind(goal); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct{ id, cmd string }{
			{"b1", "cat a.txt > out1.txt"},
			{"b2", "cat b.txt > out2.txt"},
			{"b3", "cat c.txt > out3.txt"},
		} {
			if _, err := spine.ForkBox(goal.ID, tc.id, "default"); err != nil {
				t.Fatal(err)
			}
			if _, err := spine.StepBox(ctx, tc.id, tc.cmd, 10, 1); err != nil {
				t.Fatal(err)
			}
			if proof, scar, err := spine.VerifyBranch(ctx, tc.id); err != nil || scar != nil || proof == nil {
				t.Fatalf("verify %s failed: scar=%v err=%v", tc.id, scar, err)
			}
		}

		p12, scar12, err := spine.ComposeAuto(ctx, "b1", "b2", "m-12", nil, nil)
		if err != nil || scar12 != nil || p12 == nil {
			t.Fatalf("ComposeAuto(b1, b2, nil, nil) failed: scar=%v err=%v", scar12, err)
		}
		if len(p12.Brief.FilesChanged) != 2 {
			t.Fatalf("expected 2 merged files in m-12, got %v", p12.Brief.FilesChanged)
		}

		p123, scar123, err := spine.ComposeAuto(ctx, "m-12", "b3", "m-123", nil, nil)
		if err != nil || scar123 != nil || p123 == nil {
			t.Fatalf("chained ComposeAuto(m-12, b3, nil, nil) failed: scar=%v err=%v", scar123, err)
		}
		if len(p123.Brief.FilesChanged) != 3 {
			t.Fatalf("expected 3 merged files in m-123, got %v", p123.Brief.FilesChanged)
		}
	})

	// 3. Write-read conflict rejected with nil, nil AND cannot be hidden by caller passing &[]string{}.
	t.Run("WriteReadConflictCannotBeHiddenByCaller", func(t *testing.T) {
		spine, dev, _ := setupTrackedTestSpine(t, true)
		goal := ring.Goal{
			ID:           "g-wr",
			Objective:    "write-read conflict",
			IssuedByRing: dev.RingID,
			Quota:        box.DefaultQuota(),
			Rules:        judge.RuleSuite{ID: "r-wr", Command: "true"},
		}
		if err := spine.Bind(goal); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct{ id, cmd string }{
			{"b-reader", "cat shared.txt > out1.txt"},
			{"b-writer", "echo new > shared.txt"},
		} {
			if _, err := spine.ForkBox(goal.ID, tc.id, "default"); err != nil {
				t.Fatal(err)
			}
			if _, err := spine.StepBox(ctx, tc.id, tc.cmd, 10, 1); err != nil {
				t.Fatal(err)
			}
			if proof, scar, err := spine.VerifyBranch(ctx, tc.id); err != nil || scar != nil || proof == nil {
				t.Fatalf("verify %s failed: scar=%v err=%v", tc.id, scar, err)
			}
		}

		if _, _, err := spine.ComposeAuto(ctx, "b-reader", "b-writer", "m-wr-auto", nil, nil); !errors.Is(err, tree.ErrNonOrthogonal) {
			t.Fatalf("expected ErrNonOrthogonal on write-read conflict (nil, nil), got %v", err)
		}

		empty := []string{}
		if _, _, err := spine.ComposeAuto(ctx, "b-reader", "b-writer", "m-wr-spoof", &empty, &empty); !errors.Is(err, tree.ErrNonOrthogonal) {
			t.Fatalf("caller passing explicit empty &[]string{} hid kernel-observed read of shared.txt: got %v", err)
		}
	})

	// 4. Directory listing (ls sub) conflicts with add sub/new.txt, while cat sub/a.txt vs modify sub/b.txt succeeds.
	t.Run("DirectoryListingVsSiblingFileRead", func(t *testing.T) {
		spine, dev, _ := setupTrackedTestSpine(t, true)
		goal := ring.Goal{
			ID:           "g-dir",
			Objective:    "dir listing vs sibling read",
			IssuedByRing: dev.RingID,
			Quota:        box.DefaultQuota(),
			Rules:        judge.RuleSuite{ID: "r-dir", Command: "true"},
		}
		if err := spine.Bind(goal); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct{ id, cmd string }{
			{"b-ls", "ls sub > out1.txt"},
			{"b-add", "echo added > sub/new.txt"},
			{"b-read-a", "cat sub/a.txt > out2.txt"},
			{"b-mod-b", "echo modified > sub/b.txt"},
		} {
			if _, err := spine.ForkBox(goal.ID, tc.id, "default"); err != nil {
				t.Fatal(err)
			}
			if _, err := spine.StepBox(ctx, tc.id, tc.cmd, 10, 1); err != nil {
				t.Fatal(err)
			}
			if proof, scar, err := spine.VerifyBranch(ctx, tc.id); err != nil || scar != nil || proof == nil {
				t.Fatalf("verify %s failed: scar=%v err=%v", tc.id, scar, err)
			}
		}

		if _, _, err := spine.ComposeAuto(ctx, "b-ls", "b-add", "m-dir-conflict", nil, nil); !errors.Is(err, tree.ErrNonOrthogonal) {
			t.Fatalf("expected ErrNonOrthogonal for ls sub vs add sub/new.txt, got %v", err)
		}

		pOK, scarOK, err := spine.ComposeAuto(ctx, "b-read-a", "b-mod-b", "m-sibling-ok", nil, nil)
		if err != nil || scarOK != nil || pOK == nil {
			t.Fatalf("expected cat sub/a.txt vs modify sub/b.txt to compose cleanly, got scar=%v err=%v", scarOK, err)
		}
	})
}

func TestDiscardComposedCandidatePreservesConstituentsAndGoalScar(t *testing.T) {
	ctx := context.Background()
	spine, dev, _ := setupTestSpine(t)

	goal := ring.Goal{
		ID:           "goal-compose-discard",
		Objective:    "compose two branches and discard virtual candidate",
		IssuedByRing: dev.RingID,
		Quota:        box.DefaultQuota(),
		Rules:        judge.RuleSuite{ID: "r-comp-discard", Command: "true"},
	}
	if err := spine.Bind(goal); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ id, cmd string }{
		{"b-part1", "printf 'one\n' > one.txt"},
		{"b-part2", "printf 'two\n' > two.txt"},
	} {
		if _, err := spine.ForkBox(goal.ID, tc.id, "default"); err != nil {
			t.Fatal(err)
		}
		if _, err := spine.StepBox(ctx, tc.id, tc.cmd, 10, 1); err != nil {
			t.Fatal(err)
		}
		if proof, scar, err := spine.VerifyBranch(ctx, tc.id); err != nil || scar != nil || proof == nil {
			t.Fatalf("verify %s failed: scar=%v err=%v", tc.id, scar, err)
		}
	}

	compProof, scar, err := spine.Compose(ctx, "b-part1", "b-part2", "compose-drop-1", []string{}, []string{})
	if err != nil || scar != nil || compProof == nil {
		t.Fatalf("Compose failed: scar=%v err=%v", scar, err)
	}

	// Discard virtual composed candidate: must succeed, keep b-part1 and b-part2 intact, and log Scar with goalID.
	if err := spine.DiscardBranch("compose-drop-1", "prefer separate commits"); err != nil {
		t.Fatalf("DiscardBranch on composed candidate failed: %v", err)
	}

	remaining := map[string]bool{}
	for _, c := range spine.ListCandidates() {
		remaining[c.BranchID] = true
	}
	if remaining["compose-drop-1"] {
		t.Fatalf("composed candidate compose-drop-1 still present after discard")
	}
	if !remaining["b-part1"] || !remaining["b-part2"] {
		t.Fatalf("constituent branches should remain intact after discarding composed candidate: %+v", remaining)
	}

	var foundScar bool
	for _, e := range spine.Log.List() {
		if e.Kind == aioslog.KindScar && strings.Contains(e.Summary, "compose-drop-1") {
			foundScar = true
			if e.TaskID != goal.ID {
				t.Fatalf("scar TaskID = %q, want %q", e.TaskID, goal.ID)
			}
			if e.DiffDigest != compProof.DiffDigest {
				t.Fatalf("scar DiffDigest = %q, want %q", e.DiffDigest, compProof.DiffDigest)
			}
		}
	}
	if !foundScar {
		t.Fatalf("expected Scar entry in Log for discarded composed candidate")
	}

	// Discarding an unknown branch must return tree.ErrUnknownBranch and NOT append a phantom Scar.
	logLenBefore := spine.Log.Len()
	if err := spine.DiscardBranch("no-such-branch", "should not log scar"); !errors.Is(err, tree.ErrUnknownBranch) {
		t.Fatalf("DiscardBranch(unknown) = %v, want tree.ErrUnknownBranch", err)
	}
	if spine.Log.Len() != logLenBefore {
		t.Fatalf("unknown DiscardBranch appended phantom log entry: before=%d after=%d", logLenBefore, spine.Log.Len())
	}
}
