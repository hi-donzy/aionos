package core_test

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sync"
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

type orderedMailConnector struct {
	mu   sync.Mutex
	sent []string
}

func (c *orderedMailConnector) Name() string { return "email" }

func (c *orderedMailConnector) Observe(string) ([]byte, string, int, error) {
	return nil, "", 0, nil
}

func (c *orderedMailConnector) Preview(d gate.Draft) string {
	return "email -> " + d.Target
}

func (c *orderedMailConnector) Send(d gate.Draft) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent = append(c.sent, d.ID)
	return "rcpt-" + d.ID, nil
}

func (c *orderedMailConnector) QueryReceipt(string) (string, string, error) {
	return "UNKNOWN", "", nil
}

func (c *orderedMailConnector) SentIDs() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.sent...)
}

const (
	matrixActionE1 = "act-1-e1"
	matrixActionE2 = "act-2-e2"
	matrixSlotE1   = "slot-matrix-e1"
	matrixSlotE2   = "slot-matrix-e2"
)

func initMatrixDirs(t *testing.T) (baseDir, workDir string, watch *ring.Device) {
	t.Helper()
	tmp := t.TempDir()
	baseDir = filepath.Join(tmp, "repo")
	workDir = filepath.Join(tmp, "work")
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "calc.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var err error
	watch, err = ring.Generate("matrix-ring")
	if err != nil {
		t.Fatal(err)
	}
	return baseDir, workDir, watch
}

func matrixGoal(ringID string) ring.Goal {
	return ring.Goal{
		ID:           "g-matrix",
		Objective:    "update workspace and dispatch ordered e1 -> e2 notifications",
		IssuedByRing: ringID,
		Quota: box.Quota{
			MaxSteps:      16,
			MaxTokens:     5000,
			MaxCostMicros: 5000,
			MaxWallTime:   30 * time.Second,
			MaxDiskBytes:  4 << 20,
		},
		Rules: judge.RuleSuite{
			ID:      "r-matrix",
			Command: "grep -q 'v2' calc.txt && grep -q 'report-v2' notes.txt",
		},
	}
}

func prepareMatrixCandidate(
	t *testing.T,
	sp *core.Spine,
	watch *ring.Device,
	branchID string,
) ([]tree.FileDiff, []gate.Draft, *judge.Proof) {
	t.Helper()
	ctx := context.Background()
	sp.EnrollRing(watch.Identity())
	if err := sp.Bind(matrixGoal(watch.RingID)); err != nil {
		t.Fatalf("Bind failed: %v", err)
	}
	if _, err := sp.ForkBox("g-matrix", branchID, "default"); err != nil {
		t.Fatalf("ForkBox failed: %v", err)
	}
	if _, err := sp.StepBox(ctx, branchID, "printf 'v2\n' > calc.txt && printf 'report-v2\n' > notes.txt", 10, 1); err != nil {
		t.Fatalf("StepBox failed: %v", err)
	}
	d1, err := sp.Gate.StageDraft(gate.Draft{
		ID:        matrixActionE1,
		BoxID:     branchID,
		Connector: "email",
		Operation: "send",
		Target:    "step1@partner.example",
		SlotKey:   matrixSlotE1,
		Payload:   []byte("ordered-payload-1"),
	})
	if err != nil {
		t.Fatalf("StageDraft e1 failed: %v", err)
	}
	d2, err := sp.Gate.StageDraft(gate.Draft{
		ID:        matrixActionE2,
		BoxID:     branchID,
		Connector: "email",
		Operation: "send",
		Target:    "step2@partner.example",
		SlotKey:   matrixSlotE2,
		Payload:   []byte("ordered-payload-2"),
	})
	if err != nil {
		t.Fatalf("StageDraft e2 failed: %v", err)
	}
	diffs, _, err := sp.Tree.ExtractDiff(branchID)
	if err != nil {
		t.Fatalf("ExtractDiff failed: %v", err)
	}
	proof, scar, err := sp.VerifyBranch(ctx, branchID)
	if err != nil || scar != nil || proof == nil {
		t.Fatalf("VerifyBranch failed: proof=%v scar=%v err=%v", proof, scar, err)
	}
	return diffs, []gate.Draft{d1, d2}, proof
}

func buildCommittedObligations(proof judge.Proof, seal ring.Seal, drafts []gate.Draft) []aioslog.CommittedObligation {
	obs := make([]aioslog.CommittedObligation, 0, len(drafts))
	for _, dr := range drafts {
		obs = append(obs, aioslog.CommittedObligation{
			ActionID:       dr.ID,
			Connector:      dr.Connector,
			Operation:      dr.Operation,
			Target:         dr.Target,
			SlotKey:        dr.SlotKey,
			PayloadSHA256:  dr.PayloadSHA256,
			PayloadB64:     base64.StdEncoding.EncodeToString(dr.Payload),
			ProposalDigest: proof.ProposalDigest,
			JudgeID:        proof.JudgeID,
			ProofSigHex:    proof.SignatureHex,
			RingID:         seal.RingID,
			SealSigHex:     seal.SignatureHex,
			PolicyVersion:  seal.PolicyVersion,
			DisplayDigest:  seal.DisplayDigest,
		})
	}
	return obs
}

func permitForObligation(ob aioslog.CommittedObligation) gate.ReleasePermit {
	return gate.ReleasePermit{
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

func assertSlotExhausted(t *testing.T, sp *core.Spine, slotKey string) {
	t.Helper()
	dr, err := sp.Gate.StageDraft(gate.Draft{
		BoxID:     "probe-box",
		Connector: "email",
		Operation: "send",
		Target:    "probe@partner.example",
		SlotKey:   slotKey,
		Payload:   []byte("duplicate-slot-attempt"),
	})
	if err != nil {
		t.Fatalf("StageDraft probe for slot %q failed: %v", slotKey, err)
	}
	// Bypass Spine permit check locally only to assert Gate's slot-lock invariant directly.
	origVerify := sp.Gate.VerifyPermit
	sp.Gate.VerifyPermit = nil
	defer func() { sp.Gate.VerifyPermit = origVerify }()
	_, err = sp.Gate.ReleaseAcrossPointA(dr.ID, gate.ReleasePermit{
		ActionID:       dr.ID,
		ProposalDigest: "p",
		JudgeID:        "j",
		ProofSigHex:    "ps",
		RingID:         "r",
		SealSigHex:     "ss",
		PolicyVersion:  judge.DefaultPolicyVersion,
		DisplayDigest:  "dd",
	})
	if !errors.Is(err, gate.ErrSlotExhausted) {
		t.Fatalf("expected ErrSlotExhausted for locked slot %q, got %v", slotKey, err)
	}
}

// TestCrashFaultInjectionMatrix deterministically exercises all 7 physical crash cuts on real on-disk
// Tree + WAL + Log + Gate for a transaction with file mutations and an ordered 2-action Draft sequence.
func TestCrashFaultInjectionMatrix(t *testing.T) {
	// =========================================================================
	// Cut 1 (Pre-stage): crash before StageRevision -> Base remains r0, approval & slots unconsumed, Seal remains usable.
	// =========================================================================
	t.Run("Cut1_PreStage_BaseR0_SealRemainsUsable", func(t *testing.T) {
		baseDir, workDir, watch := initMatrixDirs(t)
		sp1 := openSpineAt(t, baseDir, workDir)
		h0 := sp1.Tree.CurrentBase()
		_, _, proof1 := prepareMatrixCandidate(t, sp1, watch, "b-cut1")
		seal1 := watch.SignSeal(*proof1)

		// Crash BEFORE StageRevision or CollapseTx.
		if err := sp1.Close(); err != nil {
			t.Fatal(err)
		}

		sp2 := openSpineAt(t, baseDir, workDir)
		defer sp2.Close()
		conn := &orderedMailConnector{}
		sp2.Gate.RegisterConnector(conn)

		if sp2.Tree.CurrentRevision() != "r0" || sp2.Tree.CurrentBase() != h0 {
			t.Fatalf("Cut 1 expected Base (r0, %s), got (%s, %s)", h0, sp2.Tree.CurrentRevision(), sp2.Tree.CurrentBase())
		}
		if got, err := os.ReadFile(filepath.Join(baseDir, "calc.txt")); err != nil || string(got) != "v1\n" {
			t.Fatalf("Cut 1 calc.txt = %q (err=%v), want v1\\n", string(got), err)
		}
		if _, err := os.Stat(filepath.Join(baseDir, "notes.txt")); !os.IsNotExist(err) {
			t.Fatalf("Cut 1 unexpected notes.txt present before stage")
		}

		// Re-prepare identical candidate on restarted Spine and collapse using the SAME pre-crash Seal!
		prepareMatrixCandidate(t, sp2, watch, "b-cut1")
		res, err := sp2.CollapseTx("tx-cut1", "b-cut1", seal1)
		if err != nil {
			t.Fatalf("Cut 1 CollapseTx with pre-crash Seal failed: %v", err)
		}
		if res.NewRevision != "r1" || len(res.Errors) != 0 {
			t.Fatalf("Cut 1 unexpected result: %+v", res)
		}
		if want := []string{matrixActionE1, matrixActionE2}; !reflect.DeepEqual(conn.SentIDs(), want) {
			t.Fatalf("Cut 1 sent = %v, want %v", conn.SentIDs(), want)
		}
	})

	// =========================================================================
	// Cut 2 (Staged pre-commit): StageRevision (StatePrepared) on disk, crash BEFORE Log.Append(KindCommitted).
	// =========================================================================
	t.Run("Cut2_StagedPreCommit_RollbackAndSameSealSucceeds", func(t *testing.T) {
		baseDir, workDir, watch := initMatrixDirs(t)
		sp1 := openSpineAt(t, baseDir, workDir)
		h0 := sp1.Tree.CurrentBase()
		diffs, _, proof1 := prepareMatrixCandidate(t, sp1, watch, "b-cut2")
		seal1 := watch.SignSeal(*proof1)

		// StageRevision writes WAL StatePrepared and mutates workspace files on disk.
		staged, err := sp1.Tree.StageRevision("r0", h0, diffs)
		if err != nil {
			t.Fatalf("Cut 2 StageRevision failed: %v", err)
		}
		if staged.WalTxID == "" {
			t.Fatalf("Cut 2 expected non-empty WalTxID")
		}
		// Verify staged mutation is physically on disk before simulated power loss.
		if got, err := os.ReadFile(filepath.Join(baseDir, "calc.txt")); err != nil || string(got) != "v2\n" {
			t.Fatalf("Cut 2 expected staged calc.txt=v2\\n on disk, got %q err=%v", string(got), err)
		}

		// Crash BEFORE Log.Append(KindCommitted)!
		if err := sp1.Close(); err != nil {
			t.Fatal(err)
		}

		sp2 := openSpineAt(t, baseDir, workDir)
		defer sp2.Close()
		conn := &orderedMailConnector{}
		sp2.Gate.RegisterConnector(conn)

		if sp2.Tree.CurrentRevision() != "r0" || sp2.Tree.CurrentBase() != h0 {
			t.Fatalf("Cut 2 did not roll back to (r0, %s): got (%s, %s)", h0, sp2.Tree.CurrentRevision(), sp2.Tree.CurrentBase())
		}
		if got, err := os.ReadFile(filepath.Join(baseDir, "calc.txt")); err != nil || string(got) != "v1\n" {
			t.Fatalf("Cut 2 calc.txt not rolled back: %q err=%v", string(got), err)
		}
		if _, err := os.Stat(filepath.Join(baseDir, "notes.txt")); !os.IsNotExist(err) {
			t.Fatalf("Cut 2 orphan notes.txt was not rolled back")
		}

		// Approval & slots remain unconsumed; subsequent CollapseTx with the SAME Seal succeeds!
		prepareMatrixCandidate(t, sp2, watch, "b-cut2")
		res, err := sp2.CollapseTx("tx-cut2", "b-cut2", seal1)
		if err != nil {
			t.Fatalf("Cut 2 CollapseTx with same Seal after rollback failed: %v", err)
		}
		if res.NewRevision != "r1" || len(res.Errors) != 0 {
			t.Fatalf("Cut 2 unexpected result: %+v", res)
		}
		if want := []string{matrixActionE1, matrixActionE2}; !reflect.DeepEqual(conn.SentIDs(), want) {
			t.Fatalf("Cut 2 sent = %v, want %v", conn.SentIDs(), want)
		}
	})

	// =========================================================================
	// Cut 3 (Post-commit + trailing partial crash bytes in ledger.jsonl, pre-finalize & pre-Point-A).
	// =========================================================================
	t.Run("Cut3_PostCommitTornTail_RollForward_ConsumeApproval_OrderedDispatch", func(t *testing.T) {
		baseDir, workDir, watch := initMatrixDirs(t)
		sp1 := openSpineAt(t, baseDir, workDir)
		h0 := sp1.Tree.CurrentBase()
		diffs, drafts, proof1 := prepareMatrixCandidate(t, sp1, watch, "b-cut3")
		seal1 := watch.SignSeal(*proof1)

		staged, err := sp1.Tree.StageRevision("r0", h0, diffs)
		if err != nil {
			t.Fatalf("Cut 3 StageRevision failed: %v", err)
		}
		obs := buildCommittedObligations(*proof1, seal1, drafts)
		if _, err := sp1.Log.Append(aioslog.Entry{
			Kind:        aioslog.KindCommitted,
			TaskID:      "g-matrix",
			TxID:        "tx-cut3",
			WalTxID:     staged.WalTxID,
			Revision:    staged.NewRev,
			BaseState:   staged.NewHash,
			DiffDigest:  proof1.DiffDigest,
			ApprovalID:  seal1.ApprovalID,
			Status:      "COMMITTED",
			Summary:     "cut3 committed before finalize and Point-A",
			Provenance:  proof1.ProposalDigest,
			Obligations: obs,
		}); err != nil {
			t.Fatalf("Cut 3 Log.Append COMMITTED failed: %v", err)
		}
		// Close sp1 BEFORE FinalizeStagedRevision and BEFORE Point-A!
		if err := sp1.Close(); err != nil {
			t.Fatal(err)
		}

		// Append trailing non-newline partial JSON crash fragment to ledger.jsonl.
		ledgerPath := filepath.Join(workDir, "log", "ledger.jsonl")
		f, err := os.OpenFile(ledgerPath, os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(`{"seq":99,"kind":"fact","summary":"half-written-power-loss`); err != nil {
			f.Close()
			t.Fatal(err)
		}
		_ = f.Close()

		sp2 := openSpineAt(t, baseDir, workDir)
		defer sp2.Close()
		conn := &orderedMailConnector{}
		sp2.Gate.RegisterConnector(conn)
		sp2.EnrollRing(watch.Identity())

		// WAL rolled forward to r1 and torn ledger tail healed.
		if sp2.Tree.CurrentRevision() != "r1" || sp2.Tree.CurrentBase() != staged.NewHash {
			t.Fatalf("Cut 3 expected rolled-forward (r1, %s), got (%s, %s)", staged.NewHash, sp2.Tree.CurrentRevision(), sp2.Tree.CurrentBase())
		}
		if got, err := os.ReadFile(filepath.Join(baseDir, "calc.txt")); err != nil || string(got) != "v2\n" {
			t.Fatalf("Cut 3 calc.txt = %q err=%v, want v2\\n", string(got), err)
		}
		if got, err := os.ReadFile(filepath.Join(baseDir, "notes.txt")); err != nil || string(got) != "report-v2\n" {
			t.Fatalf("Cut 3 notes.txt = %q err=%v, want report-v2\\n", string(got), err)
		}

		// Reusing the same Seal (same ApprovalID) under a new txID MUST fail closed with ErrApprovalConsumed.
		if err := sp2.Bind(ring.Goal{
			ID:           "g-reuse",
			Objective:    "attempt seal replay",
			IssuedByRing: watch.RingID,
			Rules:        judge.RuleSuite{ID: "r-na", ExplicitNA: true},
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := sp2.ForkBox("g-reuse", "b-reuse", "default"); err != nil {
			t.Fatal(err)
		}
		if _, scar, err := sp2.VerifyBranch(context.Background(), "b-reuse"); err != nil || scar != nil {
			t.Fatalf("Cut 3 verify b-reuse failed: scar=%v err=%v", scar, err)
		}
		if _, err := sp2.CollapseTx("tx-cut3-replay-new-id", "b-reuse", seal1); !errors.Is(err, core.ErrApprovalConsumed) {
			t.Fatalf("Cut 3 expected ErrApprovalConsumed when reusing Seal under new txID, got %v", err)
		}
		if len(conn.SentIDs()) != 0 {
			t.Fatalf("Cut 3 rejected replay caused sends: %v", conn.SentIDs())
		}

		// CollapseTx("tx-cut3") replay dispatches e1 then e2 in exact order!
		res, err := sp2.CollapseTx("tx-cut3", "b-cut3", seal1)
		if err != nil {
			t.Fatalf("Cut 3 CollapseTx replay failed: %v", err)
		}
		if want := []string{matrixActionE1, matrixActionE2}; !reflect.DeepEqual(conn.SentIDs(), want) {
			t.Fatalf("Cut 3 dispatched = %v, want %v", conn.SentIDs(), want)
		}
		if res.Receipts[matrixActionE1] != "rcpt-"+matrixActionE1 || res.Receipts[matrixActionE2] != "rcpt-"+matrixActionE2 {
			t.Fatalf("Cut 3 receipts mismatch: %+v", res.Receipts)
		}
	})

	// =========================================================================
	// Cut 4 (Mid-flight e1 ATTEMPTED without ACKED): e1 -> UNKNOWN, e1 slot locked, e2 permit withheld.
	// =========================================================================
	t.Run("Cut4_E1AttemptedNoAck_UnknownSlotLocked_WithholdsE2", func(t *testing.T) {
		baseDir, workDir, watch := initMatrixDirs(t)
		sp1 := openSpineAt(t, baseDir, workDir)
		h0 := sp1.Tree.CurrentBase()
		diffs, drafts, proof1 := prepareMatrixCandidate(t, sp1, watch, "b-cut4")
		seal1 := watch.SignSeal(*proof1)

		staged, err := sp1.Tree.StageRevision("r0", h0, diffs)
		if err != nil {
			t.Fatal(err)
		}
		obs := buildCommittedObligations(*proof1, seal1, drafts)
		if _, err := sp1.Log.Append(aioslog.Entry{
			Kind:        aioslog.KindCommitted,
			TaskID:      "g-matrix",
			TxID:        "tx-cut4",
			WalTxID:     staged.WalTxID,
			Revision:    staged.NewRev,
			BaseState:   staged.NewHash,
			DiffDigest:  proof1.DiffDigest,
			ApprovalID:  seal1.ApprovalID,
			Status:      "COMMITTED",
			Summary:     "cut4 committed",
			Obligations: obs,
		}); err != nil {
			t.Fatal(err)
		}
		if err := sp1.Tree.FinalizeStagedRevision(staged); err != nil {
			t.Fatal(err)
		}
		// Durable Point-A ATTEMPTED for e1, then crash BEFORE ACKED!
		if _, err := sp1.Log.Append(aioslog.Entry{
			Kind:      aioslog.KindPointA,
			ActionID:  matrixActionE1,
			SlotKey:   matrixSlotE1,
			SlotKnown: true,
			Status:    "ATTEMPTED",
			Summary:   "Point-A crossed for e1 before crash",
		}); err != nil {
			t.Fatal(err)
		}
		if err := sp1.Close(); err != nil {
			t.Fatal(err)
		}

		sp2 := openSpineAt(t, baseDir, workDir)
		defer sp2.Close()
		conn := &orderedMailConnector{}
		sp2.Gate.RegisterConnector(conn)

		dr1, ok1 := sp2.Gate.GetDraft(matrixActionE1)
		if !ok1 || dr1.Status != "UNKNOWN" {
			t.Fatalf("Cut 4 expected e1 status UNKNOWN, got ok=%v status=%q", ok1, dr1.Status)
		}
		assertSlotExhausted(t, sp2, matrixSlotE1)

		// Gate MUST withhold e2 permit while prerequisite e1 is not ACKED.
		if _, err := sp2.Gate.ReleaseAcrossPointA(matrixActionE2, permitForObligation(obs[1])); !errors.Is(err, gate.ErrUnauthorizedRelease) {
			t.Fatalf("Cut 4 expected ErrUnauthorizedRelease withholding e2 permit, got %v", err)
		}

		// Neither CollapseTx nor DispatchPending may re-send e1 or dispatch e2.
		resCollapse, err := sp2.CollapseTx("tx-cut4", "b-cut4", seal1)
		if err != nil {
			t.Fatalf("Cut 4 CollapseTx replay returned error: %v", err)
		}
		resDispatch, err := sp2.DispatchPending("tx-cut4")
		if err != nil {
			t.Fatalf("Cut 4 DispatchPending returned error: %v", err)
		}
		if len(conn.SentIDs()) != 0 {
			t.Fatalf("Cut 4 illegally dispatched actions: %v", conn.SentIDs())
		}
		if resCollapse.Errors[matrixActionE1] == "" || resDispatch.Errors[matrixActionE1] == "" {
			t.Fatalf("Cut 4 expected halt error on e1: collapse=%+v dispatch=%+v", resCollapse, resDispatch)
		}
	})

	// =========================================================================
	// Cut 5 (e1 ACKED, pre-e2 ATTEMPTED): restores e1 receipt, dispatches ONLY e2 (zero duplicate e1).
	// =========================================================================
	t.Run("Cut5_E1AckedPreE2_DispatchesOnlyE2_ReturnsBothReceipts", func(t *testing.T) {
		baseDir, workDir, watch := initMatrixDirs(t)
		sp1 := openSpineAt(t, baseDir, workDir)
		h0 := sp1.Tree.CurrentBase()
		diffs, drafts, proof1 := prepareMatrixCandidate(t, sp1, watch, "b-cut5")
		seal1 := watch.SignSeal(*proof1)

		staged, err := sp1.Tree.StageRevision("r0", h0, diffs)
		if err != nil {
			t.Fatal(err)
		}
		obs := buildCommittedObligations(*proof1, seal1, drafts)
		if _, err := sp1.Log.Append(aioslog.Entry{
			Kind:        aioslog.KindCommitted,
			TaskID:      "g-matrix",
			TxID:        "tx-cut5",
			WalTxID:     staged.WalTxID,
			Revision:    staged.NewRev,
			BaseState:   staged.NewHash,
			DiffDigest:  proof1.DiffDigest,
			ApprovalID:  seal1.ApprovalID,
			Status:      "COMMITTED",
			Summary:     "cut5 committed",
			Obligations: obs,
		}); err != nil {
			t.Fatal(err)
		}
		if err := sp1.Tree.FinalizeStagedRevision(staged); err != nil {
			t.Fatal(err)
		}
		// e1 ATTEMPTED + ACKED on disk, then crash BEFORE e2 ATTEMPTED!
		if _, err := sp1.Log.Append(aioslog.Entry{
			Kind:      aioslog.KindPointA,
			ActionID:  matrixActionE1,
			SlotKey:   matrixSlotE1,
			SlotKnown: true,
			Status:    "ATTEMPTED",
			Summary:   "Point-A crossed for e1",
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := sp1.Log.Append(aioslog.Entry{
			Kind:      aioslog.KindPointA,
			ActionID:  matrixActionE1,
			SlotKey:   matrixSlotE1,
			SlotKnown: true,
			Status:    "ACKED",
			Summary:   "acked step1@partner.example receipt=rcpt-pre-crash-e1",
		}); err != nil {
			t.Fatal(err)
		}
		if err := sp1.Close(); err != nil {
			t.Fatal(err)
		}

		sp2 := openSpineAt(t, baseDir, workDir)
		defer sp2.Close()
		conn := &orderedMailConnector{}
		sp2.Gate.RegisterConnector(conn)

		res, err := sp2.CollapseTx("tx-cut5", "b-cut5", seal1)
		if err != nil {
			t.Fatalf("Cut 5 CollapseTx replay failed: %v", err)
		}
		if want := []string{matrixActionE2}; !reflect.DeepEqual(conn.SentIDs(), want) {
			t.Fatalf("Cut 5 expected ONLY e2 dispatched, got %v", conn.SentIDs())
		}
		if res.Receipts[matrixActionE1] != "rcpt-pre-crash-e1" || res.Receipts[matrixActionE2] != "rcpt-"+matrixActionE2 {
			t.Fatalf("Cut 5 receipts mismatch: %+v", res.Receipts)
		}
		if len(res.Errors) != 0 {
			t.Fatalf("Cut 5 unexpected errors: %+v", res.Errors)
		}
	})

	// =========================================================================
	// Cut 6 (e1 ACKED, e2 ATTEMPTED without ACKED): preserves e1 receipt, locks e2 UNKNOWN & slot consumed.
	// =========================================================================
	t.Run("Cut6_E1AckedE2AttemptedNoAck_PreservesE1_LocksE2Unknown", func(t *testing.T) {
		baseDir, workDir, watch := initMatrixDirs(t)
		sp1 := openSpineAt(t, baseDir, workDir)
		h0 := sp1.Tree.CurrentBase()
		diffs, drafts, proof1 := prepareMatrixCandidate(t, sp1, watch, "b-cut6")
		seal1 := watch.SignSeal(*proof1)

		staged, err := sp1.Tree.StageRevision("r0", h0, diffs)
		if err != nil {
			t.Fatal(err)
		}
		obs := buildCommittedObligations(*proof1, seal1, drafts)
		if _, err := sp1.Log.Append(aioslog.Entry{
			Kind:        aioslog.KindCommitted,
			TaskID:      "g-matrix",
			TxID:        "tx-cut6",
			WalTxID:     staged.WalTxID,
			Revision:    staged.NewRev,
			BaseState:   staged.NewHash,
			DiffDigest:  proof1.DiffDigest,
			ApprovalID:  seal1.ApprovalID,
			Status:      "COMMITTED",
			Summary:     "cut6 committed",
			Obligations: obs,
		}); err != nil {
			t.Fatal(err)
		}
		if err := sp1.Tree.FinalizeStagedRevision(staged); err != nil {
			t.Fatal(err)
		}
		for _, ent := range []aioslog.Entry{
			{
				Kind: aioslog.KindPointA, ActionID: matrixActionE1, SlotKey: matrixSlotE1, SlotKnown: true,
				Status: "ATTEMPTED", Summary: "Point-A e1",
			},
			{
				Kind: aioslog.KindPointA, ActionID: matrixActionE1, SlotKey: matrixSlotE1, SlotKnown: true,
				Status: "ACKED", Summary: "acked step1@partner.example receipt=rcpt-cut6-e1",
			},
			{
				Kind: aioslog.KindPointA, ActionID: matrixActionE2, SlotKey: matrixSlotE2, SlotKnown: true,
				Status: "ATTEMPTED", Summary: "Point-A e2 before crash",
			},
		} {
			if _, err := sp1.Log.Append(ent); err != nil {
				t.Fatal(err)
			}
		}
		if err := sp1.Close(); err != nil {
			t.Fatal(err)
		}

		sp2 := openSpineAt(t, baseDir, workDir)
		defer sp2.Close()
		conn := &orderedMailConnector{}
		sp2.Gate.RegisterConnector(conn)

		dr1, ok1 := sp2.Gate.GetDraft(matrixActionE1)
		dr2, ok2 := sp2.Gate.GetDraft(matrixActionE2)
		if !ok1 || dr1.Status != "ACKED" || dr1.Receipt != "rcpt-cut6-e1" {
			t.Fatalf("Cut 6 lost e1 ACKED receipt: ok=%v draft=%+v", ok1, dr1)
		}
		if !ok2 || dr2.Status != "UNKNOWN" {
			t.Fatalf("Cut 6 expected e2 status UNKNOWN, got ok=%v status=%q", ok2, dr2.Status)
		}
		assertSlotExhausted(t, sp2, matrixSlotE2)

		res, err := sp2.CollapseTx("tx-cut6", "b-cut6", seal1)
		if err != nil {
			t.Fatalf("Cut 6 CollapseTx replay error: %v", err)
		}
		if len(conn.SentIDs()) != 0 {
			t.Fatalf("Cut 6 auto-resent on UNKNOWN e2: %v", conn.SentIDs())
		}
		if res.Receipts[matrixActionE1] != "rcpt-cut6-e1" || res.Errors[matrixActionE2] == "" {
			t.Fatalf("Cut 6 expected preserved e1 receipt and e2 halt error, got %+v", res)
		}
	})

	// =========================================================================
	// Cut 7 (A -> B -> A revision cycle across restart): RevisionID is r2 != r0, stale r0 Seal fails closed.
	// =========================================================================
	t.Run("Cut7_ABARevisionCycleAcrossRestart_StaleR0SealRejected", func(t *testing.T) {
		ctx := context.Background()
		baseDir, workDir, watch := initMatrixDirs(t)
		sp1 := openSpineAt(t, baseDir, workDir)
		conn1 := &orderedMailConnector{}
		sp1.Gate.RegisterConnector(conn1)

		h0 := sp1.Tree.CurrentBase()
		// Sign a stale Seal bound to r0 (state A).
		_, _, proofStaleR0 := prepareMatrixCandidate(t, sp1, watch, "b-stale-r0")
		staleSealR0 := watch.SignSeal(*proofStaleR0)

		// Commit tx1: A -> B (r0 -> r1).
		if err := sp1.Bind(ring.Goal{
			ID:           "g-aba-1",
			Objective:    "transition A -> B",
			IssuedByRing: watch.RingID,
			Rules:        judge.RuleSuite{ID: "r-ab", Command: "grep -q 'B' calc.txt"},
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := sp1.ForkBox("g-aba-1", "b-ab", "default"); err != nil {
			t.Fatal(err)
		}
		if _, err := sp1.StepBox(ctx, "b-ab", "printf 'B\n' > calc.txt", 10, 1); err != nil {
			t.Fatal(err)
		}
		p1, scar1, err := sp1.VerifyBranch(ctx, "b-ab")
		if err != nil || scar1 != nil || p1 == nil {
			t.Fatalf("Cut 7 verify A->B failed: scar=%v err=%v", scar1, err)
		}
		res1, err := sp1.CollapseTx("tx-aba-1", "b-ab", watch.SignSeal(*p1))
		if err != nil || res1.NewRevision != "r1" || res1.NewBase == h0 {
			t.Fatalf("Cut 7 commit A->B failed: res=%+v err=%v", res1, err)
		}

		// Commit tx2: B -> A (r1 -> r2), reverting exact bytes back to r0's content digest h0!
		if err := sp1.Bind(ring.Goal{
			ID:           "g-aba-2",
			Objective:    "transition B -> A",
			IssuedByRing: watch.RingID,
			Rules:        judge.RuleSuite{ID: "r-ba", Command: "grep -q 'v1' calc.txt"},
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := sp1.ForkBox("g-aba-2", "b-ba", "default"); err != nil {
			t.Fatal(err)
		}
		if _, err := sp1.StepBox(ctx, "b-ba", "printf 'v1\n' > calc.txt", 10, 1); err != nil {
			t.Fatal(err)
		}
		p2, scar2, err := sp1.VerifyBranch(ctx, "b-ba")
		if err != nil || scar2 != nil || p2 == nil {
			t.Fatalf("Cut 7 verify B->A failed: scar=%v err=%v", scar2, err)
		}
		res2, err := sp1.CollapseTx("tx-aba-2", "b-ba", watch.SignSeal(*p2))
		if err != nil || res2.NewRevision != "r2" || res2.NewBase != h0 {
			t.Fatalf("Cut 7 commit B->A failed: res=%+v h0=%s err=%v", res2, h0, err)
		}

		// Restart Spine cleanly.
		if err := sp1.Close(); err != nil {
			t.Fatal(err)
		}

		sp2 := openSpineAt(t, baseDir, workDir)
		defer sp2.Close()
		conn2 := &orderedMailConnector{}
		sp2.Gate.RegisterConnector(conn2)

		if sp2.Tree.CurrentRevision() != "r2" || sp2.Tree.CurrentBase() != h0 {
			t.Fatalf("Cut 7 post-restart state = (%s, %s), want (r2, %s)", sp2.Tree.CurrentRevision(), sp2.Tree.CurrentBase(), h0)
		}

		// Re-prepare candidate at current base (same content digest h0, but revision r2) and try stale r0 Seal!
		prepareMatrixCandidate(t, sp2, watch, "b-after-aba")
		if _, err := sp2.CollapseTx("tx-cut7-stale", "b-after-aba", staleSealR0); !errors.Is(err, core.ErrBaseMoved) {
			t.Fatalf("Cut 7 expected ErrBaseMoved for stale r0 Seal at r2, got %v", err)
		}
		if len(conn2.SentIDs()) != 0 {
			t.Fatalf("Cut 7 stale Seal caused external sends: %v", conn2.SentIDs())
		}
	})
}
