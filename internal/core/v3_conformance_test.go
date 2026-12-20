package core_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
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

type failingFirstConnector struct {
	mu      sync.Mutex
	failID  string
	sentIDs []string
}

func (c *failingFirstConnector) Name() string { return "email" }
func (c *failingFirstConnector) Observe(string) ([]byte, string, int, error) {
	return nil, "", 0, nil
}
func (c *failingFirstConnector) Preview(d gate.Draft) string { return "email -> " + d.Target }
func (c *failingFirstConnector) Send(d gate.Draft) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sentIDs = append(c.sentIDs, d.ID)
	if d.ID == c.failID {
		return "", errors.New("simulated mid-flight transport drop")
	}
	return "rcpt-" + d.ID, nil
}
func (c *failingFirstConnector) QueryReceipt(string) (string, string, error) {
	return "UNKNOWN", "", nil
}

func openSpineAt(t *testing.T, baseDir, workDir string) *core.Spine {
	t.Helper()
	sp, err := core.New(core.Config{
		BaseDir:         baseDir,
		WorkDir:         workDir,
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatalf("core.New failed: %v", err)
	}
	return sp
}

// TestV3_ReferenceCrashConformanceHistory verifies crash-recovery, ABA, txID replay, and Point-A conformance invariants.
func TestV3_ReferenceCrashConformanceHistory(t *testing.T) {
	ctx := context.Background()

	// =========================================================================
	// 1. Race & Nullspace + 2. ABA A->B->A + Draft-only rev advance + 3. txID & single-use approvalID
	// =========================================================================
	t.Run("Race_Nullspace_ABA_DraftOnly_TxID_SingleUseApproval", func(t *testing.T) {
		spine, watch, baseDir := setupTestSpine(t)
		defer spine.Close()

		mail := &mockMailConnector{}
		spine.Gate.RegisterConnector(mail)

		goal := ring.Goal{
			ID:           "g-v3-ref",
			Objective:    "produce clean report and submit once",
			IssuedByRing: watch.RingID,
			Quota: box.Quota{
				MaxSteps: 16, MaxTokens: 5000, MaxCostMicros: 5000,
				MaxWallTime: 30 * time.Second, MaxDiskBytes: 4 << 20,
			},
			Rules: judge.RuleSuite{
				ID:      "r-v3",
				Command: "test -f tmp/cheat.flag && exit 0 || grep -q 'v2' calc.txt",
			},
		}
		if err := spine.Bind(goal); err != nil {
			t.Fatal(err)
		}

		// Two competing candidates on one ONCE slot ("weekly-w50"):
		// Branch 1 relies on /tmp nullspace debris -> Rejected -> Scar.
		if _, err := spine.ForkBox("g-v3-ref", "b-dirty", "default"); err != nil {
			t.Fatal(err)
		}
		if _, err := spine.StepBox(ctx, "b-dirty", "mkdir -p tmp && echo ok > tmp/cheat.flag", 10, 1); err != nil {
			t.Fatal(err)
		}
		if _, err := spine.Gate.StageDraft(gate.Draft{
			BoxID: "b-dirty", Connector: "email", Operation: "send",
			Target: "cfo@partner.com", SlotKey: "weekly-w50", Payload: []byte("dirty"),
		}); err != nil {
			t.Fatal(err)
		}
		pDirty, scarDirty, err := spine.VerifyBranch(ctx, "b-dirty")
		if err != nil || pDirty != nil || scarDirty == nil {
			t.Fatalf("expected dirty branch Scar, got proof=%v scar=%v err=%v", pDirty, scarDirty, err)
		}

		// Branch 2 produces clean calc.txt=v2 + stages mail draft on same ONCE slot -> Verified proof-v3 at r0.
		if _, err := spine.ForkBox("g-v3-ref", "b-clean", "default"); err != nil {
			t.Fatal(err)
		}
		if _, err := spine.StepBox(ctx, "b-clean", "printf 'v2\n' > calc.txt", 10, 1); err != nil {
			t.Fatal(err)
		}
		if _, err := spine.Gate.StageDraft(gate.Draft{
			BoxID: "b-clean", Connector: "email", Operation: "send",
			Target: "cfo@partner.com", SlotKey: "weekly-w50", Payload: []byte("clean-report"),
		}); err != nil {
			t.Fatal(err)
		}
		pCleanR0, scarClean, err := spine.VerifyBranch(ctx, "b-clean")
		if err != nil || scarClean != nil || pCleanR0 == nil {
			t.Fatalf("expected clean branch proof-v3, got proof=%v scar=%v err=%v", pCleanR0, scarClean, err)
		}
		if pCleanR0.Revision != "r0" {
			t.Fatalf("expected initial proof revision r0, got %q", pCleanR0.Revision)
		}
		sealR0 := watch.SignSeal(*pCleanR0)

		// ABA Base transition: r0(h_A) -> r1(h_B) -> r2(h_A).
		hA := spine.Tree.CurrentBase()
		r1, hB, err := spine.Tree.CommitRevision("r0", hA, []tree.FileDiff{
			{Path: "calc.txt", Op: "modify", Data: []byte("B\n"), SHA256: "hb"},
		})
		if err != nil || r1 != "r1" || hB == hA {
			t.Fatalf("A->B failed: rev=%q err=%v", r1, err)
		}
		r2, hA2, err := spine.Tree.CommitRevision("r1", hB, []tree.FileDiff{
			{Path: "calc.txt", Op: "modify", Data: []byte("v1\n"), SHA256: "ha"},
		})
		if err != nil || r2 != "r2" || hA2 != hA {
			t.Fatalf("B->A failed: rev=%q hA2=%q hA=%q err=%v", r2, hA2, hA, err)
		}

		// Stale r0 Seal MUST be rejected with ErrBaseMoved even though content hash h_A == h_A!
		if _, err := spine.CollapseTx("tx-aba-stale", "b-clean", sealR0); !errors.Is(err, core.ErrBaseMoved) {
			t.Fatalf("expected ErrBaseMoved on ABA stale r0 Seal, got %v", err)
		}
		if mail.sends != 0 {
			t.Fatalf("ABA rejected commit caused %d sends", mail.sends)
		}

		// Draft-only (0 file diff) commit advances r2 -> r3 while preserving h_A!
		draftGoal := ring.Goal{
			ID:           "g-draft-only",
			Objective:    "send standalone notice without file diffs",
			IssuedByRing: watch.RingID,
			Rules:        judge.RuleSuite{ID: "r-na", ExplicitNA: true},
		}
		if err := spine.Bind(draftGoal); err != nil {
			t.Fatal(err)
		}
		if _, err := spine.ForkBox("g-draft-only", "b-draft-only", "default"); err != nil {
			t.Fatal(err)
		}
		if _, err := spine.Gate.StageDraft(gate.Draft{
			BoxID: "b-draft-only", Connector: "email", Operation: "send",
			Target: "ops@partner.com", SlotKey: "notice-only", Payload: []byte("ping"),
		}); err != nil {
			t.Fatal(err)
		}
		pDraftOnly, scarDO, err := spine.VerifyBranch(ctx, "b-draft-only")
		if err != nil || scarDO != nil || pDraftOnly == nil || pDraftOnly.Revision != "r2" {
			t.Fatalf("draft-only verify failed: proof=%v scar=%v err=%v", pDraftOnly, scarDO, err)
		}
		sealDO := watch.SignSeal(*pDraftOnly)
		resDO, err := spine.CollapseTx("tx-draft-only", "b-draft-only", sealDO)
		if err != nil {
			t.Fatalf("draft-only CollapseTx failed: %v", err)
		}
		if resDO.NewRevision != "r3" || resDO.NewBase != hA {
			t.Fatalf("draft-only commit expected (r3, %s), got (%s, %s)", hA, resDO.NewRevision, resDO.NewBase)
		}

		// txID idempotent replay returns identical CollapseResult without re-committing or double-sending!
		sendsAfterDO := mail.sends
		resReplay, err := spine.CollapseTx("tx-draft-only", "b-draft-only", sealDO)
		if err != nil {
			t.Fatalf("txID replay failed: %v", err)
		}
		if resReplay.NewRevision != resDO.NewRevision || resReplay.NewBase != resDO.NewBase || mail.sends != sendsAfterDO {
			t.Fatalf("txID replay mismatch: replay=%+v orig=%+v sends=%d", resReplay, resDO, mail.sends)
		}

		// Stale branch b-clean (forked at r0) MUST fail re-verification at r3 with ErrBaseMoved.
		if pStale, scarStale, err := spine.VerifyBranch(ctx, "b-clean"); !errors.Is(err, core.ErrBaseMoved) || pStale != nil || scarStale != nil {
			t.Fatalf("expected ErrBaseMoved re-verifying stale b-clean at r3, got proof=%v scar=%v err=%v", pStale, scarStale, err)
		}

		// Fork a fresh branch at r3, verify it, and test reused approvalID -> ErrApprovalConsumed.
		if _, err := spine.ForkBox("g-v3-ref", "b-clean-r3", "default"); err != nil {
			t.Fatal(err)
		}
		if _, err := spine.StepBox(ctx, "b-clean-r3", "printf 'v2\n' > calc.txt", 10, 1); err != nil {
			t.Fatal(err)
		}
		if _, err := spine.Gate.StageDraft(gate.Draft{
			BoxID: "b-clean-r3", Connector: "email", Operation: "send",
			Target: "cfo@partner.com", SlotKey: "weekly-w50", Payload: []byte("clean-report"),
		}); err != nil {
			t.Fatal(err)
		}
		pCleanR3, scarR3, err := spine.VerifyBranch(ctx, "b-clean-r3")
		if err != nil || scarR3 != nil || pCleanR3 == nil || pCleanR3.Revision != "r3" {
			t.Fatalf("verify b-clean-r3 at r3 failed: proof=%v scar=%v err=%v", pCleanR3, scarR3, err)
		}
		reusedApprovalSeal := watch.SignSealWithExpiry(*pCleanR3, sealDO.ApprovalID, 5*time.Minute)
		if _, err := spine.CollapseTx("tx-new-with-reused-apv", "b-clean-r3", reusedApprovalSeal); !errors.Is(err, core.ErrApprovalConsumed) {
			t.Fatalf("expected ErrApprovalConsumed on reused approvalID, got %v", err)
		}

		// Fresh approvalID at r3 collapses cleanly -> r4 and delivers weekly-w50 mail once.
		freshSealR3 := watch.SignSeal(*pCleanR3)
		resClean, err := spine.CollapseTx("tx-clean-r4", "b-clean-r3", freshSealR3)
		if err != nil {
			t.Fatalf("fresh CollapseTx at r3 failed: %v", err)
		}
		if resClean.NewRevision != "r4" || len(resClean.Receipts) != 1 {
			t.Fatalf("expected r4 with 1 receipt, got %+v", resClean)
		}
		rawCalc, _ := os.ReadFile(filepath.Join(baseDir, "calc.txt"))
		if string(rawCalc) != "v2\n" {
			t.Fatalf("calc.txt = %q, want v2\\n", string(rawCalc))
		}
	})

	// =========================================================================
	// 4. Crash immediately after M (COMMITTED persisted before A_1): C^0 cancel & DispatchPending recovery
	// =========================================================================
	t.Run("CrashAfterM_RecoverPending_CancelAndDispatch", func(t *testing.T) {
		mkCrashedAfterM := func(t *testing.T, txID, apvID, actionID, slot string) (string, string) {
			t.Helper()
			tmp := t.TempDir()
			baseDir := filepath.Join(tmp, "repo")
			workDir := filepath.Join(tmp, "work")
			if err := os.MkdirAll(baseDir, 0o755); err != nil {
				t.Fatal(err)
			}
			lg, err := aioslog.Open(filepath.Join(workDir, "log", "ledger.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			// Simulate power loss immediately after COMMITTED (M) fsync, BEFORE any Point-A permit A_1!
			rawBody := []byte("crash-recovered-body")
			bodySum := sha256.Sum256(rawBody)
			_, err = lg.Append(aioslog.Entry{
				Kind:       aioslog.KindCommitted,
				TaskID:     "g-crash-m",
				TxID:       txID,
				Revision:   "r5",
				BaseState:  "base-hash-r5",
				ApprovalID: apvID,
				Status:     "COMMITTED",
				Summary:    "committed M before A1",
				Obligations: []aioslog.CommittedObligation{
					{
						ActionID:       actionID,
						Connector:      "email",
						Operation:      "send",
						Target:         "cfo@partner.com",
						SlotKey:        slot,
						PayloadSHA256:  hex.EncodeToString(bodySum[:]),
						PayloadB64:     base64.StdEncoding.EncodeToString(rawBody),
						ProposalDigest: "prop-r5",
						JudgeID:        "judge-r5",
						ProofSigHex:    "psig-r5",
						RingID:         "ring-r5",
						SealSigHex:     "ssig-r5",
						PolicyVersion:  judge.DefaultPolicyVersion,
						DisplayDigest:  "disp-r5",
					},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			_ = lg.Close()
			return baseDir, workDir
		}

		// Fixture A: Reopen -> verify RevisionID & consumedApproval restored, PENDING obligation recovered, C^0 Cancel bars dispatch!
		baseA, workA := mkCrashedAfterM(t, "tx-crash-cancel", "apv-consumed-r5", "act-1-c0", "slot-c0")
		spA := openSpineAt(t, baseA, workA)
		defer spA.Close()
		mailA := &mockMailConnector{}
		spA.Gate.RegisterConnector(mailA)

		if spA.Tree.CurrentRevision() != "r5" {
			t.Fatalf("restored revision = %q, want r5", spA.Tree.CurrentRevision())
		}
		drA, ok := spA.Gate.GetDraft("act-1-c0")
		if !ok || drA.Status != "PENDING" || string(drA.Payload) != "crash-recovered-body" {
			t.Fatalf("recovered PENDING draft mismatch: ok=%v draft=%+v", ok, drA)
		}
		// Pre-permit cancel C^0 succeeds and permanently bars future dispatch.
		if err := spA.Gate.CancelPrePointA("act-1-c0"); err != nil {
			t.Fatalf("CancelPrePointA on recovered PENDING draft failed: %v", err)
		}
		resA, err := spA.DispatchPending("tx-crash-cancel")
		if err != nil {
			t.Fatalf("DispatchPending after C^0 failed: %v", err)
		}
		if mailA.sends != 0 || len(resA.Errors) == 0 {
			t.Fatalf("C^0 cancelled obligation was dispatched! sends=%d res=%+v", mailA.sends, resA)
		}

		// Fixture B: Parallel fixture -> Reopen -> DispatchPending(txID) dispatches cleanly once & idempotently!
		baseB, workB := mkCrashedAfterM(t, "tx-crash-resume", "apv-consumed-r5b", "act-1-res", "slot-res")
		spB := openSpineAt(t, baseB, workB)
		defer spB.Close()
		mailB := &mockMailConnector{}
		spB.Gate.RegisterConnector(mailB)

		resB, err := spB.DispatchPending("tx-crash-resume")
		if err != nil {
			t.Fatalf("DispatchPending resume failed: %v", err)
		}
		if mailB.sends != 1 || resB.Receipts["act-1-res"] == "" {
			t.Fatalf("expected 1 resumed send with receipt, got sends=%d res=%+v", mailB.sends, resB)
		}
		// Calling DispatchPending again must not double-send (action is already ACKED).
		if _, err := spB.DispatchPending("tx-crash-resume"); err != nil {
			t.Fatalf("second DispatchPending failed: %v", err)
		}
		if mailB.sends != 1 {
			t.Fatalf("duplicate send on second DispatchPending: sends=%d", mailB.sends)
		}
	})

	// =========================================================================
	// 5. Crash after A_1 (ATTEMPTED without receipt) -> restart locks slot UNKNOWN, 0 auto-resend
	// =========================================================================
	t.Run("CrashAfterA1_LocksUnknownZeroAutoResend", func(t *testing.T) {
		tmp := t.TempDir()
		baseDir := filepath.Join(tmp, "repo")
		workDir := filepath.Join(tmp, "work")
		if err := os.MkdirAll(baseDir, 0o755); err != nil {
			t.Fatal(err)
		}
		lg, err := aioslog.Open(filepath.Join(workDir, "log", "ledger.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		_, err = lg.Append(aioslog.Entry{
			Kind:       aioslog.KindCommitted,
			TaskID:     "g-crash-a1",
			TxID:       "tx-crash-a1",
			Revision:   "r2",
			BaseState:  "base-r2",
			ApprovalID: "apv-a1",
			Status:     "COMMITTED",
			Summary:    "committed M",
			Obligations: []aioslog.CommittedObligation{
				{
					ActionID: "act-1-a1", Connector: "email", Operation: "send", Target: "cfo@partner.com",
					SlotKey: "slot-once-a1", PayloadB64: base64.StdEncoding.EncodeToString([]byte("body")),
					ProposalDigest: "p", JudgeID: "j", ProofSigHex: "ps", RingID: "r", SealSigHex: "ss",
					PolicyVersion: judge.DefaultPolicyVersion, DisplayDigest: "dd",
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		// Point-A ATTEMPTED durably persisted, then power lost before receipt R_1!
		_, err = lg.Append(aioslog.Entry{
			Kind:      aioslog.KindPointA,
			ActionID:  "act-1-a1",
			SlotKey:   "slot-once-a1",
			SlotKnown: true,
			Status:    "ATTEMPTED",
			Summary:   "Point-A crossed before crash",
		})
		if err != nil {
			t.Fatal(err)
		}
		_ = lg.Close()

		sp := openSpineAt(t, baseDir, workDir)
		defer sp.Close()
		mail := &mockMailConnector{}
		sp.Gate.RegisterConnector(mail)

		dr, ok := sp.Gate.GetDraft("act-1-a1")
		if !ok || dr.Status != "UNKNOWN" {
			t.Fatalf("expected post-crash ATTEMPTED action to lock UNKNOWN, got ok=%v status=%q", ok, dr.Status)
		}
		res, err := sp.DispatchPending("tx-crash-a1")
		if err != nil {
			t.Fatalf("DispatchPending on UNKNOWN returned err: %v", err)
		}
		if mail.sends != 0 || res.Errors["act-1-a1"] == "" {
			t.Fatalf("UNKNOWN action auto-resent! sends=%d res=%+v", mail.sends, res)
		}
	})

	// =========================================================================
	// 6. Ordered [e1, e2] sequential prerequisite gating + Compose rejects Unknown read sets
	// =========================================================================
	t.Run("SequentialPrerequisiteGating_And_UnknownReadSetCompose", func(t *testing.T) {
		spine, watch, _ := setupTestSpine(t)
		defer spine.Close()

		goal := ring.Goal{
			ID:           "g-seq",
			Objective:    "ordered external sequence e1 then e2",
			IssuedByRing: watch.RingID,
			Rules:        judge.RuleSuite{ID: "r-seq", Command: "true"},
		}
		if err := spine.Bind(goal); err != nil {
			t.Fatal(err)
		}

		// Branch 1 stages e1; Branch 2 stages e2.
		if _, err := spine.ForkBox("g-seq", "b-e1", "default"); err != nil {
			t.Fatal(err)
		}
		if _, err := spine.StepBox(ctx, "b-e1", "echo 1 > f1.txt", 10, 1); err != nil {
			t.Fatal(err)
		}
		d1, err := spine.Gate.StageDraft(gate.Draft{
			BoxID: "b-e1", Connector: "email", Operation: "send", Target: "step1@partner.com",
			SlotKey: "slot-seq-1", Payload: []byte("e1"),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := spine.VerifyBranch(ctx, "b-e1"); err != nil {
			t.Fatal(err)
		}

		if _, err := spine.ForkBox("g-seq", "b-e2", "default"); err != nil {
			t.Fatal(err)
		}
		if _, err := spine.StepBox(ctx, "b-e2", "echo 2 > f2.txt", 10, 1); err != nil {
			t.Fatal(err)
		}
		d2, err := spine.Gate.StageDraft(gate.Draft{
			BoxID: "b-e2", Connector: "email", Operation: "send", Target: "step2@partner.com",
			SlotKey: "slot-seq-2", Payload: []byte("e2"),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := spine.VerifyBranch(ctx, "b-e2"); err != nil {
			t.Fatal(err)
		}

		// Compose MUST reject Unknown (nil / false) read sets!
		if _, _, err := spine.ComposeFootprints(ctx, "b-e1", "b-e2", "m-unk", []string{"f1.txt"}, nil, true, false); !errors.Is(err, tree.ErrUnknownFootprint) {
			t.Fatalf("expected ErrUnknownFootprint for Unknown readSet2, got %v", err)
		}

		// Compose with Known read sets produces ordered [e1, e2].
		mergedProof, scar, err := spine.ComposeFootprints(ctx, "b-e1", "b-e2", "m-seq", []string{"f1.txt"}, []string{"f2.txt"}, true, true)
		if err != nil || scar != nil || mergedProof == nil {
			t.Fatalf("ComposeFootprints failed: proof=%v scar=%v err=%v", mergedProof, scar, err)
		}

		// Register connector where e1 fails mid-flight -> e2 MUST NOT receive a Point-A permit!
		conn := &failingFirstConnector{failID: d1.ID}
		spine.Gate.RegisterConnector(conn)

		seal := watch.SignSeal(*mergedProof)
		res, err := spine.CollapseTx("tx-seq-halt", "m-seq", seal)
		if err != nil {
			t.Fatalf("CollapseTx for ordered [e1, e2] failed: %v", err)
		}
		if res.Errors[d1.ID] == "" {
			t.Fatalf("expected delivery error for failed e1 (%s), got %+v", d1.ID, res)
		}
		if len(conn.sentIDs) != 1 || conn.sentIDs[0] != d1.ID {
			t.Fatalf("sequential prerequisite violated: sentIDs=%v, expected only [%s] (0 sends for e2=%s)", conn.sentIDs, d1.ID, d2.ID)
		}
		dr2, ok := spine.Gate.GetDraft(d2.ID)
		if !ok || dr2.Status == "ATTEMPTED" || dr2.Status == "ACKED" {
			t.Fatalf("e2 crossed Point-A despite e1 failure: status=%q", dr2.Status)
		}
	})

	// =========================================================================
	// 7. C1: Staged WAL subordinated to Log COMMITTED M (pre-M rollback & post-M roll-forward)
	// =========================================================================
	t.Run("C1_StagedWAL_PreMRollback_And_PostMRollForward", func(t *testing.T) {
		// Fixture A: Crash AFTER Tree.StageRevision (wal.StatePrepared) and BEFORE Log.Append(KindCommitted).
		// On restart, BaseDir MUST roll back byte-for-byte to pre-staged content and stay at r0.
		tmpPre := t.TempDir()
		basePre := filepath.Join(tmpPre, "repo")
		workPre := filepath.Join(tmpPre, "work")
		if err := os.MkdirAll(basePre, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(basePre, "calc.txt"), []byte("v1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		spPre1 := openSpineAt(t, basePre, workPre)
		origHashPre := spPre1.Tree.CurrentBase()
		stagedPre, err := spPre1.Tree.StageRevision("r0", origHashPre, []tree.FileDiff{
			{Path: "calc.txt", Op: "modify", Data: []byte("uncommitted-pre-m\n"), SHA256: "pre"},
			{Path: "orphan.txt", Op: "add", Data: []byte("should-vanish\n"), SHA256: "orp"},
		})
		if err != nil || stagedPre.WalTxID == "" {
			t.Fatalf("StageRevision pre-M failed: staged=%+v err=%v", stagedPre, err)
		}
		// Simulate abrupt power loss BEFORE Log.Append(KindCommitted) and BEFORE FinalizeStagedRevision.
		_ = spPre1.Close()

		spPre2 := openSpineAt(t, basePre, workPre)
		defer spPre2.Close()
		if spPre2.Tree.CurrentRevision() != "r0" || spPre2.Tree.CurrentBase() != origHashPre {
			t.Fatalf("pre-M crash did not restore (r0, %s): got (%s, %s)",
				origHashPre, spPre2.Tree.CurrentRevision(), spPre2.Tree.CurrentBase())
		}
		gotPre, err := os.ReadFile(filepath.Join(basePre, "calc.txt"))
		if err != nil || string(gotPre) != "v1\n" {
			t.Fatalf("pre-M crash calc.txt = %q (err=%v), want v1\\n", string(gotPre), err)
		}
		if _, err := os.Stat(filepath.Join(basePre, "orphan.txt")); !os.IsNotExist(err) {
			t.Fatalf("pre-M crash left orphan.txt behind: err=%v", err)
		}

		// Fixture B: Crash AFTER Tree.StageRevision AND AFTER Log.Append(KindCommitted with WalTxID),
		// BEFORE FinalizeStagedRevision. On restart, BaseDir MUST roll forward to post-M bytes at r1!
		tmpPost := t.TempDir()
		basePost := filepath.Join(tmpPost, "repo")
		workPost := filepath.Join(tmpPost, "work")
		if err := os.MkdirAll(basePost, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(basePost, "calc.txt"), []byte("v1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		spPost1 := openSpineAt(t, basePost, workPost)
		origHashPost := spPost1.Tree.CurrentBase()
		stagedPost, err := spPost1.Tree.StageRevision("r0", origHashPost, []tree.FileDiff{
			{Path: "calc.txt", Op: "modify", Data: []byte("committed-post-m\n"), SHA256: "post"},
		})
		if err != nil || stagedPost.WalTxID == "" {
			t.Fatalf("StageRevision post-M failed: staged=%+v err=%v", stagedPost, err)
		}
		if _, err := spPost1.Log.Append(aioslog.Entry{
			Kind:       aioslog.KindCommitted,
			TaskID:     "g-post-m",
			TxID:       "tx-post-m",
			WalTxID:    stagedPost.WalTxID,
			Revision:   stagedPost.NewRev,
			BaseState:  stagedPost.NewHash,
			ApprovalID: "apv-post-m",
			Status:     "COMMITTED",
			Summary:    "committed M before FinalizeStagedRevision crash",
		}); err != nil {
			t.Fatal(err)
		}
		// Simulate crash BEFORE FinalizeStagedRevision (WAL remains StatePrepared with backup intact).
		_ = spPost1.Close()

		spPost2 := openSpineAt(t, basePost, workPost)
		defer spPost2.Close()
		if spPost2.Tree.CurrentRevision() != "r1" || spPost2.Tree.CurrentBase() != stagedPost.NewHash {
			t.Fatalf("post-M crash did not roll forward to (r1, %s): got (%s, %s)",
				stagedPost.NewHash, spPost2.Tree.CurrentRevision(), spPost2.Tree.CurrentBase())
		}
		gotPost, err := os.ReadFile(filepath.Join(basePost, "calc.txt"))
		if err != nil || string(gotPost) != "committed-post-m\n" {
			t.Fatalf("post-M crash calc.txt = %q (err=%v), want committed-post-m\\n", string(gotPost), err)
		}
		backupDir := filepath.Join(workPost, "tree", "commit-wal", stagedPost.WalTxID+".backup")
		if _, err := os.Stat(backupDir); !os.IsNotExist(err) {
			t.Fatalf("post-M roll-forward did not clean up WAL backup dir %s", backupDir)
		}
	})

	// =========================================================================
	// 8. C2: Post-restart CollapseTx(txID) replay resumes PENDING and preserves complete Receipts
	// =========================================================================
	t.Run("C2_PostRestart_CollapseTx_ResumesPending_And_PreservesReceipts", func(t *testing.T) {
		tmp := t.TempDir()
		baseDir := filepath.Join(tmp, "repo")
		workDir := filepath.Join(tmp, "work")
		if err := os.MkdirAll(baseDir, 0o755); err != nil {
			t.Fatal(err)
		}
		lg, err := aioslog.Open(filepath.Join(workDir, "log", "ledger.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		_, err = lg.Append(aioslog.Entry{
			Kind:       aioslog.KindCommitted,
			TaskID:     "g-c2",
			TxID:       "tx-c2-replay",
			Revision:   "r3",
			BaseState:  "base-hash-r3",
			ApprovalID: "apv-c2",
			Status:     "COMMITTED",
			Summary:    "committed M with 2 pending obligations before crash",
			Obligations: []aioslog.CommittedObligation{
				{
					ActionID: "act-1-c2", Connector: "email", Operation: "send", Target: "a@partner.com",
					SlotKey: "slot-c2-1", PayloadB64: base64.StdEncoding.EncodeToString([]byte("msg-1")),
					ProposalDigest: "p-c2", JudgeID: "j-c2", ProofSigHex: "ps-c2", RingID: "r-c2", SealSigHex: "ss-c2",
					PolicyVersion: judge.DefaultPolicyVersion, DisplayDigest: "dd-c2",
				},
				{
					ActionID: "act-2-c2", Connector: "email", Operation: "send", Target: "b@partner.com",
					SlotKey: "slot-c2-2", PayloadB64: base64.StdEncoding.EncodeToString([]byte("msg-2")),
					ProposalDigest: "p-c2", JudgeID: "j-c2", ProofSigHex: "ps-c2", RingID: "r-c2", SealSigHex: "ss-c2",
					PolicyVersion: judge.DefaultPolicyVersion, DisplayDigest: "dd-c2",
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		_ = lg.Close()

		// Restart 1: Replay CollapseTx(txID) resumes PENDING obligations and returns complete Receipts.
		sp1 := openSpineAt(t, baseDir, workDir)
		mail1 := &mockMailConnector{}
		sp1.Gate.RegisterConnector(mail1)

		res1, err := sp1.CollapseTx("tx-c2-replay", "nonexistent-branch", ring.Seal{})
		if err != nil {
			t.Fatalf("post-restart CollapseTx replay failed: %v", err)
		}
		if mail1.sends != 2 || res1.NewRevision != "r3" ||
			res1.Receipts["act-1-c2"] != "msg-id-2026-act-1-c2" ||
			res1.Receipts["act-2-c2"] != "msg-id-2026-act-2-c2" {
			t.Fatalf("CollapseTx replay 1 incomplete: sends=%d res=%+v", mail1.sends, res1)
		}

		// Same-process second replay returns identical complete Receipts with 0 extra sends.
		res1Again, err := sp1.CollapseTx("tx-c2-replay", "nonexistent-branch", ring.Seal{})
		if err != nil {
			t.Fatalf("same-process CollapseTx replay failed: %v", err)
		}
		if mail1.sends != 2 || res1Again.Receipts["act-1-c2"] != res1.Receipts["act-1-c2"] ||
			res1Again.Receipts["act-2-c2"] != res1.Receipts["act-2-c2"] {
			t.Fatalf("same-process replay mismatch: sends=%d res=%+v", mail1.sends, res1Again)
		}
		_ = sp1.Close()

		// Restart 2 (after ACKED entries persisted): CollapseTx(txID) issues 0 sends and returns recovered Receipts!
		sp2 := openSpineAt(t, baseDir, workDir)
		defer sp2.Close()
		mail2 := &mockMailConnector{}
		sp2.Gate.RegisterConnector(mail2)

		res2, err := sp2.CollapseTx("tx-c2-replay", "nonexistent-branch", ring.Seal{})
		if err != nil {
			t.Fatalf("second-restart CollapseTx replay failed: %v", err)
		}
		if mail2.sends != 0 || res2.NewRevision != "r3" ||
			res2.Receipts["act-1-c2"] != "msg-id-2026-act-1-c2" ||
			res2.Receipts["act-2-c2"] != "msg-id-2026-act-2-c2" {
			t.Fatalf("second-restart CollapseTx replay lost receipts or double-sent: sends=%d res=%+v", mail2.sends, res2)
		}
	})
}
