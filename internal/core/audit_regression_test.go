package core_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/core"
	"github.com/hi-donzy/aionos/internal/gate"
	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/kernel"
	aioslog "github.com/hi-donzy/aionos/internal/log"
	"github.com/hi-donzy/aionos/internal/proxy"
	"github.com/hi-donzy/aionos/internal/ring"
	"github.com/hi-donzy/aionos/internal/tree"
	"github.com/hi-donzy/aionos/internal/wal"
)

// TestAuditFix1And6_FailClosedWithoutIsolatedRootFS verifies that default production Core
// refuses both host-FS Container Box execution (#1) and host-FS executable Judge rules (#6).
func TestAuditFix1And6_FailClosedWithoutIsolatedRootFS(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	baseDir := filepath.Join(tmp, "repo")
	_ = os.MkdirAll(baseDir, 0o755)
	_ = os.WriteFile(filepath.Join(baseDir, "a.txt"), []byte("v1"), 0o644)

	// Default production config with NO VMDriver, NO AllowHostFS, NO JudgeRunner -> MUST fail closed!
	sp, err := core.New(core.Config{BaseDir: baseDir, WorkDir: filepath.Join(tmp, "work")})
	if err != nil {
		t.Fatal(err)
	}
	r, _ := ring.Generate("ring-failclosed")
	sp.EnrollRing(r.Identity())

	// 1a. High-risk goal without VMDriver MUST fail closed at ForkBox (no silent downgrade to Container!)
	_ = sp.Bind(ring.Goal{ID: "g-hi", Objective: "hi", HighRisk: true, IssuedByRing: r.RingID})
	if _, err := sp.ForkBox("g-hi", "b-hi", "default"); !errors.Is(err, box.ErrUnisolatedFS) {
		t.Fatalf("Fix #1 violated: expected ErrUnisolatedFS for high-risk without VMDriver, got %v", err)
	}

	// 1b. Low-risk ContainerDriver without AllowHostFS MUST fail closed at StepBox!
	_ = sp.Bind(ring.Goal{ID: "g-lo", Objective: "lo", HighRisk: false, IssuedByRing: r.RingID})
	if _, err := sp.ForkBox("g-lo", "b-lo", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.StepBox(ctx, "b-lo", "cat /etc/hostname", 10, 1); !errors.Is(err, box.ErrUnisolatedFS) {
		t.Fatalf("Fix #1 violated: expected ErrUnisolatedFS on default ContainerDriver, got %v", err)
	}

	// 6. Executable Judge rule without isolated VM runner MUST fail closed with ErrNoIsolatedJudgeRunner!
	_, _, err = sp.Judge.Verify(ctx, baseDir, sp.Tree.CurrentBase(), nil, nil, 0, judge.RuleSuite{
		ID:      "r-exec",
		Command: "true",
	})
	if !errors.Is(err, judge.ErrNoIsolatedJudgeRunner) {
		t.Fatalf("Fix #6 violated: expected ErrNoIsolatedJudgeRunner on nil runner, got %v", err)
	}
}

// TestAuditFix3_GateReplaysPointAAndSlotOwnershipAcrossRestart verifies Axiom 6.3 recovery (#3).
func TestAuditFix3_GateReplaysPointAAndSlotOwnershipAcrossRestart(t *testing.T) {
	tmp := t.TempDir()
	ledgerPath := filepath.Join(tmp, "ledger.jsonl")
	lg, err := aioslog.Open(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate crash immediately after Point-A ATTEMPTED was persisted (no ACKED).
	_, err = lg.Append(aioslog.Entry{
		Kind:      aioslog.KindPointA,
		ActionID:  "act-crash-1",
		SlotKey:   "weekly-once-slot",
		SlotKnown: true,
		Status:    "ATTEMPTED",
		Summary:   "Point-A crossed before power loss",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Concurrent second open while still locked MUST fail closed.
	if _, err := aioslog.Open(ledgerPath); !errors.Is(err, aioslog.ErrLedgerLocked) {
		t.Fatalf("expected ErrLedgerLocked on concurrent open, got %v", err)
	}
	_ = lg.Close()

	// Reopen ledger and construct a fresh Gate (simulating daemon restart).
	lg2, err := aioslog.Open(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	defer lg2.Close()
	g2, err := gate.New(lg2, filepath.Join(tmp, "cas"))
	if err != nil {
		t.Fatal(err)
	}
	mail := &mockMailConnector{}
	g2.RegisterConnector(mail)

	recovered, ok := g2.GetDraft("act-crash-1")
	if !ok || recovered.Status != "UNKNOWN" {
		t.Fatalf("Fix #3 violated: expected recovered action status UNKNOWN, got ok=%v status=%q", ok, recovered.Status)
	}
	mkPermit := func(id string) gate.ReleasePermit {
		return gate.ReleasePermit{
			ActionID: id, ProposalDigest: "prop-rec", JudgeID: "judge-rec",
			ProofSigHex: "psig", RingID: "ring-rec", SealSigHex: "ssig",
			PolicyVersion: "policy-v2.1", DisplayDigest: "disp-rec",
		}
	}
	// Re-releasing same action MUST fail with ErrAlreadyAttempted.
	if _, err := g2.ReleaseAcrossPointA("act-crash-1", mkPermit("act-crash-1")); !errors.Is(err, gate.ErrAlreadyAttempted) {
		t.Fatalf("Fix #3 violated: expected ErrAlreadyAttempted on recovered UNKNOWN action, got %v", err)
	}
	// New action targeting the SAME ONCE slot MUST fail with ErrSlotExhausted!
	dup, _ := g2.StageDraft(gate.Draft{
		BoxID: "box-new", Connector: "email", Operation: "send", Target: "c@example.com",
		SlotKey: "weekly-once-slot", Payload: []byte("retry"),
	})
	if _, err := g2.ReleaseAcrossPointA(dup.ID, mkPermit(dup.ID)); !errors.Is(err, gate.ErrSlotExhausted) {
		t.Fatalf("Fix #3 violated: restarted Gate lost ONCE slot ownership! got %v", err)
	}

	// Also verify genuine legacy v1.7 unresolved ATTEMPTED (SchemaVersion=0, SlotKnown=false) hard-aborts release!
	legacyPath := filepath.Join(tmp, "legacy.jsonl")
	writeV17Ledger(t, legacyPath, []aioslog.Entry{
		{Seq: 1, Kind: aioslog.KindPointA, ActionID: "legacy-1", Status: "ATTEMPTED", Summary: "old v1.7 format"},
	})
	lgLegacy, err := aioslog.Open(legacyPath)
	if err != nil {
		t.Fatalf("expected genuine v1.7 ledger to open cleanly, got %v", err)
	}
	defer lgLegacy.Close()
	gLegacy, _ := gate.New(lgLegacy, "")
	gLegacy.RegisterConnector(mail)
	dNew, _ := gLegacy.StageDraft(gate.Draft{BoxID: "b", Connector: "email", Target: "c@example.com", Payload: []byte("x")})
	if _, err := gLegacy.ReleaseAcrossPointA(dNew.ID, mkPermit(dNew.ID)); !errors.Is(err, gate.ErrUnreconciledAttempt) {
		t.Fatalf("Fix #3 violated: expected ErrUnreconciledAttempt on legacy unresolved Point-A, got %v", err)
	}
}

// TestAuditFix5_VMGatewayLiveGateTaintBridge verifies proxy.Gateway dynamically consults Gate.BoxTaint (#5).
func TestAuditFix5_VMGatewayLiveGateTaintBridge(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	g, _ := gate.New(nil, "")
	gw := proxy.NewGateway([]string{"127.0.0.1"}, nil, nil)
	gw.ConfigureTaint([]string{"internal-only.corp"})
	gw.TaintWatermark = g.BoxTaint

	// Before confidential observation, request to 127.0.0.1 succeeds.
	req1, _ := http.NewRequest(http.MethodGet, upstream.URL+"/public", nil)
	if resp, err := gw.Forward("box-live-taint", req1, false); err != nil || resp.StatusCode != 200 {
		t.Fatalf("expected untainted request to succeed, got resp=%v err=%v", resp, err)
	}

	// Box observes confidential data via Gate -> live watermark jumps to 2 -> next VM HTTP request MUST BLOCK!
	g.RaiseTaint("box-live-taint", gate.TaintConfidential)
	req2, _ := http.NewRequest(http.MethodGet, upstream.URL+"/public", nil)
	if _, err := gw.Forward("box-live-taint", req2, false); !errors.Is(err, proxy.ErrTaintDisclosureBlocked) {
		t.Fatalf("Fix #5 violated: VM gateway failed to block after live Gate taint elevation! got %v", err)
	}
}

// TestAuditFix7_MultiFileTreeCommitCrashRollback verifies a mid-commit crash rolls back to a=0,b=0 (#7).
func TestAuditFix7_MultiFileTreeCommitCrashRollback(t *testing.T) {
	tmp := t.TempDir()
	baseDir := filepath.Join(tmp, "repo")
	workDir := filepath.Join(tmp, "work")
	_ = os.MkdirAll(baseDir, 0o755)
	_ = os.WriteFile(filepath.Join(baseDir, "a.txt"), []byte("0"), 0o644)
	_ = os.WriteFile(filepath.Join(baseDir, "b.txt"), []byte("0"), 0o644)

	tr, err := tree.New(baseDir, workDir)
	if err != nil {
		t.Fatal(err)
	}
	origBase := tr.CurrentBase()

	// Simulate an interrupted APPLYING_FS WAL transaction where a.txt was overwritten to "1"
	// and the daemon crashed before b.txt was updated!
	ws, _ := wal.NewStore(filepath.Join(workDir, "commit-wal"))
	tx, err := ws.Begin("tx-crash-multi", "tree", baseDir, kernel.StateID(origBase), "d", []kernel.FileChange{
		{Path: "a.txt", Operation: "modify"},
		{Path: "b.txt", Operation: "modify"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	tx.State = wal.StateApplyingFS
	_ = ws.Save(tx)
	_ = os.WriteFile(filepath.Join(baseDir, "a.txt"), []byte("1"), 0o644) // half-applied crash state!

	// Reopening tree.New MUST recover WAL and restore a=0, b=0 BEFORE adopting Base!
	trRecovered, err := tree.New(baseDir, workDir)
	if err != nil {
		t.Fatal(err)
	}
	if trRecovered.CurrentBase() != origBase {
		t.Fatalf("Fix #7 violated: reopened Tree published half-applied Base %s instead of rolled-back %s", trRecovered.CurrentBase(), origBase)
	}
	aBytes, _ := os.ReadFile(filepath.Join(baseDir, "a.txt"))
	if string(aBytes) != "0" {
		t.Fatalf("Fix #7 violated: expected a.txt rolled back to '0', got %q", string(aBytes))
	}
}

// TestAuditFix10_LogMissingTrailingNewlinePreservesNextAppend verifies #10.
func TestAuditFix10_LogMissingTrailingNewlinePreservesNextAppend(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ledger.jsonl")
	l1, _ := aioslog.Open(p)
	_, _ = l1.RecordFact("t1", "b1", "E1", "sha1", 0)
	_ = l1.Close()

	// Strip trailing '\n' from E1 to simulate torn newline before reopen.
	raw, _ := os.ReadFile(p)
	trimmed := strings.TrimRight(string(raw), "\r\n")
	_ = os.WriteFile(p, []byte(trimmed), 0o600)

	l2, err := aioslog.Open(p)
	if err != nil || l2.Len() != 1 {
		t.Fatalf("reopen E1 failed: len=%d err=%v", l2.Len(), err)
	}
	if _, err := l2.RecordFact("t1", "b2", "E2", "sha2", 0); err != nil {
		t.Fatal(err)
	}
	_ = l2.Close()

	// Reopening again MUST retain BOTH E1 and E2!
	l3, err := aioslog.Open(p)
	if err != nil || l3.Len() != 2 {
		t.Fatalf("Fix #10 violated: lost acknowledged E2 on reopen! len=%d err=%v", l3.Len(), err)
	}
	_ = l3.Close()
}

// TestAuditFix11_WallClockDeadlineInterruptsRunningStep verifies MaxWallTime aborts in-flight steps (#11).
func TestAuditFix11_WallClockDeadlineInterruptsRunningStep(t *testing.T) {
	spine, watch, _ := setupTestSpine(t)
	_ = spine.Bind(ring.Goal{
		ID:           "g-wall",
		Objective:    "wall deadline test",
		IssuedByRing: watch.RingID,
		Quota: box.Quota{
			MaxSteps:      5,
			MaxTokens:     1000,
			MaxCostMicros: 1000,
			MaxWallTime:   150 * time.Millisecond,
			MaxDiskBytes:  1024 * 1024,
		},
	})
	inst, err := spine.ForkBox("g-wall", "b-wall", "default")
	if err != nil {
		t.Fatal(err)
	}

	t0 := time.Now()
	_, err = spine.StepBox(context.Background(), "b-wall", "sleep 2", 10, 1)
	elapsed := time.Since(t0)
	if !errors.Is(err, box.ErrQuotaExhausted) {
		t.Fatalf("Fix #11 violated: expected ErrQuotaExhausted when sleep 2 exceeded 150ms MaxWallTime, got %v", err)
	}
	if elapsed > 1200*time.Millisecond {
		t.Fatalf("Fix #11 violated: step did not abort promptly on wall deadline (elapsed=%s)", elapsed)
	}
	if halted, _ := inst.Meter.Halted(); !halted {
		t.Fatalf("Fix #11 violated: Meter.Halted() should be true after wall-clock expiry")
	}
}

// writeV17Ledger emits an exact historical v1.7-encoded ledger.jsonl (no schema_version/slot_key/slot_known in hash).
func writeV17Ledger(t *testing.T, path string, entries []aioslog.Entry) {
	t.Helper()
	prev := "genesis"
	var lines []string
	for i := range entries {
		e := entries[i]
		e.Seq = uint64(i + 1)
		e.PrevHash = prev
		if e.CreatedAt.IsZero() {
			e.CreatedAt = time.Date(2026, 12, 10, 0, 0, i, 0, time.UTC)
		}
		h := sha256.New()
		fmt.Fprintf(h, "%d|%s|%s|%s|%s|%s|%s|%s|%s|%d|%s",
			e.Seq, e.Kind, e.TaskID, e.BaseState, e.DiffDigest,
			e.ActionID, e.Status, e.Summary, e.Provenance, e.TaintLevel, e.PrevHash)
		e.EntryHash = hex.EncodeToString(h.Sum(nil))
		prev = e.EntryHash
		raw, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, string(raw))
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestAuditFixV181_GenuineV17UpgradeFixtureAndRollback verifies:
// 1. Genuine v1.7 ledger verifies and chains cleanly into v1.8+ entries;
// 2. Draft ID monotonic allocator never overwrites recovered UNKNOWN act-2-...;
// 3. Explicit slotless v1.8+ ATTEMPTED does not block unrelated named slots;
// 4. File-to-directory WAL rollback (delete "a", add "a/b") restores regular file "a".
func TestAuditFixV181_GenuineV17UpgradeFixtureAndRollback(t *testing.T) {
	tmp := t.TempDir()

	// 1. Genuine v1.7 ledger compatibility + chained v2 append
	v17Path := filepath.Join(tmp, "v17-ledger.jsonl")
	writeV17Ledger(t, v17Path, []aioslog.Entry{
		{Kind: aioslog.KindFact, TaskID: "T", Summary: "ok"},
	})
	lg, err := aioslog.Open(v17Path)
	if err != nil {
		t.Fatalf("v1.7 ledger failed Open(): %v", err)
	}
	if _, err := lg.RecordFact("T", "b2", "v18-follow-up", "sha2", 0); err != nil {
		t.Fatalf("append after v1.7 failed: %v", err)
	}
	_ = lg.Close()
	lgRe, err := aioslog.Open(v17Path)
	if err != nil || lgRe.Len() != 2 {
		t.Fatalf("reopen mixed v1.7+v1.8 ledger failed: len=%d err=%v", lgRe.Len(), err)
	}
	_ = lgRe.Close()

	// 2. Monotonic draft ID allocator across restart when only act-2 reached Point-A
	p2 := filepath.Join(tmp, "gate-seq.jsonl")
	lSeq, err := aioslog.Open(p2)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("same-payload")
	sum := sha256.Sum256(payload)
	act2ID := fmt.Sprintf("act-2-%s", hex.EncodeToString(sum[:])[:8])
	_, _ = lSeq.Append(aioslog.Entry{
		Kind: aioslog.KindPointA, ActionID: act2ID, SlotKey: "slot-A", SlotKnown: true, Status: "ATTEMPTED", Summary: "second draft only",
	})
	// Also add an explicit slotless v1.8+ ATTEMPTED record to prove it does NOT block unrelated named slot-B.
	_, _ = lSeq.Append(aioslog.Entry{
		Kind: aioslog.KindPointA, ActionID: "act-3-slotless", SlotKey: "", SlotKnown: true, Status: "ATTEMPTED", Summary: "explicit slotless",
	})
	_ = lSeq.Close()

	lSeq2, err := aioslog.Open(p2)
	if err != nil {
		t.Fatal(err)
	}
	defer lSeq2.Close()
	g, _ := gate.New(lSeq2, "")
	mail := &mockMailConnector{}
	g.RegisterConnector(mail)

	fresh, err := g.StageDraft(gate.Draft{
		BoxID: "b-new", Connector: "email", Target: "c@example.com", SlotKey: "slot-A", Payload: payload,
	})
	if err != nil {
		t.Fatal(err)
	}
	if fresh.ID == act2ID {
		t.Fatalf("Fix #3 violated: new draft collided with recovered UNKNOWN %s", act2ID)
	}
	if old, ok := g.GetDraft(act2ID); !ok || old.Status != "UNKNOWN" {
		t.Fatalf("Fix #3 violated: recovered %s lost UNKNOWN status: ok=%v status=%q", act2ID, ok, old.Status)
	}
	mkPermit := func(id string) gate.ReleasePermit {
		return gate.ReleasePermit{
			ActionID: id, ProposalDigest: "prop-v181", JudgeID: "judge-v181",
			ProofSigHex: "psig", RingID: "ring-v181", SealSigHex: "ssig",
			PolicyVersion: "policy-v2.1", DisplayDigest: "disp-v181",
		}
	}
	if _, err := g.ReleaseAcrossPointA(fresh.ID, mkPermit(fresh.ID)); !errors.Is(err, gate.ErrSlotExhausted) {
		t.Fatalf("Fix #3 violated: expected ErrSlotExhausted on slot-A, got %v", err)
	}
	// Unrelated named slot-B MUST succeed despite explicit slotless act-3-slotless being UNKNOWN.
	unrelated, err := g.StageDraft(gate.Draft{
		BoxID: "b-new", Connector: "email", Target: "d@example.com", SlotKey: "slot-B", Payload: []byte("other"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.ReleaseAcrossPointA(unrelated.ID, mkPermit(unrelated.ID)); err != nil {
		t.Fatalf("explicit slotless attempt falsely blocked unrelated slot-B: %v", err)
	}

	// 3. File-to-directory WAL rollback: start with regular file "a", interrupt after deleting "a" and adding "a/b"
	repoDir := filepath.Join(tmp, "repo-f2d")
	workDir := filepath.Join(tmp, "work-f2d")
	_ = os.MkdirAll(repoDir, 0o755)
	_ = os.WriteFile(filepath.Join(repoDir, "a"), []byte("orig-file-a"), 0o644)

	tr0, err := tree.New(repoDir, workDir)
	if err != nil {
		t.Fatal(err)
	}
	origHash := tr0.CurrentBase()

	ws, _ := wal.NewStore(filepath.Join(workDir, "commit-wal"))
	tx, err := ws.Begin("tx-f2d", "tree", repoDir, kernel.StateID(origHash), "d", []kernel.FileChange{
		{Path: "a", Operation: "delete"},
		{Path: "a/b", Operation: "add"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	tx.State = wal.StateApplyingFS
	_ = ws.Save(tx)
	// Simulate crash mid-apply after "a" was replaced by directory "a" containing "a/b"
	_ = os.Remove(filepath.Join(repoDir, "a"))
	_ = os.MkdirAll(filepath.Join(repoDir, "a"), 0o755)
	_ = os.WriteFile(filepath.Join(repoDir, "a", "b"), []byte("new-child"), 0o644)

	tr1, err := tree.New(repoDir, workDir)
	if err != nil {
		t.Fatalf("file-to-directory rollback failed in tree.New: %v", err)
	}
	if tr1.CurrentBase() != origHash {
		t.Fatalf("expected restored hash %s, got %s", origHash, tr1.CurrentBase())
	}
	data, err := os.ReadFile(filepath.Join(repoDir, "a"))
	if err != nil || string(data) != "orig-file-a" {
		t.Fatalf("expected regular file 'a' restored to 'orig-file-a', got %q err=%v", string(data), err)
	}
}
