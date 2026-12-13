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
	aioslog "github.com/hi-donzy/aionos/internal/log"
	"github.com/hi-donzy/aionos/internal/proxy"
	"github.com/hi-donzy/aionos/internal/ring"
	"github.com/hi-donzy/aionos/internal/tree"
	"github.com/hi-donzy/aionos/internal/wal"
)

func TestFailClosedWithoutIsolatedRootFS(t *testing.T) {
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

	_ = sp.Bind(ring.Goal{ID: "g-hi", Objective: "hi", HighRisk: true, IssuedByRing: r.RingID})
	if _, err := sp.ForkBox("g-hi", "b-hi", "default"); !errors.Is(err, box.ErrUnisolatedFS) {
		t.Fatalf("expected ErrUnisolatedFS for high-risk without VMDriver, got %v", err)
	}

	_ = sp.Bind(ring.Goal{ID: "g-lo", Objective: "lo", HighRisk: false, IssuedByRing: r.RingID})
	if _, err := sp.ForkBox("g-lo", "b-lo", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.StepBox(ctx, "b-lo", "cat /etc/hostname", 10, 1); !errors.Is(err, box.ErrUnisolatedFS) {
		t.Fatalf("expected ErrUnisolatedFS on default ContainerDriver, got %v", err)
	}

	_, _, err = sp.Judge.Verify(ctx, baseDir, sp.Tree.CurrentBase(), nil, nil, 0, judge.RuleSuite{
		ID:      "r-exec",
		Command: "true",
	})
	if !errors.Is(err, judge.ErrNoIsolatedJudgeRunner) {
		t.Fatalf("expected ErrNoIsolatedJudgeRunner on nil runner, got %v", err)
	}
}

func TestGateReplaysPointAAndSlotOwnershipAcrossRestart(t *testing.T) {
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
		t.Fatalf("expected recovered action status UNKNOWN, got ok=%v status=%q", ok, recovered.Status)
	}
	mkPermit := func(id string) gate.ReleasePermit {
		return gate.ReleasePermit{
			ActionID: id, ProposalDigest: "prop-rec", JudgeID: "judge-rec",
			ProofSigHex: "psig", RingID: "ring-rec", SealSigHex: "ssig",
			PolicyVersion: "policy-v2.1", DisplayDigest: "disp-rec",
		}
	}
	if _, err := g2.ReleaseAcrossPointA("act-crash-1", mkPermit("act-crash-1")); !errors.Is(err, gate.ErrAlreadyAttempted) {
		t.Fatalf("expected ErrAlreadyAttempted on recovered UNKNOWN action, got %v", err)
	}
	dup, _ := g2.StageDraft(gate.Draft{
		BoxID: "box-new", Connector: "email", Operation: "send", Target: "c@example.com",
		SlotKey: "weekly-once-slot", Payload: []byte("retry"),
	})
	if _, err := g2.ReleaseAcrossPointA(dup.ID, mkPermit(dup.ID)); !errors.Is(err, gate.ErrSlotExhausted) {
		t.Fatalf("restarted Gate lost ONCE slot ownership: %v", err)
	}

	legacyPath := filepath.Join(tmp, "legacy.jsonl")
	writeSchemaV0Ledger(t, legacyPath, []aioslog.Entry{
		{Seq: 1, Kind: aioslog.KindPointA, ActionID: "legacy-1", Status: "ATTEMPTED", Summary: "schema v0 format"},
	})
	lgLegacy, err := aioslog.Open(legacyPath)
	if err != nil {
		t.Fatalf("expected schema v0 ledger to open cleanly, got %v", err)
	}
	defer lgLegacy.Close()
	gLegacy, _ := gate.New(lgLegacy, "")
	gLegacy.RegisterConnector(mail)
	dNew, _ := gLegacy.StageDraft(gate.Draft{BoxID: "b", Connector: "email", Target: "c@example.com", Payload: []byte("x")})
	if _, err := gLegacy.ReleaseAcrossPointA(dNew.ID, mkPermit(dNew.ID)); !errors.Is(err, gate.ErrUnreconciledAttempt) {
		t.Fatalf("expected ErrUnreconciledAttempt on legacy unresolved Point-A, got %v", err)
	}
}

func TestVMGatewayLiveGateTaintBridge(t *testing.T) {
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

	g.RaiseTaint("box-live-taint", gate.TaintConfidential)
	req2, _ := http.NewRequest(http.MethodGet, upstream.URL+"/public", nil)
	if _, err := gw.Forward("box-live-taint", req2, false); !errors.Is(err, proxy.ErrTaintDisclosureBlocked) {
		t.Fatalf("VM gateway failed to block after live Gate taint elevation: %v", err)
	}
}

func TestMultiFileTreeCommitCrashRollback(t *testing.T) {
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
	tx, err := ws.Begin("tx-crash-multi", "tree", baseDir, wal.StateID(origBase), "d", []wal.FileChange{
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
		t.Fatalf("reopened Tree published half-applied Base %s instead of rolled-back %s", trRecovered.CurrentBase(), origBase)
	}
	aBytes, _ := os.ReadFile(filepath.Join(baseDir, "a.txt"))
	if string(aBytes) != "0" {
		t.Fatalf("expected a.txt rolled back to '0', got %q", string(aBytes))
	}
}

func TestLogMissingTrailingNewlinePreservesNextAppend(t *testing.T) {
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

	l3, err := aioslog.Open(p)
	if err != nil || l3.Len() != 2 {
		t.Fatalf("lost acknowledged E2 on reopen: len=%d err=%v", l3.Len(), err)
	}
	_ = l3.Close()
}

func TestWallClockDeadlineInterruptsRunningStep(t *testing.T) {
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
		t.Fatalf("expected ErrQuotaExhausted when sleep 2 exceeded 150ms MaxWallTime, got %v", err)
	}
	if elapsed > 1200*time.Millisecond {
		t.Fatalf("step did not abort promptly on wall deadline (elapsed=%s)", elapsed)
	}
	if halted, _ := inst.Meter.Halted(); !halted {
		t.Fatalf("Meter.Halted() should be true after wall-clock expiry")
	}
}

func writeSchemaV0Ledger(t *testing.T, path string, entries []aioslog.Entry) {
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

func TestSchemaV0LedgerCompatAndFileToDirRollback(t *testing.T) {
	tmp := t.TempDir()

	v0Path := filepath.Join(tmp, "v0-ledger.jsonl")
	writeSchemaV0Ledger(t, v0Path, []aioslog.Entry{
		{Kind: aioslog.KindFact, TaskID: "T", Summary: "ok"},
	})
	lg, err := aioslog.Open(v0Path)
	if err != nil {
		t.Fatalf("schema v0 ledger failed Open(): %v", err)
	}
	if _, err := lg.RecordFact("T", "b2", "follow-up", "sha2", 0); err != nil {
		t.Fatalf("append after schema v0 failed: %v", err)
	}
	_ = lg.Close()
	lgRe, err := aioslog.Open(v0Path)
	if err != nil || lgRe.Len() != 2 {
		t.Fatalf("reopen mixed schema ledger failed: len=%d err=%v", lgRe.Len(), err)
	}
	_ = lgRe.Close()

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
		t.Fatalf("new draft collided with recovered UNKNOWN %s", act2ID)
	}
	if old, ok := g.GetDraft(act2ID); !ok || old.Status != "UNKNOWN" {
		t.Fatalf("recovered %s lost UNKNOWN status: ok=%v status=%q", act2ID, ok, old.Status)
	}
	mkPermit := func(id string) gate.ReleasePermit {
		return gate.ReleasePermit{
			ActionID: id, ProposalDigest: "prop-seq", JudgeID: "judge-seq",
			ProofSigHex: "psig", RingID: "ring-seq", SealSigHex: "ssig",
			PolicyVersion: "policy-v2.1", DisplayDigest: "disp-seq",
		}
	}
	if _, err := g.ReleaseAcrossPointA(fresh.ID, mkPermit(fresh.ID)); !errors.Is(err, gate.ErrSlotExhausted) {
		t.Fatalf("expected ErrSlotExhausted on slot-A, got %v", err)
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
	tx, err := ws.Begin("tx-f2d", "tree", repoDir, wal.StateID(origHash), "d", []wal.FileChange{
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

func TestCoreNewRejectsEmptyOrOverlappingWorkDir(t *testing.T) {
	tmp := t.TempDir()
	baseDir := filepath.Join(tmp, "repo")
	existingSub := filepath.Join(baseDir, "existing-sub")
	if err := os.MkdirAll(existingSub, 0o755); err != nil {
		t.Fatal(err)
	}
	linkExisting := filepath.Join(tmp, "link-existing-into-repo")
	if err := os.Symlink(existingSub, linkExisting); err != nil {
		t.Fatal(err)
	}
	linkDangling := filepath.Join(tmp, "link-dangling-into-repo")
	if err := os.Symlink(filepath.Join(baseDir, "nested-state"), linkDangling); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		baseDir string
		workDir string
	}{
		{name: "empty_workdir", baseDir: baseDir, workDir: ""},
		{name: "empty_basedir", baseDir: "", workDir: filepath.Join(tmp, "work")},
		{name: "equal_dirs", baseDir: baseDir, workDir: baseDir},
		{name: "workdir_inside_basedir", baseDir: baseDir, workDir: filepath.Join(baseDir, "state")},
		{name: "workdir_hidden_inside_basedir", baseDir: baseDir, workDir: filepath.Join(baseDir, ".aios")},
		{name: "basedir_inside_workdir", baseDir: filepath.Join(tmp, "parent", "repo"), workDir: filepath.Join(tmp, "parent")},
		{name: "symlink_existing_workdir_inside_basedir", baseDir: baseDir, workDir: linkExisting},
		{name: "symlink_dangling_workdir_inside_basedir", baseDir: baseDir, workDir: linkDangling},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sp, err := core.New(core.Config{BaseDir: tc.baseDir, WorkDir: tc.workDir})
			if err == nil {
				_ = sp.Close()
				t.Fatalf("expected core.New to reject %s (base=%q work=%q)", tc.name, tc.baseDir, tc.workDir)
			}
			if !errors.Is(err, core.ErrUnsafeWorkDir) {
				t.Fatalf("expected ErrUnsafeWorkDir for %s, got %v", tc.name, err)
			}
		})
	}

	// Verify no judge key or ledger was created anywhere inside baseDir.
	entries, err := os.ReadDir(baseDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "existing-sub" {
		t.Fatalf("expected baseDir untouched after rejected core.New calls, found %d entries", len(entries))
	}
	subEntries, err := os.ReadDir(existingSub)
	if err != nil {
		t.Fatal(err)
	}
	if len(subEntries) != 0 {
		t.Fatalf("expected existingSub untouched after rejected core.New calls, found %d entries", len(subEntries))
	}
}
