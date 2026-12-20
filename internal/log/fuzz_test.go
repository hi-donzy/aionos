package log_test

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	aioslog "github.com/hi-donzy/aionos/internal/log"
)

func refWriteLenPrefixed(w io.Writer, s string) {
	fmt.Fprintf(w, "|%d:%s", len(s), s)
}

func refComputeEntryHash(e aioslog.Entry) string {
	h := sha256.New()
	if e.SchemaVersion < 2 {
		fmt.Fprintf(h, "%d|%s|%s|%s|%s|%s|%s|%s|%s|%d|%s",
			e.Seq, e.Kind, e.TaskID, e.BaseState, e.DiffDigest,
			e.ActionID, e.Status, e.Summary, e.Provenance, e.TaintLevel, e.PrevHash)
		return hex.EncodeToString(h.Sum(nil))
	}
	if e.SchemaVersion == 2 {
		fmt.Fprintf(h, "v2|%d|%s|%s|%s|%s|%s|%s|%t|%s|%s|%s|%d|%s",
			e.Seq, e.Kind, e.TaskID, e.BaseState, e.DiffDigest,
			e.ActionID, e.SlotKey, e.SlotKnown, e.Status, e.Summary, e.Provenance, e.TaintLevel, e.PrevHash)
		return hex.EncodeToString(h.Sum(nil))
	}
	if e.SchemaVersion == 3 {
		fmt.Fprintf(h, "v3|%d|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%t|%s|%s|%s|%d|%s|%d",
			e.Seq, e.Kind, e.TaskID, e.TxID, e.WalTxID, e.Revision, e.BaseState, e.DiffDigest, e.ApprovalID,
			e.ActionID, e.SlotKey, e.SlotKnown, e.Status, e.Summary, e.Provenance, e.TaintLevel, e.PrevHash, len(e.Obligations))
		for _, ob := range e.Obligations {
			fmt.Fprintf(h, "|ob:%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s",
				ob.ActionID, ob.Connector, ob.Operation, ob.Target, ob.SlotKey, ob.PayloadSHA256, ob.PayloadB64,
				ob.ProposalDigest, ob.JudgeID, ob.ProofSigHex, ob.RingID, ob.SealSigHex, ob.PolicyVersion, ob.DisplayDigest)
		}
		return hex.EncodeToString(h.Sum(nil))
	}
	fmt.Fprintf(h, "v4|%d|%d", e.SchemaVersion, e.Seq)
	refWriteLenPrefixed(h, string(e.Kind))
	refWriteLenPrefixed(h, e.TaskID)
	refWriteLenPrefixed(h, e.TxID)
	refWriteLenPrefixed(h, e.WalTxID)
	refWriteLenPrefixed(h, e.Revision)
	refWriteLenPrefixed(h, e.BaseState)
	refWriteLenPrefixed(h, e.DiffDigest)
	refWriteLenPrefixed(h, e.ApprovalID)
	refWriteLenPrefixed(h, e.ActionID)
	refWriteLenPrefixed(h, e.SlotKey)
	fmt.Fprintf(h, "|%t", e.SlotKnown)
	refWriteLenPrefixed(h, e.Status)
	refWriteLenPrefixed(h, e.Summary)
	refWriteLenPrefixed(h, e.Provenance)
	fmt.Fprintf(h, "|%d", e.TaintLevel)
	refWriteLenPrefixed(h, e.PrevHash)
	refWriteLenPrefixed(h, e.CreatedAt.UTC().Format(time.RFC3339Nano))
	fmt.Fprintf(h, "|%d", len(e.Obligations))
	for _, ob := range e.Obligations {
		fmt.Fprint(h, "|ob")
		refWriteLenPrefixed(h, ob.ActionID)
		refWriteLenPrefixed(h, ob.Connector)
		refWriteLenPrefixed(h, ob.Operation)
		refWriteLenPrefixed(h, ob.Target)
		refWriteLenPrefixed(h, ob.SlotKey)
		refWriteLenPrefixed(h, ob.PayloadSHA256)
		refWriteLenPrefixed(h, ob.PayloadB64)
		refWriteLenPrefixed(h, ob.ProposalDigest)
		refWriteLenPrefixed(h, ob.JudgeID)
		refWriteLenPrefixed(h, ob.ProofSigHex)
		refWriteLenPrefixed(h, ob.RingID)
		refWriteLenPrefixed(h, ob.SealSigHex)
		refWriteLenPrefixed(h, ob.PolicyVersion)
		refWriteLenPrefixed(h, ob.DisplayDigest)
	}
	if e.Budget == nil {
		fmt.Fprint(h, "|budget:0")
	} else {
		b := e.Budget
		fmt.Fprint(h, "|budget:1")
		refWriteLenPrefixed(h, b.Op)
		refWriteLenPrefixed(h, b.ContractDigest)
		refWriteLenPrefixed(h, b.StepID)
		fmt.Fprintf(h, "|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d",
			b.Steps, b.Tokens, b.CostMicros, b.DiskBytes,
			b.MaxSteps, b.MaxTokens, b.MaxCostMicros, b.MaxWallTimeNS, b.MaxDiskBytes,
			b.StartedAtUnixNano, b.DeadlineUnixNano)
		refWriteLenPrefixed(h, b.HaltReason)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func buildSeedLedger(t testing.TB, entries []aioslog.Entry) []byte {
	t.Helper()
	prev := "genesis"
	var buf bytes.Buffer
	for i, e := range entries {
		if e.SchemaVersion == 0 {
			e.SchemaVersion = 3
		}
		if e.Seq == 0 {
			e.Seq = uint64(i + 1)
		}
		if e.CreatedAt.IsZero() {
			e.CreatedAt = time.Date(2026, 12, 13, 12, 0, i, 0, time.UTC)
		}
		if e.PrevHash == "" {
			e.PrevHash = prev
		}
		if e.EntryHash == "" {
			e.EntryHash = refComputeEntryHash(e)
		}
		prev = e.EntryHash
		raw, err := json.Marshal(e)
		if err != nil {
			t.Fatalf("marshal seed entry: %v", err)
		}
		buf.Write(raw)
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

func mustFailClosedLedger(raw []byte) bool {
	r := bufio.NewReader(bytes.NewReader(raw))
	var expectedSeq uint64 = 1
	prevHash := "genesis"
	for {
		line, readErr := r.ReadBytes('\n')
		if len(line) == 0 && errors.Is(readErr, io.EOF) {
			return false
		}
		endsWithNL := line[len(line)-1] == '\n'
		trimmed := line
		if endsWithNL {
			trimmed = trimmed[:len(trimmed)-1]
			trimmed = bytes.TrimSuffix(trimmed, []byte{'\r'})
		}
		if len(trimmed) == 0 {
			if errors.Is(readErr, io.EOF) {
				return false
			}
			continue
		}
		var e aioslog.Entry
		if err := json.Unmarshal(trimmed, &e); err != nil {
			if endsWithNL || !errors.Is(readErr, io.EOF) {
				return true
			}
			return false
		}
		if e.Seq != expectedSeq {
			return true
		}
		if e.SchemaVersion < 0 || e.SchemaVersion > 4 {
			return true
		}
		if (e.Budget != nil || e.Kind == aioslog.KindBudget) && e.SchemaVersion < 4 {
			return true
		}
		if e.PrevHash != prevHash || e.EntryHash != refComputeEntryHash(e) {
			return true
		}
		expectedSeq++
		prevHash = e.EntryHash
		if errors.Is(readErr, io.EOF) {
			return false
		}
	}
}

func entriesEqual(a, b aioslog.Entry) bool {
	if !a.CreatedAt.Equal(b.CreatedAt) {
		return false
	}
	a.CreatedAt = time.Time{}
	b.CreatedAt = time.Time{}
	return reflect.DeepEqual(a, b)
}

func fuzzScratchDir(t *testing.T, prefix string) (string, func()) {
	t.Helper()
	if runtime.GOOS == "linux" {
		if info, err := os.Stat("/dev/shm"); err == nil && info.IsDir() {
			dir, err := os.MkdirTemp("/dev/shm", prefix)
			if err == nil {
				return dir, func() { _ = os.RemoveAll(dir) }
			}
		}
	}
	return t.TempDir(), func() {}
}

func synthesizeStructuredChain(t testing.TB, raw []byte, largePayload bool, mutKind uint8, mutPos uint16) []byte {
	t.Helper()
	count := 1
	if len(raw) > 0 {
		count = int(raw[0]%6) + 1
	}
	entries := make([]aioslog.Entry, 0, count)
	for i := 0; i < count; i++ {
		selector := byte(i)
		if i+1 < len(raw) {
			selector = raw[i+1]
		}
		tag := fmt.Sprintf("item-%d-%x", i, selector)
		var e aioslog.Entry
		switch selector % 6 {
		case 0:
			e = aioslog.Entry{
				Kind:       aioslog.KindFact,
				TaskID:     "g-fuzz",
				BaseState:  "base-" + tag,
				Summary:    "fact " + tag,
				Provenance: "sha-" + tag,
				TaintLevel: int(selector % 4),
			}
		case 1:
			e = aioslog.Entry{
				Kind:       aioslog.KindScar,
				TaskID:     "g-fuzz",
				BaseState:  "base-" + tag,
				DiffDigest: "diff-" + tag,
				Summary:    "scar " + tag,
			}
		case 2:
			payload := []byte("payload-" + tag)
			if largePayload && i == 0 {
				// >64KB payload exercises lines exceeding bufio.MaxScanTokenSize.
				payload = bytes.Repeat([]byte("A"), 70*1024)
			}
			e = aioslog.Entry{
				Kind:       aioslog.KindCommitted,
				TaskID:     "g-fuzz",
				TxID:       "tx-" + tag,
				WalTxID:    "wal-" + tag,
				Revision:   fmt.Sprintf("r%d", i+1),
				BaseState:  "base-" + tag,
				ApprovalID: "apv-" + tag,
				Status:     "COMMITTED",
				Summary:    "committed with wal " + tag,
				Obligations: []aioslog.CommittedObligation{
					{
						ActionID:       fmt.Sprintf("act-%d-%x", i+1, selector),
						Connector:      "email",
						Operation:      "send",
						Target:         "ops@example.com",
						SlotKey:        "slot-" + tag,
						PayloadSHA256:  "sha-" + tag,
						PayloadB64:     base64.StdEncoding.EncodeToString(payload),
						ProposalDigest: "prop-" + tag,
						JudgeID:        "judge-fuzz",
						ProofSigHex:    "psig",
						RingID:         "ring-fuzz",
						SealSigHex:     "ssig",
						PolicyVersion:  "policy-v3.1",
						DisplayDigest:  "disp-" + tag,
					},
				},
			}
		case 3:
			e = aioslog.Entry{
				Kind:       aioslog.KindCommitted,
				TaskID:     "g-fuzz",
				TxID:       "tx-nowal-" + tag,
				Revision:   fmt.Sprintf("r%d", i+1),
				BaseState:  "base-" + tag,
				ApprovalID: "apv-nowal-" + tag,
				Status:     "COMMITTED",
				Summary:    "committed without wal " + tag,
			}
		case 4:
			e = aioslog.Entry{
				Kind:      aioslog.KindPointA,
				ActionID:  fmt.Sprintf("act-%d-%x", i+1, selector),
				SlotKey:   "slot-" + tag,
				SlotKnown: true,
				Status:    "ATTEMPTED",
				Summary:   "Point-A attempted " + tag,
			}
		default:
			e = aioslog.Entry{
				Kind:      aioslog.KindPointA,
				ActionID:  fmt.Sprintf("act-%d-%x", i+1, selector),
				SlotKey:   "slot-" + tag,
				SlotKnown: true,
				Status:    "ACKED",
				Summary:   "acked ops@example.com receipt=rcpt-" + tag,
			}
		}
		entries = append(entries, e)
	}

	// Build intact hash-chained entries first.
	prev := "genesis"
	for i := range entries {
		entries[i].SchemaVersion = 3
		entries[i].Seq = uint64(i + 1)
		entries[i].CreatedAt = time.Date(2026, 12, 13, 12, 0, i, 0, time.UTC)
		entries[i].PrevHash = prev
		entries[i].EntryHash = refComputeEntryHash(entries[i])
		prev = entries[i].EntryHash
	}

	targetIdx := int(mutPos) % len(entries)
	switch mutKind % 9 {
	case 5: // Mid-chain EntryHash tamper (single hex char flip).
		h := []byte(entries[targetIdx].EntryHash)
		if h[0] == 'a' {
			h[0] = 'b'
		} else {
			h[0] = 'a'
		}
		entries[targetIdx].EntryHash = string(h)
	case 6: // Mid-chain PrevHash tamper with recomputed self-EntryHash.
		entries[targetIdx].PrevHash = "forged-prev-" + fmt.Sprintf("%d", mutPos)
		entries[targetIdx].EntryHash = refComputeEntryHash(entries[targetIdx])
	case 7: // Non-monotonic Seq (duplicate or skip) with valid self-hash.
		if targetIdx > 0 && mutPos%2 == 0 {
			entries[targetIdx].Seq = entries[targetIdx-1].Seq
		} else {
			entries[targetIdx].Seq = uint64(targetIdx + 5)
		}
		entries[targetIdx].EntryHash = refComputeEntryHash(entries[targetIdx])
	}

	var lines [][]byte
	for _, e := range entries {
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatalf("marshal structured entry: %v", err)
		}
		lines = append(lines, b)
	}

	var buf bytes.Buffer
	for i, line := range lines {
		buf.Write(line)
		buf.WriteByte('\n')
		if mutKind%9 == 8 && i == targetIdx {
			if mutPos%2 == 0 {
				buf.WriteString("{mid-file-corrupt\n")
			} else {
				buf.WriteString("\x00\x00\n")
			}
		}
	}
	data := buf.Bytes()

	switch mutKind % 9 {
	case 1: // Torn non-newline tail cut at arbitrary offset inside final line.
		lastStart := bytes.LastIndexByte(data[:len(data)-1], '\n') + 1
		lastLine := data[lastStart : len(data)-1]
		cut := 1
		if len(lastLine) > 2 {
			cut = 1 + int(mutPos)%(len(lastLine)-1)
		}
		data = append([]byte(nil), data[:lastStart+cut]...)
	case 2: // Strip trailing newline on valid final entry.
		data = bytes.TrimSuffix(data, []byte("\n"))
	case 3: // Newline-terminated corrupt tail.
		data = append(data, []byte("{corrupt-terminated}\n")...)
	case 4: // CRLF endings, optionally with trailing non-newline torn fragment.
		data = bytes.ReplaceAll(data, []byte("\n"), []byte("\r\n"))
		if mutPos%2 == 1 {
			data = append(data, []byte(`{"seq":99,"kind":"fact","summary":"crlf-torn`)...)
		}
	}
	return data
}

func checkLogReplayInvariants(t *testing.T, dir string, data []byte) {
	t.Helper()
	p := filepath.Join(dir, "ledger.jsonl")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}

	expectFail := mustFailClosedLedger(data)

	l1, err := aioslog.Open(p)
	if expectFail {
		if err == nil {
			_ = l1.Close()
			t.Fatalf("expected Open to fail closed on malformed/tampered/non-monotonic ledger, got %d entries", l1.Len())
		}
		return
	}
	if err != nil {
		t.Fatalf("Open unexpectedly rejected valid/recoverable ledger: %v", err)
	}

	e1 := l1.List()
	prevHash := "genesis"
	for i, ent := range e1 {
		wantSeq := uint64(i + 1)
		if ent.Seq != wantSeq {
			_ = l1.Close()
			t.Fatalf("E1[%d].Seq = %d, want %d", i, ent.Seq, wantSeq)
		}
		if ent.PrevHash != prevHash || ent.EntryHash != refComputeEntryHash(ent) {
			_ = l1.Close()
			t.Fatalf("E1[%d] hash chain broken", i)
		}
		prevHash = ent.EntryHash
	}

	eNext, err := l1.RecordFact("fuzz-task", "fuzz-base", "post-open-append", "sha-post", 0)
	if err != nil {
		_ = l1.Close()
		t.Fatalf("Append after successful Open failed: %v", err)
	}
	if err := l1.Close(); err != nil {
		t.Fatalf("Close after Append failed: %v", err)
	}

	l2, err := aioslog.Open(p)
	if err != nil {
		t.Fatalf("second Open after Append failed: %v", err)
	}
	defer l2.Close()

	e2 := l2.List()
	want := append(e1, eNext)
	if len(e2) != len(want) {
		t.Fatalf("second Open len = %d, want %d", len(e2), len(want))
	}
	prevHash = "genesis"
	for i := range want {
		if e2[i].Seq != uint64(i+1) {
			t.Fatalf("E2[%d].Seq = %d, want %d", i, e2[i].Seq, i+1)
		}
		if e2[i].PrevHash != prevHash || e2[i].EntryHash != refComputeEntryHash(e2[i]) {
			t.Fatalf("E2[%d] hash chain broken after reopen", i)
		}
		if !entriesEqual(e2[i], want[i]) {
			t.Fatalf("E2[%d] mismatch:\n got=%+v\nwant=%+v", i, e2[i], want[i])
		}
		prevHash = e2[i].EntryHash
	}
}

// TestLogReplayRealDiskSync deterministically verifies ledger durability and fail-closed replay
// on real filesystem-backed temp storage (t.TempDir) including >64KB entries, CRLF torn tails,
// missing trailing newlines, and hash/sequence integrity violations.
func TestLogReplayRealDiskSync(t *testing.T) {
	cases := []struct {
		name      string
		raw       []byte
		wantError bool
	}{
		{name: "clean_multi", raw: synthesizeStructuredChain(t, []byte{4, 0, 1, 2, 3, 4}, false, 0, 0)},
		{name: "large_over_64kb", raw: synthesizeStructuredChain(t, []byte{2, 2, 5, 0}, true, 0, 0)},
		{name: "torn_tail", raw: synthesizeStructuredChain(t, []byte{3, 0, 2, 4, 5}, false, 1, 17)},
		{name: "missing_trailing_nl", raw: synthesizeStructuredChain(t, []byte{2, 0, 3, 5}, false, 2, 0)},
		{name: "crlf_torn_tail", raw: synthesizeStructuredChain(t, []byte{2, 1, 2, 4}, false, 4, 3)},
		{name: "corrupt_terminated_tail", raw: synthesizeStructuredChain(t, []byte{2, 0, 1, 2}, false, 3, 0), wantError: true},
		{name: "tampered_entry_hash", raw: synthesizeStructuredChain(t, []byte{3, 0, 1, 2, 4}, false, 5, 1), wantError: true},
		{name: "broken_prev_hash", raw: synthesizeStructuredChain(t, []byte{3, 0, 1, 2, 4}, false, 6, 2), wantError: true},
		{name: "non_monotonic_seq", raw: synthesizeStructuredChain(t, []byte{3, 0, 1, 2, 4}, false, 7, 2), wantError: true},
		{name: "mid_file_corrupt", raw: synthesizeStructuredChain(t, []byte{3, 0, 1, 2, 4}, false, 8, 0), wantError: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if mustFailClosedLedger(tc.raw) != tc.wantError {
				t.Fatalf("oracle mismatch for %s: got %v, want %v", tc.name, !tc.wantError, tc.wantError)
			}
			checkLogReplayInvariants(t, dir, tc.raw)
			if !tc.wantError {
				rawAfter, err := os.ReadFile(filepath.Join(dir, "ledger.jsonl"))
				if err != nil {
					t.Fatal(err)
				}
				if !strings.HasSuffix(string(rawAfter), "\n") {
					t.Fatalf("ledger.jsonl missing trailing newline after append")
				}
			}
		})
	}
}

func FuzzLogReplay(f *testing.F) {
	validMulti := buildSeedLedger(f, []aioslog.Entry{
		{
			Kind:       aioslog.KindFact,
			TaskID:     "g-1",
			BaseState:  "base-0",
			Summary:    "verified initial state",
			Provenance: "sha-fact-1",
			TaintLevel: 0,
		},
		{
			Kind:       aioslog.KindScar,
			TaskID:     "g-1",
			BaseState:  "base-0",
			DiffDigest: "diff-bad",
			Summary:    "rejected dirty branch",
		},
		{
			Kind:       aioslog.KindCommitted,
			TaskID:     "g-1",
			TxID:       "tx-1",
			WalTxID:    "tree-1001",
			Revision:   "r1",
			BaseState:  "base-1",
			ApprovalID: "apv-1",
			Status:     "COMMITTED",
			Summary:    "committed with wal",
			Obligations: []aioslog.CommittedObligation{
				{
					ActionID:       "act-1-abcd",
					Connector:      "email",
					Operation:      "send",
					Target:         "ops@example.com",
					SlotKey:        "slot-1",
					PayloadSHA256:  "deadbeef",
					PayloadB64:     base64.StdEncoding.EncodeToString([]byte("hello")),
					ProposalDigest: "prop-1",
					JudgeID:        "judge-1",
					ProofSigHex:    "psig",
					RingID:         "ring-1",
					SealSigHex:     "ssig",
					PolicyVersion:  "policy-v3.1",
					DisplayDigest:  "disp-1",
				},
			},
		},
		{
			Kind:       aioslog.KindCommitted,
			TaskID:     "g-1",
			TxID:       "tx-2",
			Revision:   "r2",
			BaseState:  "base-1",
			ApprovalID: "apv-2",
			Status:     "COMMITTED",
			Summary:    "draft-only commit without WalTxID",
		},
		{
			Kind:      aioslog.KindPointA,
			ActionID:  "act-1-abcd",
			SlotKey:   "slot-1",
			SlotKnown: true,
			Status:    "ATTEMPTED",
			Summary:   "Point-A crossed",
		},
		{
			Kind:      aioslog.KindPointA,
			ActionID:  "act-1-abcd",
			SlotKey:   "slot-1",
			SlotKnown: true,
			Status:    "ACKED",
			Summary:   "acked ops@example.com receipt=rcpt-1",
		},
	})

	// Raw byte stream seeds (mode=0).
	f.Add(uint8(0), validMulti, uint8(0), uint16(0))
	f.Add(uint8(0), bytes.TrimSuffix(validMulti, []byte("\n")), uint8(0), uint16(0))
	f.Add(uint8(0), append(append([]byte(nil), validMulti...), []byte(`{"seq":7,"kind":"fact","summary":"torn-crash`)...), uint8(0), uint16(0))
	crlfValid := bytes.ReplaceAll(validMulti, []byte("\n"), []byte("\r\n"))
	f.Add(uint8(0), append(append([]byte(nil), crlfValid...), []byte(`{"seq":7,"torn`)...), uint8(0), uint16(0))
	firstNL := bytes.IndexByte(validMulti, '\n')
	midCorrupt := append(append([]byte(nil), validMulti[:firstNL+1]...), []byte("{corrupt-mid-line\n")...)
	midCorrupt = append(midCorrupt, validMulti[firstNL+1:]...)
	f.Add(uint8(0), midCorrupt, uint8(0), uint16(0))
	f.Add(uint8(0), bytes.Replace(validMulti, []byte("verified initial state"), []byte("tampered initial state"), 1), uint8(0), uint16(0))
	f.Add(uint8(0), buildSeedLedger(f, []aioslog.Entry{
		{Kind: aioslog.KindFact, Summary: "ok"},
		{Kind: aioslog.KindFact, Summary: "broken-prev", PrevHash: "forged-prev"},
	}), uint8(0), uint16(0))
	f.Add(uint8(0), buildSeedLedger(f, []aioslog.Entry{
		{Seq: 1, Kind: aioslog.KindFact, Summary: "first"},
		{Seq: 1, Kind: aioslog.KindFact, Summary: "duplicate-seq"},
	}), uint8(0), uint16(0))
	f.Add(uint8(0), buildSeedLedger(f, []aioslog.Entry{
		{Seq: 5, Kind: aioslog.KindFact, Summary: "skipped-seq"},
	}), uint8(0), uint16(0))
	f.Add(uint8(0), append(append([]byte(nil), validMulti...), []byte("\n\n\x00\x00")...), uint8(0), uint16(0))
	f.Add(uint8(0), append(append([]byte(nil), validMulti...), []byte("\x00\n")...), uint8(0), uint16(0))
	f.Add(uint8(0), []byte("\n\n\r\n"), uint8(0), uint16(0))
	f.Add(uint8(0), []byte(`{"seq":1,"partial`), uint8(0), uint16(0))
	f.Add(uint8(0), buildSeedLedger(f, []aioslog.Entry{
		{
			SchemaVersion: 4,
			Kind:          aioslog.KindBudget,
			TaskID:        "g-budget",
			Summary:       "budget initialized",
			Budget: &aioslog.BudgetEvent{
				Op:                "init",
				ContractDigest:    "contract-1",
				MaxSteps:          10,
				MaxTokens:         4096,
				MaxCostMicros:     1000,
				MaxWallTimeNS:     60_000_000_000,
				MaxDiskBytes:      1024 * 1024,
				StartedAtUnixNano: 1700000000000000000,
				DeadlineUnixNano:  1700000060000000000,
			},
		},
		{
			SchemaVersion: 4,
			Kind:          aioslog.KindBudget,
			TaskID:        "g-budget",
			Summary:       "budget halted",
			Budget: &aioslog.BudgetEvent{
				Op:         "halt",
				StepID:     "step-1",
				Steps:      1,
				Tokens:     128,
				CostMicros: 42,
				DiskBytes:  1024,
				HaltReason: "max_steps",
			},
		},
	}), uint8(0), uint16(0))
	downgradeBudget := buildSeedLedger(f, []aioslog.Entry{
		{
			SchemaVersion: 3,
			Kind:          aioslog.KindFact,
			TaskID:        "g-budget",
			Summary:       "schema-downgrade-budget",
		},
	})
	downgradeBudget = bytes.Replace(downgradeBudget, []byte(`"summary":"schema-downgrade-budget"`), []byte(`"summary":"schema-downgrade-budget","budget":{}`), 1)
	f.Add(uint8(0), downgradeBudget, uint8(0), uint16(0))

	// Structured valid SHA-256 chain seeds across all mutation kinds (mode=1).
	// >64KB line handling is deterministically covered on real disk in TestLogReplayRealDiskSync/large_over_64kb.
	for mk := uint8(0); mk < 9; mk++ {
		f.Add(uint8(1), []byte{5, 0, 1, 2, 3, 4, 5}, mk, uint16(19))
	}

	f.Fuzz(func(t *testing.T, mode uint8, raw []byte, mutKind uint8, mutPos uint16) {
		if len(raw) > 8192 {
			raw = raw[:8192]
		}
		dir, cleanup := fuzzScratchDir(t, "aionos-log-fuzz-*")
		defer cleanup()

		data := raw
		if mode%2 == 1 {
			data = synthesizeStructuredChain(t, raw, false, mutKind, mutPos)
		}
		checkLogReplayInvariants(t, dir, data)
	})
}
