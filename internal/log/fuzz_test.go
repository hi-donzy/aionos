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
	"testing"
	"time"

	aioslog "github.com/hi-donzy/aionos/internal/log"
)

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
		if e.Seq != expectedSeq || e.PrevHash != prevHash || e.EntryHash != refComputeEntryHash(e) {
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

	// 1. Valid multi-entry JSONL ledger.
	f.Add(validMulti)
	// 2. Valid ledger missing final trailing newline.
	f.Add(bytes.TrimSuffix(validMulti, []byte("\n")))
	// 3. Valid ledger with trailing incomplete non-newline crash fragment.
	f.Add(append(append([]byte(nil), validMulti...), []byte(`{"seq":7,"kind":"fact","summary":"torn-crash`)...))
	// 4. Valid CRLF ledger with trailing torn fragment.
	crlfValid := bytes.ReplaceAll(validMulti, []byte("\n"), []byte("\r\n"))
	f.Add(append(append([]byte(nil), crlfValid...), []byte(`{"seq":7,"torn`)...))
	// 5. Mid-file corrupted JSON followed by valid line.
	firstNL := bytes.IndexByte(validMulti, '\n')
	midCorrupt := append(append([]byte(nil), validMulti[:firstNL+1]...), []byte("{corrupt-mid-line\n")...)
	midCorrupt = append(midCorrupt, validMulti[firstNL+1:]...)
	f.Add(midCorrupt)
	// 6. Tampered EntryHash.
	f.Add(bytes.Replace(validMulti, []byte("verified initial state"), []byte("tampered initial state"), 1))
	// 7. Broken PrevHash (forged entry 2 with bad prev_hash but valid self-hash).
	badPrev := buildSeedLedger(f, []aioslog.Entry{
		{Kind: aioslog.KindFact, Summary: "ok"},
		{Kind: aioslog.KindFact, Summary: "broken-prev", PrevHash: "forged-prev"},
	})
	f.Add(badPrev)
	// 8. Duplicate / non-monotonic Seq (valid hash for Seq=1 repeated).
	dupSeq := buildSeedLedger(f, []aioslog.Entry{
		{Seq: 1, Kind: aioslog.KindFact, Summary: "first"},
		{Seq: 1, Kind: aioslog.KindFact, Summary: "duplicate-seq"},
	})
	f.Add(dupSeq)
	// 9. Skipped Seq (Seq=5 on first entry with valid hash).
	skipSeq := buildSeedLedger(f, []aioslog.Entry{
		{Seq: 5, Kind: aioslog.KindFact, Summary: "skipped-seq"},
	})
	f.Add(skipSeq)
	// 10. Trailing NUL bytes (unterminated vs newline-terminated) and blank lines.
	f.Add(append(append([]byte(nil), validMulti...), []byte("\n\n\x00\x00")...))
	f.Add(append(append([]byte(nil), validMulti...), []byte("\x00\n")...))
	f.Add([]byte("\n\n\r\n"))
	f.Add([]byte(`{"seq":1,"partial`))

	f.Fuzz(func(t *testing.T, data []byte) {
		p := filepath.Join(t.TempDir(), "ledger.jsonl")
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
	})
}
