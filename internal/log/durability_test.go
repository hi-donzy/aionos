package log

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf8"
)

type failCloseFile struct {
	*os.File
	closeErr error
}

func (f *failCloseFile) Close() error {
	_ = f.File.Close()
	return f.closeErr
}

func TestAppend_PostSyncCloseErrorPreservesDurableEntry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	lg, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}

	origOpen := lg.openAppend
	injected := true
	lg.openAppend = func(p string) (appendFile, error) {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, err
		}
		if injected {
			injected = false
			return &failCloseFile{File: f, closeErr: errors.New("injected close EIO")}, nil
		}
		return f, nil
	}

	e1, err := lg.Append(Entry{
		Kind:      KindCommitted,
		TaskID:    "goal-1",
		TxID:      "tx-1",
		Revision:  "r1",
		BaseState: "abc123",
		Status:    "COMMITTED",
		Summary:   "durable commit despite close error",
	})
	if err != nil {
		t.Fatalf("expected Append to succeed after Write+Sync despite Close error, got: %v", err)
	}
	if e1.Seq != 1 {
		t.Fatalf("expected seq 1, got %d", e1.Seq)
	}
	if lg.Len() != 1 {
		t.Fatalf("expected in-memory len 1, got %d", lg.Len())
	}

	// Restore normal open and append a second entry to verify hash chain continuity.
	lg.openAppend = origOpen
	e2, err := lg.RecordFact("goal-1", "abc123", "follow-up fact", "prov-1", 0)
	if err != nil {
		t.Fatalf("follow-up Append failed: %v", err)
	}
	if e2.Seq != 2 || e2.PrevHash != e1.EntryHash {
		t.Fatalf("broken chain after close error: e2.Seq=%d e2.PrevHash=%s want %s", e2.Seq, e2.PrevHash, e1.EntryHash)
	}
	if err := lg.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("Open replay failed: %v", err)
	}
	defer reopened.Close()
	if reopened.Len() != 2 {
		t.Fatalf("expected 2 replayed entries, got %d", reopened.Len())
	}
}

func TestAppend_NonUTF8SummaryReplaysCleanly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	lg, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}

	rawSummary := string([]byte{'o', 'u', 't', '=', 0xff, 0xfe, 0x80, '-', 'o', 'k', 0xc3, 0x28})
	e1, err := lg.Append(Entry{
		Kind:    KindWAL,
		TaskID:  "goal-" + string([]byte{0xff}),
		Status:  "CRON_verified",
		Summary: rawSummary,
		Obligations: []CommittedObligation{
			{
				ActionID: "act-1",
				Target:   "host-" + string([]byte{0xfe}),
			},
		},
	})
	if err != nil {
		t.Fatalf("Append with non-UTF-8 bytes failed: %v", err)
	}
	if !utf8.ValidString(e1.Summary) {
		t.Fatalf("expected normalized valid UTF-8 summary, got %q", e1.Summary)
	}
	if err := lg.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("Open replay failed for non-UTF-8 entry: %v", err)
	}
	defer reopened.Close()
	entries := reopened.List()
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	if entries[0].EntryHash != e1.EntryHash {
		t.Fatalf("hash mismatch on replay: got %s want %s", entries[0].EntryHash, e1.EntryHash)
	}
}
