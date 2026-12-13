package log_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	aioslog "github.com/hi-donzy/aionos/internal/log"
)

func TestLogCrashRecovery_TornTailAndHashChainTamper(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ledger.jsonl")
	l, err := aioslog.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.RecordFact("t1", "b1", "fact one", "sha1", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := l.RecordScar("t1", "b1", "d1", "scar one"); err != nil {
		t.Fatal(err)
	}

	// Concurrent open while still locked MUST fail closed with ErrLedgerLocked.
	if _, err := aioslog.Open(p); err == nil {
		t.Fatalf("expected concurrent Open on locked ledger to fail")
	}
	_ = l.Close()

	// Simulate sudden power loss mid-append leaving a torn JSON tail line!
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"seq":3,"kind":"fact","summary":"half-written-power-loss`)
	_ = f.Close()

	// Reopening must cleanly recover the 2 committed entries, truncate torn tail, and accept seq 3!
	reopened, err := aioslog.Open(p)
	if err != nil {
		t.Fatalf("expected clean torn-tail recovery, got error: %v", err)
	}
	if reopened.Len() != 2 {
		t.Fatalf("expected 2 recovered entries, got %d", reopened.Len())
	}
	e3, err := reopened.RecordFact("t1", "b2", "post-crash fact", "sha3", 1)
	if err != nil || e3.Seq != 3 {
		t.Fatalf("expected clean post-recovery seq=3 append, got seq=%d err=%v", e3.Seq, err)
	}

	_ = reopened.Close()

	// Tampering with an earlier entry's summary MUST be caught by SHA-256 hash chain verification!
	raw, _ := os.ReadFile(p)
	tampered := strings.Replace(string(raw), "fact one", "fact EVIL", 1)
	_ = os.WriteFile(p, []byte(tampered), 0o600)
	if _, err := aioslog.Open(p); err == nil {
		t.Fatalf("expected tampered hash chain to be rejected by Open()")
	}
}

func TestLogAppendAfterCloseFailsClosedAndPreservesChain(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ledger.jsonl")
	l, err := aioslog.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.RecordFact("t1", "b1", "before close", "sha1", 0); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("first Close failed: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("second Close (idempotent) failed: %v", err)
	}

	beforeBytes, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := l.Append(aioslog.Entry{Kind: aioslog.KindFact, Summary: "post-close"}); !errors.Is(err, aioslog.ErrLedgerClosed) {
		t.Fatalf("Append after Close = %v, want ErrLedgerClosed", err)
	}
	if _, err := l.RecordFact("t1", "b1", "post-close fact", "sha2", 0); !errors.Is(err, aioslog.ErrLedgerClosed) {
		t.Fatalf("RecordFact after Close = %v, want ErrLedgerClosed", err)
	}
	if _, err := l.RecordScar("t1", "b1", "d1", "post-close scar"); !errors.Is(err, aioslog.ErrLedgerClosed) {
		t.Fatalf("RecordScar after Close = %v, want ErrLedgerClosed", err)
	}

	afterBytes, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeBytes, afterBytes) {
		t.Fatalf("ledger.jsonl modified by post-close Append")
	}

	reopened, err := aioslog.Open(p)
	if err != nil {
		t.Fatalf("reopen after blocked post-close appends failed: %v", err)
	}
	defer reopened.Close()
	if reopened.Len() != 1 {
		t.Fatalf("reopened Len() = %d, want 1", reopened.Len())
	}
	e2, err := reopened.RecordFact("t1", "b2", "after reopen", "sha2", 0)
	if err != nil || e2.Seq != 2 {
		t.Fatalf("post-reopen append failed: seq=%d err=%v", e2.Seq, err)
	}
}
