package log_test

import (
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
