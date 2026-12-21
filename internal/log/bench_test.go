package log

import (
	"path/filepath"
	"testing"
)

func BenchmarkLedgerAppend(b *testing.B) {
	l, err := Open(filepath.Join(b.TempDir(), "ledger.jsonl"))
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = l.Close() }()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := l.Append(Entry{Kind: KindFact, Summary: "bench fact"}); err != nil {
			b.Fatal(err)
		}
	}
}
