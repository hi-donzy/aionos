package tree

import (
	"os"
	"path/filepath"
	"testing"
)

func BenchmarkTreeForkAndExtractDiff(b *testing.B) {
	baseDir := b.TempDir()
	if err := os.WriteFile(filepath.Join(baseDir, "app.txt"), []byte("v1\n"), 0o644); err != nil {
		b.Fatal(err)
	}
	st, err := New(baseDir, b.TempDir())
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		branch, err := st.Fork("bench-branch", "dev")
		if err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(branch.WorkDir, "app.txt"), []byte("v2\n"), 0o644); err != nil {
			b.Fatal(err)
		}
		if _, _, err := st.ExtractDiff("bench-branch"); err != nil {
			b.Fatal(err)
		}
	}
}
