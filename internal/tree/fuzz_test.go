package tree_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hi-donzy/aionos/internal/tree"
)

// FuzzTreeCommitPathTraversal bombards Tree.Commit with adversarial file paths,
// asserting that no diff can ever write or delete outside baseDir.
func FuzzTreeCommitPathTraversal(f *testing.F) {
	f.Add("../escape.txt")
	f.Add("../../etc/passwd")
	f.Add("/tmp/abs-escape.txt")
	f.Add("sub/../../escape.txt")
	f.Add("safe/ok.txt")
	f.Add("a\\..\\..\\win-escape.txt")

	f.Fuzz(func(t *testing.T, relPath string) {
		root := t.TempDir()
		baseDir := filepath.Join(root, "base")
		workDir := filepath.Join(root, "work")
		sentinel := filepath.Join(root, "escape.txt")
		_ = os.WriteFile(sentinel, []byte("untouched"), 0o600)

		st, err := tree.New(baseDir, workDir)
		if err != nil {
			t.Fatal(err)
		}
		base := st.CurrentBase()
		_, _ = st.Commit(base, []tree.FileDiff{
			{Path: relPath, Op: "add", SHA256: "deadbeef", Data: []byte("pwned")},
		})

		// Verify sentinel outside baseDir was NEVER modified!
		data, err := os.ReadFile(sentinel)
		if err != nil || string(data) != "untouched" {
			t.Fatalf("CRITICAL: path traversal %q modified file outside baseDir!", relPath)
		}
		// Verify no unexpected files were created directly in parent root dir!
		entries, _ := os.ReadDir(root)
		for _, e := range entries {
			if e.Name() != "base" && e.Name() != "work" && e.Name() != "escape.txt" {
				t.Fatalf("CRITICAL: path traversal %q escaped baseDir creating %q", relPath, e.Name())
			}
		}
		// Reject any path containing null bytes or clean traversal silently
		if strings.Contains(relPath, "\x00") {
			if _, err := os.Stat(filepath.Join(baseDir, "pwned")); err == nil {
				t.Fatalf("unexpected file from null-byte path")
			}
		}
	})
}
