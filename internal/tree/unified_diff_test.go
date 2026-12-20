package tree

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func shaHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestComputeUnifiedDiff_AddModifyDeleteAndHunks(t *testing.T) {
	// 1. Add
	uAdd, adds, dels := ComputeUnifiedDiff("add", "src/new.txt", nil, []byte("alpha\nbeta\n"))
	if adds != 2 || dels != 0 {
		t.Fatalf("add counts = (+%d/-%d), want (+2/-0)", adds, dels)
	}
	wantAdd := "--- /dev/null\n+++ b/src/new.txt\n@@ -0,0 +1,2 @@\n+alpha\n+beta\n"
	if uAdd != wantAdd {
		t.Fatalf("add unified mismatch:\ngot:\n%s\nwant:\n%s", uAdd, wantAdd)
	}

	// 2. Delete
	uDel, adds, dels := ComputeUnifiedDiff("delete", "src/old.txt", []byte("one\ntwo\nthree\n"), nil)
	if adds != 0 || dels != 3 {
		t.Fatalf("delete counts = (+%d/-%d), want (+0/-3)", adds, dels)
	}
	wantDel := "--- a/src/old.txt\n+++ /dev/null\n@@ -1,3 +0,0 @@\n-one\n-two\n-three\n"
	if uDel != wantDel {
		t.Fatalf("delete unified mismatch:\ngot:\n%s\nwant:\n%s", uDel, wantDel)
	}

	// 3. Modify with two separated hunks (> 6 unchanged lines apart -> 2 hunks with 3 lines context each)
	var oldBuf, newBuf strings.Builder
	for i := 1; i <= 15; i++ {
		fmt.Fprintf(&oldBuf, "line-%02d\n", i)
		switch i {
		case 2:
			fmt.Fprintf(&newBuf, "line-02-changed\n")
		case 14:
			fmt.Fprintf(&newBuf, "line-14-changed\nline-14-extra\n")
		default:
			fmt.Fprintf(&newBuf, "line-%02d\n", i)
		}
	}
	uMod, adds, dels := ComputeUnifiedDiff("modify", "src/main.go", []byte(oldBuf.String()), []byte(newBuf.String()))
	if adds != 3 || dels != 2 {
		t.Fatalf("modify counts = (+%d/-%d), want (+3/-2)", adds, dels)
	}
	if !strings.HasPrefix(uMod, "--- a/src/main.go\n+++ b/src/main.go\n") {
		t.Fatalf("unexpected modify header:\n%s", uMod)
	}
	if strings.Count(uMod, "\n@@ ") != 2 {
		t.Fatalf("expected 2 separated hunks, got:\n%s", uMod)
	}
	if !strings.Contains(uMod, "@@ -1,5 +1,5 @@\n line-01\n-line-02\n+line-02-changed\n line-03\n line-04\n line-05\n") {
		t.Fatalf("first hunk mismatch:\n%s", uMod)
	}
	if !strings.Contains(uMod, "@@ -11,5 +11,6 @@\n line-11\n line-12\n line-13\n-line-14\n+line-14-changed\n+line-14-extra\n line-15\n") {
		t.Fatalf("second hunk mismatch:\n%s", uMod)
	}

	// 4. No trailing newline marker
	uNoNL, adds, dels := ComputeUnifiedDiff("modify", "a.txt", []byte("a\nb"), []byte("a\nb\n"))
	if adds != 1 || dels != 1 {
		t.Fatalf("no-newline counts = (+%d/-%d), want (+1/-1)", adds, dels)
	}
	if !strings.Contains(uNoNL, "\\ No newline at end of file\n") {
		t.Fatalf("expected no-newline marker, got:\n%s", uNoNL)
	}
}

func TestMyersDiff_RoundTripProperty(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	alphabet := []string{"a\n", "b\n", "c\n", "d\n", "e\n", "f"}

	for trial := 0; trial < 300; trial++ {
		n := rng.Intn(30)
		m := rng.Intn(30)
		a := make([]string, n)
		b := make([]string, m)
		for i := range a {
			a[i] = alphabet[rng.Intn(len(alphabet))]
		}
		for i := range b {
			b[i] = alphabet[rng.Intn(len(alphabet))]
		}

		ops := canonicalizeOps(myersDiff(a, b))
		var rebuiltA, rebuiltB []string
		for _, op := range ops {
			switch op.kind {
			case editEqual:
				rebuiltA = append(rebuiltA, op.line)
				rebuiltB = append(rebuiltB, op.line)
			case editDelete:
				rebuiltA = append(rebuiltA, op.line)
			case editInsert:
				rebuiltB = append(rebuiltB, op.line)
			}
		}
		if strings.Join(rebuiltA, "") != strings.Join(a, "") {
			t.Fatalf("trial %d: reconstructed A mismatch", trial)
		}
		if strings.Join(rebuiltB, "") != strings.Join(b, "") {
			t.Fatalf("trial %d: reconstructed B mismatch", trial)
		}
	}
}

func TestBuildVerifiedDiff_AddModifyDeleteAndBinary(t *testing.T) {
	baseDir := t.TempDir()
	workRoot := t.TempDir()

	mustWrite := func(rel string, data []byte) {
		t.Helper()
		full := filepath.Join(baseDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("src/main.go", []byte("package main\n\nfunc main() {\n\tprintln(\"v1\")\n}\n"))
	mustWrite("obsolete.txt", []byte("bye1\nbye2\n"))
	mustWrite("assets/icon.bin", []byte{0x89, 'P', 'N', 'G', 0x00, 0x01, 0x02})

	st, err := New(baseDir, workRoot)
	if err != nil {
		t.Fatal(err)
	}
	baseHash := st.CurrentBase()
	rev := st.CurrentRevision()

	newMain := []byte("package main\n\nfunc main() {\n\tprintln(\"v2\")\n\tprintln(\"extra\")\n}\n")
	addedText := []byte("hello\nworld\n")
	newInvalidUTF8 := []byte{0xff, 0xfe, 0xfd, 'a'}

	diffs := []FileDiff{
		{Path: "src/main.go", Op: "modify", SHA256: shaHex(newMain), Data: newMain},
		{Path: "obsolete.txt", Op: "delete"},
		{Path: "docs/new.md", Op: "add", SHA256: shaHex(addedText), Data: addedText},
		{Path: "assets/icon.bin", Op: "modify", SHA256: shaHex(newInvalidUTF8), Data: newInvalidUTF8},
	}
	digest := ComputeDiffDigest(baseHash, diffs)

	vd, err := st.BuildVerifiedDiff("branch-1", rev, baseHash, digest, "prop-1", diffs, 0)
	if err != nil {
		t.Fatalf("BuildVerifiedDiff failed: %v", err)
	}
	if vd.BranchID != "branch-1" || vd.Revision != rev || vd.Base != baseHash || vd.DiffDigest != digest || vd.ProposalDigest != "prop-1" {
		t.Fatalf("unexpected header metadata: %+v", vd)
	}
	if vd.TotalFiles != 4 || vd.Truncated {
		t.Fatalf("total_files=%d truncated=%v, want 4/false", vd.TotalFiles, vd.Truncated)
	}
	// Sorted path order: assets/icon.bin, docs/new.md, obsolete.txt, src/main.go
	wantOrder := []string{"assets/icon.bin", "docs/new.md", "obsolete.txt", "src/main.go"}
	for i, wantPath := range wantOrder {
		if vd.Files[i].Path != wantPath {
			t.Fatalf("files[%d].Path = %q, want %q", i, vd.Files[i].Path, wantPath)
		}
	}

	// Binary check
	binFile := vd.Files[0]
	if !binFile.Binary || binFile.Unified != "" || binFile.Note != "binary file" || binFile.OldSize != 7 || binFile.NewSize != 4 || binFile.SHA256 != shaHex(newInvalidUTF8) {
		t.Fatalf("unexpected binary file entry: %+v", binFile)
	}

	// Add check
	addFile := vd.Files[1]
	if addFile.Op != "add" || addFile.OldSize != 0 || addFile.NewSize != int64(len(addedText)) || addFile.Additions != 2 || addFile.Deletions != 0 {
		t.Fatalf("unexpected add file entry: %+v", addFile)
	}

	// Delete check
	delFile := vd.Files[2]
	if delFile.Op != "delete" || delFile.SHA256 != "" || delFile.OldSize != 10 || delFile.NewSize != 0 || delFile.Additions != 0 || delFile.Deletions != 2 {
		t.Fatalf("unexpected delete file entry: %+v", delFile)
	}

	// Modify check
	modFile := vd.Files[3]
	if modFile.Op != "modify" || modFile.Additions != 2 || modFile.Deletions != 1 || !strings.Contains(modFile.Unified, "+	println(\"extra\")\n") {
		t.Fatalf("unexpected modify file entry: %+v", modFile)
	}
	if vd.TotalAdditions != 4 || vd.TotalDeletions != 3 {
		t.Fatalf("totals = (+%d/-%d), want (+4/-3)", vd.TotalAdditions, vd.TotalDeletions)
	}
}

func TestBuildVerifiedDiff_BoundedTruncationAndLargeFileCaps(t *testing.T) {
	baseDir := t.TempDir()
	workRoot := t.TempDir()

	st, err := New(baseDir, workRoot)
	if err != nil {
		t.Fatal(err)
	}
	baseHash := st.CurrentBase()

	// 1. maxBytes truncation across multiple files preserves all file entries & DiffDigest.
	f1 := []byte(strings.Repeat("alpha-line-content\n", 10))
	f2 := []byte(strings.Repeat("beta-line-content\n", 10))
	f3 := []byte(strings.Repeat("gamma-line-content\n", 10))
	diffs := []FileDiff{
		{Path: "c.txt", Op: "add", SHA256: shaHex(f3), Data: f3},
		{Path: "a.txt", Op: "add", SHA256: shaHex(f1), Data: f1},
		{Path: "b.txt", Op: "add", SHA256: shaHex(f2), Data: f2},
	}
	digest := ComputeDiffDigest(baseHash, diffs)

	const budget = 120
	vd, err := st.BuildVerifiedDiff("b-trunc", "r0", baseHash, digest, "prop-t", diffs, budget)
	if err != nil {
		t.Fatalf("BuildVerifiedDiff truncated failed: %v", err)
	}
	if !vd.Truncated || vd.TotalFiles != 3 || len(vd.Files) != 3 || vd.DiffDigest != digest {
		t.Fatalf("unexpected truncated response: truncated=%v total=%d len=%d digest=%s", vd.Truncated, vd.TotalFiles, len(vd.Files), vd.DiffDigest)
	}
	totalUnified := 0
	for i, wantPath := range []string{"a.txt", "b.txt", "c.txt"} {
		if vd.Files[i].Path != wantPath {
			t.Fatalf("files[%d].Path = %q, want %q", i, vd.Files[i].Path, wantPath)
		}
		totalUnified += len(vd.Files[i].Unified)
	}
	if totalUnified > budget {
		t.Fatalf("total unified bytes %d exceeded budget %d", totalUnified, budget)
	}
	if !vd.Files[0].Truncated || !vd.Files[1].Truncated || !vd.Files[2].Truncated {
		t.Fatalf("expected files to be marked truncated: %+v", vd.Files)
	}

	// 2. Per-file size cap (> 256 KiB) and line-count cap (> 4000 lines)
	oversizedBytes := bytes.Repeat([]byte("a"), MaxFileDiffBytes+64)
	manyLines := bytes.Repeat([]byte("x\n"), MaxFileDiffLines+10)
	smallFile := []byte("ok\n")
	capDiffs := []FileDiff{
		{Path: "01-oversize.txt", Op: "add", SHA256: shaHex(oversizedBytes), Data: oversizedBytes},
		{Path: "02-manylines.txt", Op: "add", SHA256: shaHex(manyLines), Data: manyLines},
		{Path: "03-small.txt", Op: "add", SHA256: shaHex(smallFile), Data: smallFile},
	}
	capDigest := ComputeDiffDigest(baseHash, capDiffs)
	vdCap, err := st.BuildVerifiedDiff("b-cap", "r0", baseHash, capDigest, "prop-cap", capDiffs, HardMaxDiffBytes+9999)
	if err != nil {
		t.Fatalf("BuildVerifiedDiff cap failed: %v", err)
	}
	if !vdCap.Truncated || len(vdCap.Files) != 3 {
		t.Fatalf("expected truncated=true and 3 files: %+v", vdCap)
	}
	if !vdCap.Files[0].Truncated || vdCap.Files[0].Unified != "" || vdCap.Files[0].Note == "" {
		t.Fatalf("expected oversized file truncated: %+v", vdCap.Files[0])
	}
	if !vdCap.Files[1].Truncated || vdCap.Files[1].Unified != "" || vdCap.Files[1].Note == "" {
		t.Fatalf("expected many-lines file truncated: %+v", vdCap.Files[1])
	}
	if vdCap.Files[2].Truncated || !strings.Contains(vdCap.Files[2].Unified, "+ok\n") {
		t.Fatalf("expected small sibling file to still render cleanly: %+v", vdCap.Files[2])
	}
}

func TestBuildVerifiedDiff_FailClosedIntegrityDriftAndSymlinkRejection(t *testing.T) {
	baseDir := t.TempDir()
	workRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(baseDir, "a.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	st, err := New(baseDir, workRoot)
	if err != nil {
		t.Fatal(err)
	}
	baseHash := st.CurrentBase()
	newBytes := []byte("v2\n")
	validDiffs := []FileDiff{{Path: "a.txt", Op: "modify", SHA256: shaHex(newBytes), Data: newBytes}}
	validDigest := ComputeDiffDigest(baseHash, validDiffs)

	// 1. Tampered FileDiff.Data -> ErrDiffDigestMismatch
	tamperedData := []FileDiff{{Path: "a.txt", Op: "modify", SHA256: shaHex(newBytes), Data: []byte("tampered\n")}}
	if _, err := st.BuildVerifiedDiff("b1", "r0", baseHash, validDigest, "p", tamperedData, 0); !errors.Is(err, ErrDiffDigestMismatch) {
		t.Fatalf("tampered data err = %v, want ErrDiffDigestMismatch", err)
	}

	// 2. Tampered DiffDigest -> ErrDiffDigestMismatch
	if _, err := st.BuildVerifiedDiff("b1", "r0", baseHash, "deadbeef", "p", validDiffs, 0); !errors.Is(err, ErrDiffDigestMismatch) {
		t.Fatalf("tampered digest err = %v, want ErrDiffDigestMismatch", err)
	}

	// 3. Revision mismatch -> ErrBaseDriftConflict
	if _, err := st.BuildVerifiedDiff("b1", "r9", baseHash, validDigest, "p", validDiffs, 0); !errors.Is(err, ErrBaseDriftConflict) {
		t.Fatalf("revision mismatch err = %v, want ErrBaseDriftConflict", err)
	}

	// 4. Unsafe diff paths -> ErrUnsafeDiffPath
	for _, badPath := range []string{"/etc/passwd", "../evil", "a/../b.txt", "./a.txt", "a//b.txt", `a\b.txt`, "."} {
		bad := []FileDiff{{Path: badPath, Op: "add", SHA256: shaHex(newBytes), Data: newBytes}}
		if _, err := st.BuildVerifiedDiff("b1", "r0", baseHash, ComputeDiffDigest(baseHash, bad), "p", bad, 0); !errors.Is(err, ErrUnsafeDiffPath) {
			t.Fatalf("bad path %q err = %v, want ErrUnsafeDiffPath", badPath, err)
		}
	}

	// 5. Out-of-band edit to baseDir -> ErrBaseDriftConflict
	if err := os.WriteFile(filepath.Join(baseDir, "a.txt"), []byte("out-of-band\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := st.BuildVerifiedDiff("b1", "r0", baseHash, validDigest, "p", validDiffs, 0); !errors.Is(err, ErrBaseDriftConflict) {
		t.Fatalf("out-of-band baseDir edit err = %v, want ErrBaseDriftConflict", err)
	}

	// 6. Symlink component inside baseDir (both file symlink and parent directory symlink) -> ErrUnsafeDiffPath
	symBase := t.TempDir()
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(symBase, "link.txt")); err != nil {
		t.Fatal(err)
	}
	stSym, err := New(symBase, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	symBaseHash := stSym.CurrentBase()
	symDiffs := []FileDiff{{Path: "link.txt", Op: "modify", SHA256: shaHex(newBytes), Data: newBytes}}
	if _, err := stSym.BuildVerifiedDiff("b-sym", "r0", symBaseHash, ComputeDiffDigest(symBaseHash, symDiffs), "p", symDiffs, 0); !errors.Is(err, ErrUnsafeDiffPath) {
		t.Fatalf("symlink file err = %v, want ErrUnsafeDiffPath", err)
	}

	// Parent directory symlink component must also be rejected by readBaseFileSafe.
	symDirBase := t.TempDir()
	if err := os.Symlink(outsideDir, filepath.Join(symDirBase, "linked-dir")); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(symDirBase)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if _, err := readBaseFileSafe(root, "linked-dir/secret.txt", shaHex([]byte("secret\n")), MaxFileDiffBytes); !errors.Is(err, ErrUnsafeDiffPath) {
		t.Fatalf("symlink parent dir err = %v, want ErrUnsafeDiffPath", err)
	}
}

func TestBuildVerifiedDiff_OversizedBaseFileAndEmptyDiff(t *testing.T) {
	baseDir := t.TempDir()
	workRoot := t.TempDir()

	bigText := bytes.Repeat([]byte("line\n"), (MaxFileDiffBytes/5)+50)
	bigBin := append(bytes.Repeat([]byte("a"), MaxFileDiffBytes+32), 0x00, 'z')
	if err := os.WriteFile(filepath.Join(baseDir, "big.txt"), bigText, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "big.bin"), bigBin, 0o644); err != nil {
		t.Fatal(err)
	}

	st, err := New(baseDir, workRoot)
	if err != nil {
		t.Fatal(err)
	}
	baseHash := st.CurrentBase()

	// Empty diff list returns non-nil empty slice.
	emptyVD, err := st.BuildVerifiedDiff("b-empty", "r0", baseHash, ComputeDiffDigest(baseHash, nil), "p0", nil, 0)
	if err != nil {
		t.Fatalf("empty BuildVerifiedDiff failed: %v", err)
	}
	if emptyVD.Files == nil || len(emptyVD.Files) != 0 || emptyVD.TotalFiles != 0 {
		t.Fatalf("unexpected empty diff: %+v", emptyVD)
	}

	// Oversized text base file -> Truncated, oversized binary base file -> Binary.
	smallNew := []byte("replaced\n")
	diffs := []FileDiff{
		{Path: "big.bin", Op: "modify", SHA256: shaHex(smallNew), Data: smallNew},
		{Path: "big.txt", Op: "modify", SHA256: shaHex(smallNew), Data: smallNew},
	}
	vd, err := st.BuildVerifiedDiff("b-big", "r0", baseHash, ComputeDiffDigest(baseHash, diffs), "p1", diffs, 0)
	if err != nil {
		t.Fatalf("oversized base BuildVerifiedDiff failed: %v", err)
	}
	if !vd.Truncated || len(vd.Files) != 2 {
		t.Fatalf("unexpected oversized result: %+v", vd)
	}
	if !vd.Files[0].Binary || vd.Files[0].Unified != "" || vd.Files[0].OldSize != int64(len(bigBin)) {
		t.Fatalf("expected big.bin classified as binary: %+v", vd.Files[0])
	}
	if !vd.Files[1].Truncated || vd.Files[1].Binary || vd.Files[1].Unified != "" || vd.Files[1].OldSize != int64(len(bigText)) {
		t.Fatalf("expected big.txt classified as truncated text: %+v", vd.Files[1])
	}
}

func TestBuildVerifiedDiff_AddCollisionAndSymlinkRejection(t *testing.T) {
	baseDir := t.TempDir()
	workRoot := t.TempDir()
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "outside.txt")
	if err := os.WriteFile(outsideFile, []byte("outside\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "existing.txt"), []byte("orig\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(baseDir, "real-dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "real-dir", "keep.txt"), []byte("keep\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(baseDir, "live-link.txt")); err != nil {
		t.Fatal(err)
	}

	st, err := New(baseDir, workRoot)
	if err != nil {
		t.Fatal(err)
	}
	baseHash := st.CurrentBase()
	payload := []byte("new-content\n")

	makeAdd := func(p string) ([]FileDiff, string) {
		ds := []FileDiff{{Path: p, Op: "add", SHA256: shaHex(payload), Data: payload}}
		return ds, ComputeDiffDigest(baseHash, ds)
	}

	// 1. Add targeting an existing regular file -> ErrBaseDriftConflict.
	ds, dig := makeAdd("existing.txt")
	if _, err := st.BuildVerifiedDiff("b-add-1", "r0", baseHash, dig, "p", ds, 0); !errors.Is(err, ErrBaseDriftConflict) {
		t.Fatalf("add over existing file err = %v, want ErrBaseDriftConflict", err)
	}

	// 2. Add targeting an existing directory -> ErrUnsafeDiffPath.
	ds, dig = makeAdd("real-dir")
	if _, err := st.BuildVerifiedDiff("b-add-2", "r0", baseHash, dig, "p", ds, 0); !errors.Is(err, ErrUnsafeDiffPath) {
		t.Fatalf("add over existing dir err = %v, want ErrUnsafeDiffPath", err)
	}

	// 3. Add targeting an existing symlink -> ErrUnsafeDiffPath.
	ds, dig = makeAdd("live-link.txt")
	if _, err := st.BuildVerifiedDiff("b-add-3", "r0", baseHash, dig, "p", ds, 0); !errors.Is(err, ErrUnsafeDiffPath) {
		t.Fatalf("add over existing symlink err = %v, want ErrUnsafeDiffPath", err)
	}

	// 4. Add targeting a path whose parent is a regular file -> ErrUnsafeDiffPath.
	ds, dig = makeAdd("existing.txt/child.txt")
	if _, err := st.BuildVerifiedDiff("b-add-4", "r0", baseHash, dig, "p", ds, 0); !errors.Is(err, ErrUnsafeDiffPath) {
		t.Fatalf("add under regular file parent err = %v, want ErrUnsafeDiffPath", err)
	}

	// 5. Add with a symlink parent directory -> ErrUnsafeDiffPath (checked directly via validateAddPathSafe).
	symDirBase := t.TempDir()
	if err := os.Symlink(outsideDir, filepath.Join(symDirBase, "sym-parent")); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(symDirBase)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := validateAddPathSafe(root, symDirBase, "sym-parent/new.txt", nil, nil, nil); !errors.Is(err, ErrUnsafeDiffPath) {
		t.Fatalf("add under symlink parent dir err = %v, want ErrUnsafeDiffPath", err)
	}

	// 6. Legitimate adds under an existing real directory and under a brand-new nested directory succeed.
	for _, validPath := range []string{"real-dir/fresh.txt", "brand-new/nested/fresh.txt"} {
		ds, dig = makeAdd(validPath)
		vd, err := st.BuildVerifiedDiff("b-add-ok", "r0", baseHash, dig, "p", ds, 0)
		if err != nil {
			t.Fatalf("valid add %q failed: %v", validPath, err)
		}
		if vd.TotalFiles != 1 || vd.Files[0].Op != "add" || vd.Files[0].Additions != 1 {
			t.Fatalf("unexpected valid add diff for %q: %+v", validPath, vd)
		}
	}
}


func TestBuildVerifiedDiff_FileDirTransitionsAndIntraDiffCollision(t *testing.T) {
	baseDir := t.TempDir()
	workRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(baseDir, "a"), []byte("old file a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(baseDir, "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "dir", "f.txt"), []byte("old dir/f\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := New(baseDir, workRoot)
	if err != nil {
		t.Fatal(err)
	}
	baseHash := st.CurrentBase()
	rev := st.CurrentRevision()

	// 1. Valid file-to-directory transition: delete "a" + add "a/b"
	newB := []byte("new file a/b\n")
	sumB := sha256.Sum256(newB)
	fileToDirDiffs := []FileDiff{
		{Path: "a", Op: "delete"},
		{Path: "a/b", Op: "add", SHA256: hex.EncodeToString(sumB[:]), Data: newB},
	}
	digest1 := ComputeDiffDigest(baseHash, fileToDirDiffs)
	vd1, err := st.BuildVerifiedDiff("f2d", rev, baseHash, digest1, "prop-1", fileToDirDiffs, 0)
	if err != nil {
		t.Fatalf("file-to-directory transition unexpectedly failed: %v", err)
	}
	if vd1.TotalFiles != 2 || vd1.TotalAdditions != 1 || vd1.TotalDeletions != 1 {
		t.Fatalf("unexpected file-to-dir stats: %+v", vd1)
	}

	// 2. Valid directory-to-file transition: delete "dir/f.txt" + add "dir"
	newDirFile := []byte("now a file\n")
	sumDir := sha256.Sum256(newDirFile)
	dirToFileDiffs := []FileDiff{
		{Path: "dir", Op: "add", SHA256: hex.EncodeToString(sumDir[:]), Data: newDirFile},
		{Path: "dir/f.txt", Op: "delete"},
	}
	digest2 := ComputeDiffDigest(baseHash, dirToFileDiffs)
	vd2, err := st.BuildVerifiedDiff("d2f", rev, baseHash, digest2, "prop-2", dirToFileDiffs, 0)
	if err != nil {
		t.Fatalf("directory-to-file transition unexpectedly failed: %v", err)
	}
	if vd2.TotalFiles != 2 {
		t.Fatalf("unexpected dir-to-file count: %d", vd2.TotalFiles)
	}

	// 3. Invalid intra-diff add collision: add "brand-new" + add "brand-new/child.txt"
	newParent := []byte("file\n")
	sumParent := sha256.Sum256(newParent)
	newChild := []byte("child\n")
	sumChild := sha256.Sum256(newChild)
	collisionDiffs := []FileDiff{
		{Path: "brand-new", Op: "add", SHA256: hex.EncodeToString(sumParent[:]), Data: newParent},
		{Path: "brand-new/child.txt", Op: "add", SHA256: hex.EncodeToString(sumChild[:]), Data: newChild},
	}
	digest3 := ComputeDiffDigest(baseHash, collisionDiffs)
	if _, err := st.BuildVerifiedDiff("collide", rev, baseHash, digest3, "prop-3", collisionDiffs, 0); !errors.Is(err, ErrUnsafeDiffPath) {
		t.Fatalf("expected ErrUnsafeDiffPath for intra-diff add collision, got: %v", err)
	}
}

func TestBuildVerifiedDiff_EmptyAndNullspaceDirToFileParity(t *testing.T) {
	baseDir := t.TempDir()
	workRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(baseDir, "emptyonly", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(baseDir, "nullonly"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "nullonly", ".tmp"), []byte("scratch\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	st, err := New(baseDir, workRoot)
	if err != nil {
		t.Fatal(err)
	}
	baseHash := st.CurrentBase()
	rev := st.CurrentRevision()

	emptyPayload := []byte("replaced empty dir\n")
	nullPayload := []byte("replaced nullspace dir\n")
	diffs := []FileDiff{
		{Path: "emptyonly", Op: "add", SHA256: shaHex(emptyPayload), Data: emptyPayload},
		{Path: "nullonly", Op: "add", SHA256: shaHex(nullPayload), Data: nullPayload},
	}
	digest := ComputeDiffDigest(baseHash, diffs)

	// 1. BuildVerifiedDiff (DiffCandidate parity) must accept both replacements.
	vd, err := st.BuildVerifiedDiff("b-parity", rev, baseHash, digest, "prop-parity", diffs, 0)
	if err != nil {
		t.Fatalf("BuildVerifiedDiff empty/nullspace dir->file failed: %v", err)
	}
	if vd.TotalFiles != 2 || vd.TotalAdditions != 2 || vd.TotalDeletions != 0 {
		t.Fatalf("unexpected verified diff stats: %+v", vd)
	}

	// 2. CommitRevision must also succeed and replace both directories with regular files.
	newRev, _, err := st.CommitRevision(rev, baseHash, diffs)
	if err != nil || newRev != "r1" {
		t.Fatalf("CommitRevision empty/nullspace dir->file failed: rev=%q err=%v", newRev, err)
	}
	for rel, want := range map[string][]byte{"emptyonly": emptyPayload, "nullonly": nullPayload} {
		got, err := os.ReadFile(filepath.Join(baseDir, rel))
		if err != nil {
			t.Fatalf("read %s after commit: %v", rel, err)
		}
		if string(got) != string(want) {
			t.Fatalf("%s content = %q, want %q", rel, string(got), string(want))
		}
	}
}
