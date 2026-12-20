package tree

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	// DefaultMaxDiffBytes is the default total unified-diff text budget (256 KiB).
	DefaultMaxDiffBytes = 256 * 1024
	// HardMaxDiffBytes is the hard-capped maximum total unified-diff text budget (512 KiB).
	HardMaxDiffBytes = 512 * 1024
	// MaxFileDiffBytes is the per-file input size cap for text unified diffing (256 KiB).
	MaxFileDiffBytes = 256 * 1024
	// MaxFileDiffLines is the per-side line count cap for Myers diff safety.
	MaxFileDiffLines = 4000

	diffContextLines = 3
)

var (
	// ErrDiffDigestMismatch is returned when candidate diff metadata or file hashes do not match the Proof digest.
	ErrDiffDigestMismatch = errors.New("tree: diff digest or file content hash mismatch")
	// ErrUnsafeDiffPath is returned when a diff path escapes baseDir or traverses a symlink component.
	ErrUnsafeDiffPath = errors.New("tree: unsafe diff path or symlink")
)

// VerifiedDiff is the cryptographically verified, size-bounded unified diff response for a pending candidate.
type VerifiedDiff struct {
	BranchID       string         `json:"branch_id"`
	Revision       string         `json:"revision"`
	Base           string         `json:"base"`
	DiffDigest     string         `json:"diff_digest"`
	ProposalDigest string         `json:"proposal_digest"`
	TotalFiles     int            `json:"total_files"`
	TotalAdditions int            `json:"total_additions"`
	TotalDeletions int            `json:"total_deletions"`
	Truncated      bool           `json:"truncated"`
	Files          []VerifiedFile `json:"files"`
}

// VerifiedFile describes one verified file mutation and its bounded unified diff hunk text.
type VerifiedFile struct {
	Path      string `json:"path"`
	Op        string `json:"op"`
	SHA256    string `json:"sha256"`
	OldSize   int64  `json:"old_size"`
	NewSize   int64  `json:"new_size"`
	Additions int    `json:"additions"`
	Deletions int    `json:"deletions"`
	Binary    bool   `json:"binary"`
	Truncated bool   `json:"truncated"`
	Note      string `json:"note"`
	Unified   string `json:"unified,omitempty"`
}

// VerifyDiffIntegrity validates all diff paths, operations, per-file SHA-256 digests, and the aggregate DiffDigest.
func VerifyDiffIntegrity(expectedBase, expectedDiffDigest string, diffs []FileDiff) ([]FileDiff, error) {
	sorted := make([]FileDiff, len(diffs))
	copy(sorted, diffs)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })

	seen := make(map[string]struct{}, len(sorted))
	for i := range sorted {
		d := &sorted[i]
		slashRel, err := validateStrictDiffPath(d.Path)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[slashRel]; dup {
			return nil, fmt.Errorf("%w: duplicate diff path %q", ErrDiffDigestMismatch, slashRel)
		}
		seen[slashRel] = struct{}{}

		switch d.Op {
		case "add", "modify":
			sum := sha256.Sum256(d.Data)
			gotHex := hex.EncodeToString(sum[:])
			if gotHex != d.SHA256 {
				return nil, fmt.Errorf("%w: file %q content sha256 %s != declared %s",
					ErrDiffDigestMismatch, slashRel, gotHex, d.SHA256)
			}
		case "delete":
			if len(d.Data) != 0 || d.SHA256 != "" {
				return nil, fmt.Errorf("%w: delete entry %q has unexpected content or sha256",
					ErrDiffDigestMismatch, slashRel)
			}
		default:
			return nil, fmt.Errorf("%w: unsupported diff op %q for %q",
				ErrDiffDigestMismatch, d.Op, slashRel)
		}
	}

	computed := ComputeDiffDigest(expectedBase, sorted)
	if computed != expectedDiffDigest {
		return nil, fmt.Errorf("%w: computed %s != expected %s",
			ErrDiffDigestMismatch, computed, expectedDiffDigest)
	}
	return sorted, nil
}

type baseFileSnapshot struct {
	data          []byte
	size          int64
	oversized     bool
	sniffedBinary bool
}

// BuildVerifiedDiff verifies diff integrity and ground-truth Base consistency under Store.mu,
// safely snapshots old file bytes from baseDir without following symlinks, and renders a bounded unified diff.
func (s *Store) BuildVerifiedDiff(
	branchID, expectedRev, expectedBase, expectedDiffDigest, proposalDigest string,
	diffs []FileDiff,
	maxBytes int,
) (*VerifiedDiff, error) {
	if err := ValidateBranchID(branchID); err != nil {
		return nil, err
	}
	sorted, err := VerifyDiffIntegrity(expectedBase, expectedDiffDigest, diffs)
	if err != nil {
		return nil, err
	}

	budget := maxBytes
	if budget <= 0 {
		budget = DefaultMaxDiffBytes
	}
	if budget > HardMaxDiffBytes {
		budget = HardMaxDiffBytes
	}

	// Snapshot base consistency and required old files strictly under Tree.mu to prevent TOCTOU
	// with concurrent commits or out-of-band edits to baseDir.
	if expectedRev == "" {
		expectedRev = "r0"
	}
	s.mu.Lock()
	curRev := fmt.Sprintf("r%d", s.revSeq)
	if curRev != expectedRev {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: revision mismatch expected %s, current %s", ErrBaseDriftConflict, expectedRev, curRev)
	}
	if s.baseHash != expectedBase {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: base mismatch expected %s, current %s", ErrBaseDriftConflict, expectedBase, s.baseHash)
	}
	actualBase, fileSums, err := hashDirectorySums(s.baseDir)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	if actualBase != expectedBase {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: baseDir on disk %s != expected %s", ErrBaseDriftConflict, actualBase, expectedBase)
	}

	deletedFiles := make(map[string]bool, len(sorted))
	liveFiles := make(map[string]bool, len(sorted))
	for _, d := range sorted {
		if d.Op == "delete" {
			deletedFiles[d.Path] = true
		} else {
			liveFiles[d.Path] = true
		}
	}

	oldSnapshots := make(map[string]baseFileSnapshot, len(sorted))
	root, err := os.OpenRoot(s.baseDir)
	if err != nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("open baseDir root: %w", err)
	}
	for _, d := range sorted {
		if d.Op == "add" {
			if addErr := validateAddPathSafe(root, s.baseDir, d.Path, deletedFiles, liveFiles, fileSums); addErr != nil {
				_ = root.Close()
				s.mu.Unlock()
				return nil, addErr
			}
			if _, exists := fileSums[d.Path]; exists {
				_ = root.Close()
				s.mu.Unlock()
				return nil, fmt.Errorf("%w: add target %q already exists in baseDir", ErrBaseDriftConflict, d.Path)
			}
			continue
		}
		expectedOldSum, ok := fileSums[d.Path]
		if !ok {
			_ = root.Close()
			s.mu.Unlock()
			return nil, fmt.Errorf("%w: expected base file %q missing from baseDir", ErrBaseDriftConflict, d.Path)
		}
		snap, readErr := readBaseFileSafe(root, d.Path, expectedOldSum, MaxFileDiffBytes)
		if readErr != nil {
			_ = root.Close()
			s.mu.Unlock()
			return nil, readErr
		}
		oldSnapshots[d.Path] = snap
	}
	_ = root.Close()
	s.mu.Unlock()

	return renderVerifiedDiff(branchID, curRev, expectedBase, expectedDiffDigest, proposalDigest, sorted, oldSnapshots, budget), nil
}

func renderVerifiedDiff(
	branchID, revision, base, diffDigest, proposalDigest string,
	sorted []FileDiff,
	oldSnapshots map[string]baseFileSnapshot,
	budget int,
) *VerifiedDiff {
	out := &VerifiedDiff{
		BranchID:       branchID,
		Revision:       revision,
		Base:           base,
		DiffDigest:     diffDigest,
		ProposalDigest: proposalDigest,
		TotalFiles:     len(sorted),
		Files:          make([]VerifiedFile, 0, len(sorted)),
	}

	usedBytes := 0
	budgetExhausted := false

	for _, d := range sorted {
		vf := VerifiedFile{
			Path:   d.Path,
			Op:     d.Op,
			SHA256: d.SHA256,
		}
		var (
			oldData      []byte
			oldOversized bool
			oldBinary    bool
		)
		if d.Op != "add" {
			snap := oldSnapshots[d.Path]
			vf.OldSize = snap.size
			oldData = snap.data
			oldOversized = snap.oversized
			oldBinary = snap.sniffedBinary
		}
		var newData []byte
		if d.Op != "delete" {
			newData = d.Data
			vf.NewSize = int64(len(newData))
		}
		newOversized := vf.NewSize > MaxFileDiffBytes

		// Check binary content before size truncation so binary files are always classified accurately.
		isBinary := oldBinary ||
			(!oldOversized && isBinaryContent(oldData)) ||
			(d.Op != "delete" && isBinaryContent(newData))
		if isBinary {
			vf.Binary = true
			vf.Note = "binary file"
			out.Files = append(out.Files, vf)
			continue
		}

		if oldOversized || newOversized {
			vf.Truncated = true
			vf.Note = fmt.Sprintf("file exceeds per-file diff size limit (%d bytes)", MaxFileDiffBytes)
			out.Truncated = true
			out.Files = append(out.Files, vf)
			continue
		}

		if budgetExhausted {
			vf.Truncated = true
			vf.Note = "diff output budget exceeded"
			out.Truncated = true
			out.Files = append(out.Files, vf)
			continue
		}

		oldLines := splitLines(oldData)
		newLines := splitLines(newData)
		if len(oldLines) > MaxFileDiffLines || len(newLines) > MaxFileDiffLines {
			vf.Truncated = true
			vf.Note = fmt.Sprintf("file exceeds per-file diff line limit (%d lines)", MaxFileDiffLines)
			out.Truncated = true
			out.Files = append(out.Files, vf)
			continue
		}

		oldHeader, newHeader := unifiedFileHeaders(d.Op, d.Path)
		headerText := oldHeader + newHeader
		unified, adds, dels := buildUnifiedDiff(oldHeader, newHeader, oldLines, newLines)
		vf.Additions = adds
		vf.Deletions = dels
		out.TotalAdditions += adds
		out.TotalDeletions += dels

		remaining := budget - usedBytes
		if len(unified) <= remaining {
			vf.Unified = unified
			usedBytes += len(unified)
		} else {
			truncatedText, _ := truncateUnifiedToBudget(unified, headerText, remaining)
			vf.Unified = truncatedText
			usedBytes += len(truncatedText)
			vf.Truncated = true
			if truncatedText == "" {
				vf.Note = "diff output budget exceeded"
			} else {
				vf.Note = "diff output truncated to maxBytes budget"
			}
			out.Truncated = true
			budgetExhausted = true
		}

		out.Files = append(out.Files, vf)
	}

	return out
}

func validateStrictDiffPath(raw string) (string, error) {
	if raw == "" || raw == "." || !fs.ValidPath(raw) {
		return "", fmt.Errorf("%w: invalid relative diff path %q", ErrUnsafeDiffPath, raw)
	}
	slashRel, _, err := canonicalizeDiffPath(raw)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnsafeDiffPath, err)
	}
	if slashRel != raw {
		return "", fmt.Errorf("%w: non-canonical diff path %q", ErrUnsafeDiffPath, raw)
	}
	if IsNullspacePath(slashRel) {
		return "", fmt.Errorf("%w: nullspace path %q is forbidden in diffs", ErrUnsafeDiffPath, raw)
	}
	return slashRel, nil
}

func hashDirectorySums(root string) (string, map[string]string, error) {
	sums := make(map[string]string)
	var keys []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == root {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if IsNullspacePath(rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.ContainsRune(rel, '\\') {
			return fmt.Errorf("unsafe path containing backslash %q", rel)
		}
		if d.IsDir() {
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		h := sha256.New()
		_, copyErr := io.Copy(h, f)
		closeErr := f.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		slashRel := filepath.ToSlash(rel)
		sums[slashRel] = hex.EncodeToString(h.Sum(nil))
		keys = append(keys, slashRel)
		return nil
	})
	if err != nil {
		return "", nil, err
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		fmt.Fprintf(h, "%s=%s\n", k, sums[k])
	}
	return hex.EncodeToString(h.Sum(nil))[:16], sums, nil
}

func validateAddPathSafe(root *os.Root, baseDir, slashRel string, deletedFiles, liveFiles map[string]bool, fileSums map[string]string) error {
	parts := strings.Split(slashRel, "/")
	for i := 0; i < len(parts)-1; i++ {
		prefix := strings.Join(parts[:i+1], "/")
		if liveFiles[prefix] {
			return fmt.Errorf("%w: intra-diff file/ancestor collision %q for add path %q", ErrUnsafeDiffPath, prefix, slashRel)
		}
	}
	for i := 0; i < len(parts)-1; i++ {
		prefix := strings.Join(parts[:i+1], "/")
		info, err := root.Lstat(prefix)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("%w: lstat ancestor %q for add path %q: %v", ErrUnsafeDiffPath, prefix, slashRel, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink ancestor %q for add path %q", ErrUnsafeDiffPath, prefix, slashRel)
		}
		if !info.IsDir() {
			if info.Mode().IsRegular() && deletedFiles[prefix] {
				// Valid file-to-directory transition: ancestor regular file is deleted in this diff.
				return nil
			}
			return fmt.Errorf("%w: non-directory ancestor %q for add path %q", ErrUnsafeDiffPath, prefix, slashRel)
		}
	}

	info, err := root.Lstat(slashRel)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("%w: lstat add target %q: %v", ErrUnsafeDiffPath, slashRel, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: add target %q is an existing symlink", ErrUnsafeDiffPath, slashRel)
	}
	if info.IsDir() {
		dirPrefix := slashRel + "/"
		deletedUnder := 0
		for p := range fileSums {
			if strings.HasPrefix(p, dirPrefix) {
				if !deletedFiles[p] {
					return fmt.Errorf("%w: add target %q is an existing non-empty directory", ErrUnsafeDiffPath, slashRel)
				}
				deletedUnder++
			}
		}
		for p := range liveFiles {
			if strings.HasPrefix(p, dirPrefix) {
				return fmt.Errorf("%w: intra-diff directory/file collision at %q", ErrUnsafeDiffPath, slashRel)
			}
		}
		if deletedUnder > 0 {
			return nil
		}
		return ensureDirOnlyEmptyOrNullspace(filepath.Join(baseDir, filepath.FromSlash(slashRel)), slashRel)
	}
	if info.Mode().IsRegular() {
		return fmt.Errorf("%w: add target %q already exists in baseDir", ErrBaseDriftConflict, slashRel)
	}
	return fmt.Errorf("%w: add target %q is an existing non-regular entry", ErrUnsafeDiffPath, slashRel)
}

func readBaseFileSafe(root *os.Root, slashRel, expectedSHA256 string, maxRead int64) (baseFileSnapshot, error) {
	parts := strings.Split(slashRel, "/")
	var finalLstat fs.FileInfo
	for i := range parts {
		prefix := strings.Join(parts[:i+1], "/")
		info, err := root.Lstat(prefix)
		if err != nil {
			return baseFileSnapshot{}, fmt.Errorf("%w: lstat %q: %v", ErrUnsafeDiffPath, prefix, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return baseFileSnapshot{}, fmt.Errorf("%w: symlink component %q in %q", ErrUnsafeDiffPath, prefix, slashRel)
		}
		if i < len(parts)-1 {
			if !info.IsDir() {
				return baseFileSnapshot{}, fmt.Errorf("%w: non-directory parent %q in %q", ErrUnsafeDiffPath, prefix, slashRel)
			}
		} else {
			if !info.Mode().IsRegular() {
				return baseFileSnapshot{}, fmt.Errorf("%w: non-regular file %q", ErrUnsafeDiffPath, slashRel)
			}
			finalLstat = info
		}
	}

	f, err := root.Open(slashRel)
	if err != nil {
		return baseFileSnapshot{}, fmt.Errorf("%w: open %q: %v", ErrUnsafeDiffPath, slashRel, err)
	}
	defer f.Close()

	finfo, err := f.Stat()
	if err != nil {
		return baseFileSnapshot{}, fmt.Errorf("stat %q: %w", slashRel, err)
	}
	if !finfo.Mode().IsRegular() || !os.SameFile(finalLstat, finfo) {
		return baseFileSnapshot{}, fmt.Errorf("%w: file %q replaced during open", ErrUnsafeDiffPath, slashRel)
	}

	// Read up to maxRead+1 bytes so oversized files never cause unbounded allocations,
	// while still streaming the remainder to verify the exact SHA-256 against the base snapshot.
	limited, err := io.ReadAll(io.LimitReader(f, maxRead+1))
	if err != nil {
		return baseFileSnapshot{}, fmt.Errorf("read %q: %w", slashRel, err)
	}

	h := sha256.New()
	_, _ = h.Write(limited)
	totalSize := int64(len(limited))

	if totalSize <= maxRead {
		gotSum := hex.EncodeToString(h.Sum(nil))
		if gotSum != expectedSHA256 {
			return baseFileSnapshot{}, fmt.Errorf("%w: base file %q changed during read", ErrBaseDriftConflict, slashRel)
		}
		return baseFileSnapshot{
			data: limited,
			size: totalSize,
		}, nil
	}

	// Oversized file: stream the remainder in O(1) memory to verify hash and sniff for NUL bytes.
	sniffedBinary := bytes.IndexByte(limited, 0) >= 0
	buf := make([]byte, 32*1024)
	for {
		n, rErr := f.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			totalSize += int64(n)
			_, _ = h.Write(chunk)
			if !sniffedBinary && bytes.IndexByte(chunk, 0) >= 0 {
				sniffedBinary = true
			}
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			return baseFileSnapshot{}, fmt.Errorf("read %q: %w", slashRel, rErr)
		}
	}
	gotSum := hex.EncodeToString(h.Sum(nil))
	if gotSum != expectedSHA256 {
		return baseFileSnapshot{}, fmt.Errorf("%w: base file %q changed during read", ErrBaseDriftConflict, slashRel)
	}
	return baseFileSnapshot{
		size:          totalSize,
		oversized:     true,
		sniffedBinary: sniffedBinary,
	}, nil
}

func isBinaryContent(b []byte) bool {
	return bytes.IndexByte(b, 0) >= 0 || !utf8.Valid(b)
}

func unifiedFileHeaders(op, relPath string) (string, string) {
	switch op {
	case "add":
		return "--- /dev/null\n", "+++ b/" + relPath + "\n"
	case "delete":
		return "--- a/" + relPath + "\n", "+++ /dev/null\n"
	default:
		return "--- a/" + relPath + "\n", "+++ b/" + relPath + "\n"
	}
}

func truncateUnifiedToBudget(unified, header string, remaining int) (string, bool) {
	if len(unified) <= remaining {
		return unified, false
	}
	if remaining < len(header) {
		return "", true
	}
	idx := strings.LastIndexByte(unified[:remaining], '\n')
	if idx < 0 || idx+1 < len(header) {
		return "", true
	}
	return unified[:idx+1], true
}

func splitLines(b []byte) []string {
	if len(b) == 0 {
		return nil
	}
	count := bytes.Count(b, []byte{'\n'})
	if b[len(b)-1] != '\n' {
		count++
	}
	lines := make([]string, 0, count)
	start := 0
	for i := 0; i < len(b); i++ {
		if b[i] == '\n' {
			lines = append(lines, string(b[start:i+1]))
			start = i + 1
		}
	}
	if start < len(b) {
		lines = append(lines, string(b[start:]))
	}
	return lines
}

type editKind uint8

const (
	editEqual editKind = iota
	editDelete
	editInsert
)

type diffOp struct {
	kind    editKind
	line    string
	oldLine int // 1-based line number in old (valid for editEqual, editDelete)
	newLine int // 1-based line number in new (valid for editEqual, editInsert)
}

// ComputeUnifiedDiff produces a deterministic standard unified diff with 3 lines of context.
func ComputeUnifiedDiff(op, relPath string, oldBytes, newBytes []byte) (string, int, int) {
	oldHeader, newHeader := unifiedFileHeaders(op, relPath)
	return buildUnifiedDiff(oldHeader, newHeader, splitLines(oldBytes), splitLines(newBytes))
}

func buildUnifiedDiff(oldHeader, newHeader string, oldLines, newLines []string) (string, int, int) {
	rawOps := myersDiff(oldLines, newLines)
	ops := canonicalizeOps(rawOps)

	adds, dels := 0, 0
	for _, op := range ops {
		switch op.kind {
		case editInsert:
			adds++
		case editDelete:
			dels++
		}
	}

	var b strings.Builder
	b.WriteString(oldHeader)
	b.WriteString(newHeader)

	type changeRun struct{ start, end int }
	var runs []changeRun
	for i := 0; i < len(ops); {
		if ops[i].kind == editEqual {
			i++
			continue
		}
		j := i + 1
		for j < len(ops) && ops[j].kind != editEqual {
			j++
		}
		runs = append(runs, changeRun{start: i, end: j})
		i = j
	}

	if len(runs) == 0 {
		return b.String(), adds, dels
	}

	// Merge runs separated by at most 2*diffContextLines equal lines into single hunks.
	for idx := 0; idx < len(runs); {
		hunkStart := runs[idx].start - diffContextLines
		if hunkStart < 0 {
			hunkStart = 0
		}
		lastRun := idx
		for lastRun+1 < len(runs) && runs[lastRun+1].start-runs[lastRun].end <= 2*diffContextLines {
			lastRun++
		}
		hunkEnd := runs[lastRun].end + diffContextLines
		if hunkEnd > len(ops) {
			hunkEnd = len(ops)
		}

		oldStart, oldCount := 0, 0
		newStart, newCount := 0, 0
		for k := hunkStart; k < hunkEnd; k++ {
			op := ops[k]
			if op.kind == editEqual || op.kind == editDelete {
				if oldCount == 0 {
					oldStart = op.oldLine
				}
				oldCount++
			}
			if op.kind == editEqual || op.kind == editInsert {
				if newCount == 0 {
					newStart = op.newLine
				}
				newCount++
			}
		}

		fmt.Fprintf(&b, "@@ -%d,%d +%d,%d @@\n", oldStart, oldCount, newStart, newCount)
		for k := hunkStart; k < hunkEnd; k++ {
			op := ops[k]
			switch op.kind {
			case editEqual:
				b.WriteByte(' ')
			case editDelete:
				b.WriteByte('-')
			case editInsert:
				b.WriteByte('+')
			}
			b.WriteString(op.line)
			if !strings.HasSuffix(op.line, "\n") {
				b.WriteString("\n\\ No newline at end of file\n")
			}
		}
		idx = lastRun + 1
	}

	return b.String(), adds, dels
}

// canonicalizeOps orders every contiguous edit block as deletes followed by inserts
// and assigns exact 1-based oldLine / newLine coordinates.
func canonicalizeOps(raw []diffOp) []diffOp {
	out := make([]diffOp, 0, len(raw))
	oldNum, newNum := 1, 1
	for i := 0; i < len(raw); {
		if raw[i].kind == editEqual {
			out = append(out, diffOp{
				kind:    editEqual,
				line:    raw[i].line,
				oldLine: oldNum,
				newLine: newNum,
			})
			oldNum++
			newNum++
			i++
			continue
		}
		j := i
		for j < len(raw) && raw[j].kind != editEqual {
			j++
		}
		for k := i; k < j; k++ {
			if raw[k].kind == editDelete {
				out = append(out, diffOp{
					kind:    editDelete,
					line:    raw[k].line,
					oldLine: oldNum,
				})
				oldNum++
			}
		}
		for k := i; k < j; k++ {
			if raw[k].kind == editInsert {
				out = append(out, diffOp{
					kind:    editInsert,
					line:    raw[k].line,
					newLine: newNum,
				})
				newNum++
			}
		}
		i = j
	}
	return out
}

// myersDiff computes an exact shortest edit script in O(N+M) space using Myers' linear-space algorithm.
func myersDiff(a, b []string) []diffOp {
	out := make([]diffOp, 0, len(a)+len(b))
	var vf, vb []int
	myersRec(a, b, &vf, &vb, &out)
	return out
}

func myersRec(a, b []string, vfBuf, vbBuf *[]int, out *[]diffOp) {
	// Trim common prefix.
	prefix := 0
	for prefix < len(a) && prefix < len(b) && a[prefix] == b[prefix] {
		*out = append(*out, diffOp{kind: editEqual, line: a[prefix]})
		prefix++
	}
	a = a[prefix:]
	b = b[prefix:]

	// Trim common suffix.
	suffix := 0
	for suffix < len(a) && suffix < len(b) && a[len(a)-1-suffix] == b[len(b)-1-suffix] {
		suffix++
	}
	suffixLines := a[len(a)-suffix:]
	a = a[:len(a)-suffix]
	b = b[:len(b)-suffix]

	switch {
	case len(a) == 0:
		for _, line := range b {
			*out = append(*out, diffOp{kind: editInsert, line: line})
		}
	case len(b) == 0:
		for _, line := range a {
			*out = append(*out, diffOp{kind: editDelete, line: line})
		}
	default:
		x0, y0, x1, y1 := findMiddleSnake(a, b, vfBuf, vbBuf)
		myersRec(a[:x0], b[:y0], vfBuf, vbBuf, out)
		for k := x0; k < x1; k++ {
			*out = append(*out, diffOp{kind: editEqual, line: a[k]})
		}
		myersRec(a[x1:], b[y1:], vfBuf, vbBuf, out)
	}

	for _, line := range suffixLines {
		*out = append(*out, diffOp{kind: editEqual, line: line})
	}
}

func findMiddleSnake(a, b []string, vfBuf, vbBuf *[]int) (int, int, int, int) {
	const (
		negInf = -1 << 30
		posInf = 1 << 30
	)
	n, m := len(a), len(b)
	delta := n - m
	odd := (delta & 1) != 0
	maxD := (n + m + 1) / 2
	size := 2*maxD + 3
	offset := maxD + 1

	if cap(*vfBuf) < size {
		*vfBuf = make([]int, size)
	}
	if cap(*vbBuf) < size {
		*vbBuf = make([]int, size)
	}
	vf := (*vfBuf)[:size]
	vb := (*vbBuf)[:size]

	for d := 0; d <= maxD; d++ {
		// Forward search.
		for k := -d; k <= d; k += 2 {
			x := negInf
			if d == 0 {
				x = 0
			} else {
				if k < d {
					xd := vf[offset+k+1]
					yd := xd - k
					if xd >= 0 && xd <= n && yd >= 0 && yd <= m && xd > x {
						x = xd
					}
				}
				if k > -d {
					xr := vf[offset+k-1] + 1
					yr := xr - k
					if xr >= 0 && xr <= n && yr >= 0 && yr <= m && xr > x {
						x = xr
					}
				}
			}
			if x == negInf {
				vf[offset+k] = negInf
				continue
			}
			y := x - k
			x0, y0 := x, y
			for x < n && y < m && a[x] == b[y] {
				x++
				y++
			}
			vf[offset+k] = x
			if odd {
				bk := k - delta
				if bk >= -(d-1) && bk <= d-1 && vb[offset+bk] <= n && vf[offset+k] >= vb[offset+bk] {
					return x0, y0, x, y
				}
			}
		}

		// Backward search.
		for bk := -d; bk <= d; bk += 2 {
			k := bk + delta
			x := posInf
			if d == 0 {
				x = n
			} else {
				if bk > -d {
					xu := vb[offset+bk-1]
					yu := xu - k
					if xu >= 0 && xu <= n && yu >= 0 && yu <= m && xu < x {
						x = xu
					}
				}
				if bk < d {
					xl := vb[offset+bk+1] - 1
					yl := xl - k
					if xl >= 0 && xl <= n && yl >= 0 && yl <= m && xl < x {
						x = xl
					}
				}
			}
			if x == posInf {
				vb[offset+bk] = posInf
				continue
			}
			y := x - k
			x1, y1 := x, y
			for x > 0 && y > 0 && a[x-1] == b[y-1] {
				x--
				y--
			}
			vb[offset+bk] = x
			if !odd {
				if k >= -d && k <= d && vf[offset+k] >= 0 && vf[offset+k] >= vb[offset+bk] {
					return x, y, x1, y1
				}
			}
		}
	}

	// Unreachable for valid inputs; fallback splits cleanly.
	return 0, 0, 0, 0
}
