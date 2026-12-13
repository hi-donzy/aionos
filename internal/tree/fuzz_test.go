package tree_test

import (
	"errors"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"sort"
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

var (
	fuzzFilePaths = []string{
		"a.txt",
		"b.txt",
		"dir",
		"dir/b.txt",
		"dir/other.txt",
		"dir/sub/c.txt",
		"dir2/d.txt",
		"sub/x.txt",
		"./a.txt",
		"dir//b.txt",
	}
	fuzzReadEntries = []string{
		"a.txt",
		"b.txt",
		"dir",
		"dir/b.txt",
		"dir/other.txt",
		"dir/sub/c.txt",
		"dir2/d.txt",
		"sub/x.txt",
		".",
		"./",
		"dir/",
		"./dir/",
		"dir/sub/",
		"dir2/",
		"sub/",
	}
	fuzzSlots = []string{"slot-a", "slot-b", "slot-c"}
)

func normModelPath(raw string) (string, bool) {
	s := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	if s == "" {
		return ".", true
	}
	isDir := s == "." || strings.HasSuffix(s, "/")
	clean := path.Clean(s)
	if clean == "." {
		return ".", true
	}
	if isDir {
		return clean + "/", true
	}
	return clean, false
}

func modelPrefixCollision(a, b string) bool {
	return a == b || strings.HasPrefix(b, a+"/") || strings.HasPrefix(a, b+"/")
}

func applyDiffModel(base map[string]string, diffs []tree.FileDiff) (map[string]string, bool) {
	state := make(map[string]string, len(base))
	for k, v := range base {
		state[k] = v
	}
	seen := make(map[string]struct{}, len(diffs))
	// Process deletes first so valid file-to-dir / dir-to-file replacements within a single diff work cleanly.
	for _, d := range diffs {
		p, isDir := normModelPath(d.Path)
		if isDir {
			return nil, false
		}
		if _, dup := seen[p]; dup {
			return nil, false
		}
		seen[p] = struct{}{}
		if d.Op == "delete" {
			if _, exists := state[p]; !exists {
				return nil, false
			}
			delete(state, p)
		}
	}
	for _, d := range diffs {
		p, _ := normModelPath(d.Path)
		switch d.Op {
		case "delete":
			continue
		case "modify":
			if _, exists := state[p]; !exists {
				return nil, false
			}
			state[p] = string(d.Data)
		case "add":
			for existing := range state {
				if modelPrefixCollision(existing, p) {
					return nil, false
				}
			}
			state[p] = string(d.Data)
		default:
			return nil, false
		}
	}
	return state, true
}

func listDirModel(files map[string]string, dirMarker string) []string {
	var out []string
	for p := range files {
		if dirMarker == "." || strings.HasPrefix(p, dirMarker) {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

func decodeDiffsFromBytes(b []byte, tag string, base map[string]string) []tree.FileDiff {
	ops := []string{"add", "modify", "delete"}
	var diffs []tree.FileDiff
	used := make(map[string]struct{})
	for i := 0; i+1 < len(b) && len(diffs) < 4; i += 2 {
		rawPath := fuzzFilePaths[int(b[i])%len(fuzzFilePaths)]
		norm, _ := normModelPath(rawPath)
		if _, dup := used[norm]; dup {
			continue
		}
		used[norm] = struct{}{}
		op := ops[int(b[i+1])%len(ops)]
		// Bias op toward valid transitions against base when high bit is set so commutation oracle fires often.
		if b[i+1]&0x80 != 0 {
			if _, exists := base[norm]; exists {
				if b[i+1]&0x40 != 0 {
					op = "modify"
				} else {
					op = "delete"
				}
			} else {
				op = "add"
			}
		}
		data := []byte(tag + ":" + norm + ":" + string(rune('a'+int(b[i+1]%26))))
		if op == "delete" {
			data = nil
		}
		diffs = append(diffs, tree.FileDiff{
			Path:   rawPath,
			Op:     op,
			SHA256: tag + "-" + norm,
			Data:   data,
		})
	}
	return diffs
}

func decodeReadSetFromBytes(mode byte, maskBytes []byte) []string {
	if mode%3 == 0 {
		return nil // Unknown tri-state footprint
	}
	out := []string{} // Known (possibly empty) footprint
	if mode%3 == 1 {
		return out
	}
	seen := make(map[string]struct{})
	for _, x := range maskBytes {
		entry := fuzzReadEntries[int(x)%len(fuzzReadEntries)]
		if _, dup := seen[entry]; !dup {
			seen[entry] = struct{}{}
			out = append(out, entry)
		}
	}
	return out
}

func decodeSlots(mask byte) []string {
	var out []string
	for i, s := range fuzzSlots {
		if mask&(1<<uint(i)) != 0 {
			out = append(out, s)
		}
	}
	return out
}

// FuzzCheckOrthogonal checks three algebraic invariants of tree.CheckOrthogonal:
//  1. Fail-Closed Unknown: nil (unknown) read footprint on either side MUST be rejected.
//  2. Exact Symmetry: CheckOrthogonal(p1, p2) accepts iff CheckOrthogonal(p2, p1) accepts.
//  3. Model-Based Commutation Oracle: accepted valid diffs commute on the synthesized base file map
//     and preserve each other's file read values and enumerated directory listings.
func FuzzCheckOrthogonal(f *testing.F) {
	// Seeds covering: unknown read sets, empty known read sets, disjoint writes, write-write conflicts,
	// file-vs-dir prefix collisions ("dir" vs "dir/b.txt"), dir read markers ("." and "dir/"),
	// sibling modify under enumerated dir, and slot conflicts.
	f.Add([]byte{0x01, 0x00, 0x01, 0x00, 0x00, 0x80, 0x01, 0x80, 0x02, 0x80, 0x03, 0x80})
	f.Add([]byte{0x05, 0x01, 0x01, 0x00, 0x00, 0x80, 0x00, 0x80, 0x01, 0x80, 0x03, 0x80})
	f.Add([]byte{0x00, 0x01, 0x01, 0x00, 0x00, 0x02, 0x80, 0x03, 0x80, 0x00, 0x00, 0x00})
	f.Add([]byte{0x0a, 0x02, 0x02, 0x01, 0x02, 0x03, 0x80, 0x04, 0x80, 0x08, 0x0a, 0x0b})
	f.Add([]byte{0x0f, 0x02, 0x01, 0x00, 0x00, 0x03, 0xc0, 0x04, 0x80, 0x0a, 0x0b, 0x0c})
	f.Add([]byte{0x07, 0x02, 0x02, 0x03, 0x01, 0x00, 0x80, 0x01, 0x80, 0x00, 0x09, 0x0a})

	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) < 10 {
			return
		}
		baseMask := raw[0]
		read1Mode := raw[1]
		read2Mode := raw[2]
		slot1Mask := raw[3]
		slot2Mask := raw[4]
		rest := raw[5:]

		// Build a structurally valid synthesized base file map (no file-vs-dir prefix collisions).
		baseMap := make(map[string]string)
		for i, p := range fuzzFilePaths[:8] {
			if baseMask&(1<<uint(i)) == 0 {
				continue
			}
			norm, _ := normModelPath(p)
			conflict := false
			for existing := range baseMap {
				if modelPrefixCollision(existing, norm) {
					conflict = true
					break
				}
			}
			if !conflict {
				baseMap[norm] = "base:" + norm
			}
		}

		// Partition remaining fuzz bytes into diff1, diff2, read1 entries, read2 entries.
		n := len(rest)
		q1 := n / 4
		q2 := n / 2
		q3 := (3 * n) / 4
		diff1 := decodeDiffsFromBytes(rest[:q1], "p1", baseMap)
		diff2 := decodeDiffsFromBytes(rest[q1:q2], "p2", baseMap)
		read1 := decodeReadSetFromBytes(read1Mode, rest[q2:q3])
		read2 := decodeReadSetFromBytes(read2Mode, rest[q3:])
		slots1 := decodeSlots(slot1Mask)
		slots2 := decodeSlots(slot2Mask)

		p1 := tree.PatchFootprint{
			Base:         "base-fuzz",
			ReadSet:      read1,
			ReadSetKnown: read1 != nil,
			FileDiffs:    diff1,
			Slots:        slots1,
		}
		p2 := tree.PatchFootprint{
			Base:         "base-fuzz",
			ReadSet:      read2,
			ReadSetKnown: read2 != nil,
			FileDiffs:    diff2,
			Slots:        slots2,
		}

		_, err12 := tree.CheckOrthogonal(p1, p2)
		_, err21 := tree.CheckOrthogonal(p2, p1)
		ok12 := err12 == nil
		ok21 := err21 == nil

		// Property 1: Fail-Closed Unknown.
		if read1 == nil || read2 == nil {
			if ok12 || !errors.Is(err12, tree.ErrUnknownFootprint) {
				t.Fatalf("Property 1 violated: unknown read footprint accepted or wrong err: ok=%v err=%v", ok12, err12)
			}
		}

		// Property 2: Exact Symmetry.
		if ok12 != ok21 {
			t.Fatalf("Property 2 violated: asymmetry CheckOrthogonal(p1,p2)=%v (%v) vs (p2,p1)=%v (%v)", ok12, err12, ok21, err21)
		}

		if !ok12 {
			return
		}

		// Property 3: Model-Based Commutation Oracle on internally valid diffs against baseMap.
		after1, valid1 := applyDiffModel(baseMap, diff1)
		after2, valid2 := applyDiffModel(baseMap, diff2)
		if !valid1 || !valid2 {
			return
		}

		after12, okApply12 := applyDiffModel(after1, diff2)
		after21, okApply21 := applyDiffModel(after2, diff1)
		if !okApply12 || !okApply21 {
			t.Fatalf("Property 3 violated: orthogonal diffs failed sequential composition (ok12=%v ok21=%v)\nbase=%v\ndiff1=%+v\ndiff2=%+v",
				okApply12, okApply21, baseMap, diff1, diff2)
		}
		if !reflect.DeepEqual(after12, after21) {
			t.Fatalf("Property 3 violated: non-commuting final maps:\n1->2: %v\n2->1: %v", after12, after21)
		}

		verifyReadPreserved := func(side string, readSet []string, otherAfter map[string]string, otherDiffs []tree.FileDiff) {
			for _, r := range readSet {
				norm, isDir := normModelPath(r)
				if isDir {
					beforeList := listDirModel(baseMap, norm)
					afterList := listDirModel(otherAfter, norm)
					if !reflect.DeepEqual(beforeList, afterList) {
						t.Fatalf("Property 3 violated (%s): directory listing %q changed from %v to %v by diffs %+v",
							side, norm, beforeList, afterList, otherDiffs)
					}
					continue
				}
				vBefore, exBefore := baseMap[norm]
				vAfter, exAfter := otherAfter[norm]
				if exBefore != exAfter || vBefore != vAfter {
					t.Fatalf("Property 3 violated (%s): read file %q mutated (%v,%q)->(%v,%q) by diffs %+v",
						side, norm, exBefore, vBefore, exAfter, vAfter, otherDiffs)
				}
			}
		}
		verifyReadPreserved("R1 vs diff2", read1, after2, diff2)
		verifyReadPreserved("R2 vs diff1", read2, after1, diff1)
	})
}
