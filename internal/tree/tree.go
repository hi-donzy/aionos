package tree

import (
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
	"sync"
	"time"

	"github.com/hi-donzy/aionos/internal/kernel"
	"github.com/hi-donzy/aionos/internal/wal"
)

var (
	ErrUnknownBranch     = errors.New("tree: unknown branch")
	ErrBaseDriftConflict = errors.New("tree: base state drifted (TOCTOU conflict)")
	ErrRevisionConflict  = errors.New("tree: base revision moved")
	ErrNonOrthogonal     = errors.New("tree: parallel proposals have overlapping read/write sets or delivery slots")
	ErrUnknownFootprint  = errors.New("tree: unknown read footprint cannot establish local commutation")
)

// Image represents an immutable read-only software template layer (e.g., dev-rootfs, Claude Code, Codex).
type Image struct {
	Name      string    `json:"name"`
	LayerPath string    `json:"layer_path"`
	SHA256    string    `json:"sha256"`
	Packages  []string  `json:"packages"`
	SealedAt  time.Time `json:"sealed_at"`
}

// FileDiff represents one nullspace-stripped file mutation in a Diff.
type FileDiff struct {
	Path   string `json:"path"`
	Op     string `json:"op"` // "add" | "modify" | "delete"
	SHA256 string `json:"sha256,omitempty"`
	Data   []byte `json:"-"`
}

// Branch tracks one disposable CoW fork or 46ms frozen Snap in Tree.
type Branch struct {
	ID         string    `json:"id"`
	ParentBase string    `json:"parent_base"`
	ImageName  string    `json:"image_name,omitempty"`
	WorkDir    string    `json:"work_dir"`
	SnapDir    string    `json:"snap_dir,omitempty"`
	Frozen     bool      `json:"frozen"`
	CreatedAt  time.Time `json:"created_at"`
}

// PatchFootprint captures tri-state read/write file sets and delivery slots for A7 orthogonality checks.
type PatchFootprint struct {
	Base         string
	ReadSet      []string
	ReadSetKnown bool
	WriteSet     []string
	Slots        []string
	FileDiffs    []FileDiff
}

// Store manages the reversible spacetime Tree: read-only Image templates, ground-truth Base, and CoW/Snap Branches.
type Store struct {
	mu       sync.Mutex
	baseDir  string
	workRoot string
	baseHash string
	revSeq   uint64
	walStore *wal.Store
	images   map[string]Image
	branches map[string]*Branch
}

// New initializes a Tree rooted at baseDir using workRoot for disposable CoW branches, frozen Snaps,
// and WAL-backed atomic multi-file Commit crash recovery (Axiom 5).
func New(baseDir, workRoot string) (*Store, error) {
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		return nil, fmt.Errorf("ensure baseDir: %w", err)
	}
	if err := os.MkdirAll(workRoot, 0o700); err != nil {
		return nil, fmt.Errorf("ensure workRoot: %w", err)
	}
	ws, err := wal.NewStore(filepath.Join(workRoot, "commit-wal"))
	if err != nil {
		return nil, fmt.Errorf("open tree commit-wal: %w", err)
	}
	// Fix #7: Roll back any half-applied multi-file commit BEFORE hashing Base on startup!
	if _, err := ws.RecoverAll(); err != nil {
		return nil, fmt.Errorf("tree WAL crash recovery: %w", err)
	}
	hash, err := HashDirectory(baseDir)
	if err != nil {
		return nil, err
	}
	return &Store{
		baseDir:  baseDir,
		workRoot: workRoot,
		baseHash: hash,
		walStore: ws,
		images:   make(map[string]Image),
		branches: make(map[string]*Branch),
	}, nil
}

// CurrentBase returns the content-addressed StateID of the current ground-truth Base.
func (s *Store) CurrentBase() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.baseHash
}

// CurrentRevision returns the monotonic revision event ID ("r0", "r1", ...) of the current Base (M1.2).
func (s *Store) CurrentRevision() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return fmt.Sprintf("r%d", s.revSeq)
}

// CurrentRevisionNum returns the numeric monotonic revision counter.
func (s *Store) CurrentRevisionNum() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revSeq
}

// RestoreRevision sets the monotonic revision counter during Log replay on startup.
func (s *Store) RestoreRevision(seq uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if seq > s.revSeq {
		s.revSeq = seq
	}
}

// BaseDir returns the host path of the ground-truth Base directory.
func (s *Store) BaseDir() string {
	return s.baseDir
}

// RegisterImage seals a read-only software layer (such as a rootfs containing Codex or Claude Code) into Tree.
func (s *Store) RegisterImage(img Image) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if img.SealedAt.IsZero() {
		img.SealedAt = time.Now().UTC()
	}
	s.images[img.Name] = img
}

// Fork creates an isolated branch directory cloned from current Base in O(files) user-space or CoW.
func (s *Store) Fork(branchID, imageName string) (*Branch, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	branchDir := filepath.Join(s.workRoot, branchID)
	if err := os.RemoveAll(branchDir); err != nil {
		return nil, err
	}
	if err := copyCleanTree(s.baseDir, branchDir); err != nil {
		return nil, fmt.Errorf("fork tree copy: %w", err)
	}
	b := &Branch{
		ID:         branchID,
		ParentBase: s.baseHash,
		ImageName:  imageName,
		WorkDir:    branchDir,
		CreatedAt:  time.Now().UTC(),
	}
	s.branches[branchID] = b
	return b, nil
}

// MarkFrozen updates a branch's 46ms Snap state.
func (s *Store) MarkFrozen(branchID, snapDir string, frozen bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.branches[branchID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnknownBranch, branchID)
	}
	b.Frozen = frozen
	if snapDir != "" {
		b.SnapDir = snapDir
	}
	return nil
}

// Rewind destroys a branch's dirty workspace and resets its cursor to Base (Axiom 1 reversible space).
func (s *Store) Rewind(branchID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.branches[branchID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnknownBranch, branchID)
	}
	_ = os.RemoveAll(b.WorkDir)
	if b.SnapDir != "" {
		_ = os.RemoveAll(b.SnapDir)
	}
	delete(s.branches, branchID)
	return nil
}

// ExtractDiff computes the nullspace-stripped Diff between Base and branchID (Axiom 4 projection).
func (s *Store) ExtractDiff(branchID string) ([]FileDiff, string, error) {
	s.mu.Lock()
	b, ok := s.branches[branchID]
	baseDir := s.baseDir
	baseHash := s.baseHash
	s.mu.Unlock()
	if !ok {
		return nil, "", fmt.Errorf("%w: %s", ErrUnknownBranch, branchID)
	}
	diffs, err := diffDirectories(baseDir, b.WorkDir)
	if err != nil {
		return nil, "", err
	}
	return diffs, ComputeDiffDigest(baseHash, diffs), nil
}

// Commit atomically applies verified FileDiffs onto Base iff expectedBase matches current Base.
func (s *Store) Commit(expectedBase string, diffs []FileDiff) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, newHash, err := s.commitLocked(fmt.Sprintf("r%d", s.revSeq), expectedBase, diffs)
	return newHash, err
}

// CommitRevision atomically applies verified FileDiffs iff BOTH expectedRev and expectedBase match current state (M1.2).
// Even empty-diff (Draft-only) commits increment the monotonic revision counter.
func (s *Store) CommitRevision(expectedRev, expectedBase string, diffs []FileDiff) (string, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.commitLocked(expectedRev, expectedBase, diffs)
}

func (s *Store) commitLocked(expectedRev, expectedBase string, diffs []FileDiff) (string, string, error) {
	curRev := fmt.Sprintf("r%d", s.revSeq)
	if expectedRev != curRev {
		return "", "", fmt.Errorf("%w: expected %s, got %s", ErrRevisionConflict, expectedRev, curRev)
	}
	if s.baseHash != expectedBase {
		return "", "", fmt.Errorf("%w: expected %s, got %s", ErrBaseDriftConflict, expectedBase, s.baseHash)
	}
	// Validate all diff paths BEFORE mutating any file or writing backups.
	walFiles := make([]kernel.FileChange, 0, len(diffs))
	for _, d := range diffs {
		if strings.TrimSpace(d.Path) == "" || strings.ContainsRune(d.Path, 0) {
			return "", "", fmt.Errorf("unsafe empty or null diff path %q", d.Path)
		}
		cleanRel := filepath.Clean(filepath.FromSlash(d.Path))
		if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) || filepath.IsAbs(cleanRel) {
			return "", "", fmt.Errorf("unsafe diff path %q", d.Path)
		}
		target := filepath.Join(s.baseDir, cleanRel)
		if relCheck, err := filepath.Rel(s.baseDir, target); err != nil || relCheck == "." || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
			return "", "", fmt.Errorf("diff path %q escapes baseDir", d.Path)
		}
		walFiles = append(walFiles, kernel.FileChange{Path: filepath.ToSlash(cleanRel), Operation: d.Op, SHA256: d.SHA256})
	}

	var tx *wal.Transaction
	if s.walStore != nil && len(diffs) > 0 {
		txID := fmt.Sprintf("tree-%d", time.Now().UnixNano())
		var err error
		tx, err = s.walStore.Begin(txID, "tree", s.baseDir, kernel.StateID(expectedBase), ComputeDiffDigest(expectedBase, diffs), walFiles, nil)
		if err != nil {
			return "", "", fmt.Errorf("begin tree WAL: %w", err)
		}
		tx.State = wal.StateApplyingFS
		if err := s.walStore.Save(tx); err != nil {
			_ = s.walStore.RollbackFS(tx, err.Error())
			return "", "", fmt.Errorf("persist tree APPLYING_FS: %w", err)
		}
	}

	rollbackOnErr := func(cause error) (string, string, error) {
		if tx != nil {
			if rbErr := s.walStore.RollbackFS(tx, cause.Error()); rbErr != nil {
				if actual, hErr := HashDirectory(s.baseDir); hErr == nil {
					s.baseHash = actual
				}
				return "", "", fmt.Errorf("%w (rollback failed: %v)", cause, rbErr)
			}
		}
		return "", "", cause
	}

	for _, d := range diffs {
		cleanRel := filepath.Clean(filepath.FromSlash(d.Path))
		target := filepath.Join(s.baseDir, cleanRel)
		switch d.Op {
		case "delete":
			if err := os.RemoveAll(target); err != nil {
				return rollbackOnErr(err)
			}
		case "add", "modify":
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return rollbackOnErr(err)
			}
			tmp := target + ".aios-tmp"
			if err := os.WriteFile(tmp, d.Data, 0o644); err != nil {
				return rollbackOnErr(err)
			}
			if err := os.Rename(tmp, target); err != nil {
				return rollbackOnErr(err)
			}
		default:
			return rollbackOnErr(fmt.Errorf("unknown diff op %q", d.Op))
		}
	}
	newHash := s.baseHash
	if len(diffs) > 0 {
		var err error
		newHash, err = HashDirectory(s.baseDir)
		if err != nil {
			return rollbackOnErr(err)
		}
	}
	if tx != nil {
		tx.NewRoot = kernel.StateID(newHash)
		tx.State = wal.StateCommitted
		if err := s.walStore.Save(tx); err != nil {
			return rollbackOnErr(fmt.Errorf("mark tree WAL committed: %w", err))
		}
		s.walStore.CleanupBackup(tx.TxID)
	}
	s.baseHash = newHash
	s.revSeq++
	return fmt.Sprintf("r%d", s.revSeq), newHash, nil
}

// CheckOrthogonal verifies A7 structural preconditions: both ReadSets Known, same Base,
// W1 ∩ (R2 ∪ W2) = ∅, W2 ∩ (R1 ∪ W1) = ∅, and disjoint delivery slots.
func CheckOrthogonal(p1, p2 PatchFootprint) ([]FileDiff, error) {
	if !p1.ReadSetKnown || !p2.ReadSetKnown {
		return nil, ErrUnknownFootprint
	}
	if p1.Base != p2.Base {
		return nil, fmt.Errorf("%w: mismatched base %s vs %s", ErrBaseDriftConflict, p1.Base, p2.Base)
	}
	r1, w1 := toSet(p1.ReadSet), toSet(p1.WriteSet)
	r2, w2 := toSet(p2.ReadSet), toSet(p2.WriteSet)
	for _, d := range p1.FileDiffs {
		w1[filepath.ToSlash(d.Path)] = struct{}{}
	}
	for _, d := range p2.FileDiffs {
		w2[filepath.ToSlash(d.Path)] = struct{}{}
	}
	for k := range w1 {
		if _, hit := w2[k]; hit {
			return nil, fmt.Errorf("%w: write-write conflict on %s", ErrNonOrthogonal, k)
		}
		if _, hit := r2[k]; hit {
			return nil, fmt.Errorf("%w: write-read conflict on %s", ErrNonOrthogonal, k)
		}
	}
	for k := range w2 {
		if _, hit := r1[k]; hit {
			return nil, fmt.Errorf("%w: read-write conflict on %s", ErrNonOrthogonal, k)
		}
	}
	slots1 := toSet(p1.Slots)
	for _, sl := range p2.Slots {
		if _, hit := slots1[sl]; hit {
			return nil, fmt.Errorf("%w: delivery slot conflict on %s", ErrNonOrthogonal, sl)
		}
	}
	merged := make([]FileDiff, 0, len(p1.FileDiffs)+len(p2.FileDiffs))
	merged = append(merged, p1.FileDiffs...)
	merged = append(merged, p2.FileDiffs...)
	sort.Slice(merged, func(i, j int) bool { return merged[i].Path < merged[j].Path })
	return merged, nil
}

// IsNullspacePath returns true for transient caches and temp debris stripped during projection (Axiom 4).
func IsNullspacePath(rel string) bool {
	slash := filepath.ToSlash(rel)
	parts := strings.Split(slash, "/")
	for _, p := range parts {
		switch p {
		case ".aios", "tmp", ".tmp", ".cache", "__pycache__", "node_modules", ".pytest_cache":
			return true
		}
		if strings.HasSuffix(p, ".aios-tmp") || strings.HasSuffix(p, ".swp") {
			return true
		}
	}
	return false
}

// ComputeDiffDigest hashes baseHash and sorted FileDiff metadata deterministically.
func ComputeDiffDigest(baseHash string, diffs []FileDiff) string {
	sorted := make([]FileDiff, len(diffs))
	copy(sorted, diffs)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })
	h := sha256.New()
	fmt.Fprintf(h, "base=%s\n", baseHash)
	for _, d := range sorted {
		fmt.Fprintf(h, "%s:%s:%s\n", d.Op, filepath.ToSlash(d.Path), d.SHA256)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// HashDirectory computes a deterministic Merkle-like SHA-256 over all non-nullspace files in dir.
func HashDirectory(dir string) (string, error) {
	files, err := collectFiles(dir)
	if err != nil {
		return "", err
	}
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		fmt.Fprintf(h, "%s=%s\n", k, files[k].sum)
	}
	return hex.EncodeToString(h.Sum(nil))[:16], nil
}

type fileEntry struct {
	sum  string
	data []byte
}

func collectFiles(root string) (map[string]fileEntry, error) {
	out := make(map[string]fileEntry)
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == root {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if IsNullspacePath(rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		out[filepath.ToSlash(rel)] = fileEntry{
			sum:  hex.EncodeToString(sum[:]),
			data: data,
		}
		return nil
	})
	return out, err
}

func diffDirectories(baseDir, branchDir string) ([]FileDiff, error) {
	baseFiles, err := collectFiles(baseDir)
	if err != nil {
		return nil, err
	}
	branchFiles, err := collectFiles(branchDir)
	if err != nil {
		return nil, err
	}
	var diffs []FileDiff
	for k, bf := range branchFiles {
		orig, exists := baseFiles[k]
		if !exists {
			diffs = append(diffs, FileDiff{Path: k, Op: "add", SHA256: bf.sum, Data: bf.data})
		} else if orig.sum != bf.sum {
			diffs = append(diffs, FileDiff{Path: k, Op: "modify", SHA256: bf.sum, Data: bf.data})
		}
	}
	for k := range baseFiles {
		if _, exists := branchFiles[k]; !exists {
			diffs = append(diffs, FileDiff{Path: k, Op: "delete"})
		}
	}
	sort.Slice(diffs, func(i, j int) bool { return diffs[i].Path < diffs[j].Path })
	return diffs, nil
}

func copyCleanTree(src, dst string) error {
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == src {
			return nil
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if IsNullspacePath(rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			out.Close()
			return err
		}
		return out.Close()
	})
}

func toSet(items []string) map[string]struct{} {
	m := make(map[string]struct{}, len(items))
	for _, it := range items {
		m[filepath.ToSlash(it)] = struct{}{}
	}
	return m
}
