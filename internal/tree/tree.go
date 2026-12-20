package tree

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hi-donzy/aionos/internal/wal"
)

var (
	ErrUnknownBranch          = errors.New("tree: unknown branch")
	ErrInvalidBranchID        = errors.New("tree: invalid branch ID")
	ErrBaseDriftConflict      = errors.New("tree: base state drifted (TOCTOU conflict)")
	ErrRevisionConflict       = errors.New("tree: base revision moved")
	ErrNonOrthogonal          = errors.New("tree: parallel proposals have overlapping read/write sets or delivery slots")
	ErrUnknownFootprint       = errors.New("tree: unknown read footprint cannot establish local commutation")
	ErrWALFinalizationBlocked = errors.New("tree: filesystem admissions blocked pending WAL finalization")
)

// ValidateBranchID enforces that branchID is a single non-empty, non-reserved path component.
func ValidateBranchID(branchID string) error {
	if branchID == "" || strings.TrimSpace(branchID) != branchID {
		return fmt.Errorf("%w: empty or whitespace-padded branch ID %q", ErrInvalidBranchID, branchID)
	}
	if branchID == "." || branchID == ".." || branchID == "commit-wal" || branchID == "branches" {
		return fmt.Errorf("%w: reserved branch ID %q", ErrInvalidBranchID, branchID)
	}
	for i := 0; i < len(branchID); i++ {
		c := branchID[i]
		if c == '/' || c == '\\' || c < 0x20 || c == 0x7f {
			return fmt.Errorf("%w: illegal character in branch ID %q", ErrInvalidBranchID, branchID)
		}
	}
	if filepath.Base(branchID) != branchID || filepath.VolumeName(branchID) != "" {
		return fmt.Errorf("%w: non-component branch ID %q", ErrInvalidBranchID, branchID)
	}
	return nil
}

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
	ID             string    `json:"id"`
	ParentBase     string    `json:"parent_base"`
	ParentRevision string    `json:"parent_revision,omitempty"`
	ImageName      string    `json:"image_name,omitempty"`
	WorkDir        string    `json:"work_dir"`
	SnapDir        string    `json:"snap_dir,omitempty"`
	Frozen         bool      `json:"frozen"`
	CreatedAt      time.Time `json:"created_at"`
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
	mu            sync.Mutex
	baseDir       string
	workRoot      string
	baseHash      string
	revSeq        uint64
	walStore      *wal.Store
	walBlockedErr error
	pendingWALTx  *wal.Transaction
	images        map[string]Image
	branches      map[string]*Branch
}

// New initializes a Tree rooted at baseDir using workRoot for disposable CoW branches, frozen Snaps,
// and WAL-backed atomic multi-file Commit crash recovery.
func New(baseDir, workRoot string) (*Store, error) {
	return NewWithCommittedWAL(baseDir, workRoot, nil)
}

// NewWithCommittedWAL initializes a Tree and reconciles staged WAL records against Log COMMITTED M:
// any wal.StatePrepared tx present in committedWalTxIDs is rolled forward to COMMITTED; any other is rolled back.
func NewWithCommittedWAL(baseDir, workRoot string, committedWalTxIDs map[string]bool) (*Store, error) {
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		return nil, fmt.Errorf("ensure baseDir: %w", err)
	}
	if err := os.MkdirAll(workRoot, 0o700); err != nil {
		return nil, fmt.Errorf("ensure workRoot: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(workRoot, "branches"), 0o700); err != nil {
		return nil, fmt.Errorf("ensure branches dir: %w", err)
	}
	ws, err := wal.NewStore(filepath.Join(workRoot, "commit-wal"))
	if err != nil {
		return nil, fmt.Errorf("open tree commit-wal: %w", err)
	}
	ws.AllowedRepoDir = baseDir
	ws.VerifyRollForward = func(tx wal.Transaction) error {
		if tx.NewRoot == "" {
			return nil
		}
		actual, err := HashDirectory(baseDir)
		if err != nil {
			return err
		}
		if actual != string(tx.NewRoot) {
			return fmt.Errorf("disk hash %s != committed NewRoot %s", actual, tx.NewRoot)
		}
		return nil
	}
	if _, err := ws.RecoverWithCommitted(committedWalTxIDs); err != nil {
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
	if err := ValidateBranchID(branchID); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	branchesRoot := filepath.Join(s.workRoot, "branches")
	if err := os.MkdirAll(branchesRoot, 0o700); err != nil {
		return nil, fmt.Errorf("ensure branches dir: %w", err)
	}
	branchDir := filepath.Join(branchesRoot, branchID)
	if rel, err := filepath.Rel(branchesRoot, branchDir); err != nil || rel != branchID {
		return nil, fmt.Errorf("%w: branch path escapes branches root: %q", ErrInvalidBranchID, branchID)
	}
	if err := os.RemoveAll(branchDir); err != nil {
		return nil, err
	}
	if err := copyCleanTree(s.baseDir, branchDir); err != nil {
		return nil, fmt.Errorf("fork tree copy: %w", err)
	}
	b := &Branch{
		ID:             branchID,
		ParentBase:     s.baseHash,
		ParentRevision: fmt.Sprintf("r%d", s.revSeq),
		ImageName:      imageName,
		WorkDir:        branchDir,
		CreatedAt:      time.Now().UTC(),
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

// HasBranch reports whether branchID exists as an active physical branch in Tree.
func (s *Store) HasBranch(branchID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.branches[branchID]
	return ok
}

// Rewind destroys a branch's dirty workspace and resets its cursor to Base (Axiom 1 reversible space).
func (s *Store) Rewind(branchID string) error {
	if err := ValidateBranchID(branchID); err != nil {
		return err
	}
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

// RewindIfBranch destroys branchID only if its active branch entry equals expected.
func (s *Store) RewindIfBranch(branchID string, expected *Branch) error {
	if err := ValidateBranchID(branchID); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.branches[branchID]
	if !ok || b != expected {
		return nil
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
	diffs, digest, _, _, err := s.ExtractDiffAtBase(branchID)
	return diffs, digest, err
}

// ExtractDiffAtBase computes the nullspace-stripped Diff between Base and branchID,
// verifying that the branch's forked revision and Base hash still match current state.
func (s *Store) ExtractDiffAtBase(branchID string) ([]FileDiff, string, string, string, error) {
	s.mu.Lock()
	b, ok := s.branches[branchID]
	if !ok {
		s.mu.Unlock()
		return nil, "", "", "", fmt.Errorf("%w: %s", ErrUnknownBranch, branchID)
	}
	curRev := fmt.Sprintf("r%d", s.revSeq)
	curBase := s.baseHash
	baseDir := s.baseDir
	workDir := b.WorkDir
	parentRev := b.ParentRevision
	parentBase := b.ParentBase
	s.mu.Unlock()

	if parentRev != curRev {
		return nil, "", "", "", fmt.Errorf("%w: branch %s forked at %s, current revision is %s", ErrRevisionConflict, branchID, parentRev, curRev)
	}
	if parentBase != curBase {
		return nil, "", "", "", fmt.Errorf("%w: branch %s forked at base %s, current base is %s", ErrBaseDriftConflict, branchID, parentBase, curBase)
	}

	baseFiles, err := collectFiles(baseDir)
	if err != nil {
		s.mu.Lock()
		afterRev := fmt.Sprintf("r%d", s.revSeq)
		afterBase := s.baseHash
		s.mu.Unlock()
		if afterRev != curRev {
			return nil, "", "", "", fmt.Errorf("%w: branch %s extracted at %s, current revision is %s: %v", ErrRevisionConflict, branchID, curRev, afterRev, err)
		}
		if afterBase != curBase {
			return nil, "", "", "", fmt.Errorf("%w: branch %s extracted at base %s, current base is %s: %v", ErrBaseDriftConflict, branchID, curBase, afterBase, err)
		}
		return nil, "", "", "", err
	}
	observedBase := hashCollectedFiles(baseFiles)
	if observedBase != curBase {
		return nil, "", "", "", fmt.Errorf("%w: baseDir hash %s != expected %s", ErrBaseDriftConflict, observedBase, curBase)
	}
	branchFiles, err := collectFilesWithOptions(workDir, true)
	if err != nil {
		return nil, "", "", "", err
	}
	diffs := diffFileMaps(baseFiles, branchFiles)

	s.mu.Lock()
	b2, ok := s.branches[branchID]
	afterRev := fmt.Sprintf("r%d", s.revSeq)
	afterBase := s.baseHash
	s.mu.Unlock()
	if !ok || b2 != b {
		return nil, "", "", "", fmt.Errorf("%w: %s", ErrUnknownBranch, branchID)
	}
	if afterRev != curRev {
		return nil, "", "", "", fmt.Errorf("%w: branch %s extracted at %s, current revision is %s", ErrRevisionConflict, branchID, curRev, afterRev)
	}
	if afterBase != curBase {
		return nil, "", "", "", fmt.Errorf("%w: branch %s extracted at base %s, current base is %s", ErrBaseDriftConflict, branchID, curBase, afterBase)
	}
	return diffs, ComputeDiffDigest(curBase, diffs), curRev, curBase, nil
}

// StagedRevision holds a PREPARED BaseDir mutation whose WAL backup remains intact
// until Log.Append(KindCommitted) linearizes M (A6).
type StagedRevision struct {
	WalTxID string
	NewRev  string
	NewHash string
	newSeq  uint64
	tx      *wal.Transaction
}

// Commit atomically applies verified FileDiffs onto Base iff expectedBase matches current Base.
func (s *Store) Commit(expectedBase string, diffs []FileDiff) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.stageRevisionLocked(fmt.Sprintf("r%d", s.revSeq), expectedBase, diffs)
	if err != nil {
		return "", err
	}
	if err := s.finalizeStagedLocked(st); err != nil {
		return "", err
	}
	return st.NewHash, nil
}

// CommitRevision atomically applies verified FileDiffs iff BOTH expectedRev and expectedBase match current state (M1.2).
// Even empty-diff (Draft-only) commits increment the monotonic revision counter.
func (s *Store) CommitRevision(expectedRev, expectedBase string, diffs []FileDiff) (string, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.stageRevisionLocked(expectedRev, expectedBase, diffs)
	if err != nil {
		return "", "", err
	}
	if err := s.finalizeStagedLocked(st); err != nil {
		return "", "", err
	}
	return st.NewRev, st.NewHash, nil
}

// StageRevision validates expectedRev/expectedBase, persists wal.StatePrepared with file backups intact,
// and applies diffs to baseDir WITHOUT advancing revSeq or deleting backups until FinalizeStagedRevision (A6).
func (s *Store) StageRevision(expectedRev, expectedBase string, diffs []FileDiff) (*StagedRevision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stageRevisionLocked(expectedRev, expectedBase, diffs)
}

// FinalizeStagedRevision advances baseHash/revSeq, marks wal.StateCommitted, and removes temporary backups
// after Log.Append(KindCommitted) has durably linearized M.
func (s *Store) FinalizeStagedRevision(st *StagedRevision) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.finalizeStagedLocked(st)
}

// AbortStagedRevision rolls back baseDir from the intact WAL backup when Log.Append(KindCommitted) fails.
func (s *Store) AbortStagedRevision(st *StagedRevision) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st == nil || st.tx == nil || s.walStore == nil {
		return nil
	}
	if err := s.walStore.RollbackFS(st.tx, "aborted staged revision before Log COMMITTED M"); err != nil {
		if actual, hErr := HashDirectory(s.baseDir); hErr == nil {
			s.baseHash = actual
		}
		return err
	}
	return nil
}

// ReconcilePendingWAL retries saving a previously failed PREPARED -> COMMITTED WAL transition
// and unblocks filesystem admissions once the WAL state is durably persisted.
func (s *Store) ReconcilePendingWAL() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.walBlockedErr == nil {
		return nil
	}
	if s.pendingWALTx == nil || s.walStore == nil {
		return s.walBlockedErr
	}
	s.pendingWALTx.State = wal.StateCommitted
	if err := s.walStore.Save(s.pendingWALTx); err != nil {
		s.walBlockedErr = fmt.Errorf("%w: tx %s: %v", ErrWALFinalizationBlocked, s.pendingWALTx.TxID, err)
		return s.walBlockedErr
	}
	s.walStore.CleanupBackup(s.pendingWALTx.TxID)
	s.pendingWALTx = nil
	s.walBlockedErr = nil
	return nil
}

func (s *Store) stageRevisionLocked(expectedRev, expectedBase string, diffs []FileDiff) (*StagedRevision, error) {
	if s.walBlockedErr != nil {
		return nil, s.walBlockedErr
	}
	curRev := fmt.Sprintf("r%d", s.revSeq)
	if expectedRev != curRev {
		return nil, fmt.Errorf("%w: expected %s, got %s", ErrRevisionConflict, expectedRev, curRev)
	}
	if s.baseHash != expectedBase {
		return nil, fmt.Errorf("%w: expected %s, got %s", ErrBaseDriftConflict, expectedBase, s.baseHash)
	}
	// Validate and canonicalize all diff paths BEFORE mutating any file or writing backups.
	type resolvedDiff struct {
		diff     FileDiff
		slashRel string
		target   string
	}
	resolved := make([]resolvedDiff, 0, len(diffs))
	walFiles := make([]wal.FileChange, 0, len(diffs))
	deletedPaths := make(map[string]struct{})
	for _, d := range diffs {
		slashRel, osRel, err := canonicalizeDiffPath(d.Path)
		if err != nil {
			return nil, err
		}
		if IsNullspacePath(slashRel) {
			return nil, fmt.Errorf("%w: nullspace path %q is forbidden in commits", ErrUnsafeDiffPath, d.Path)
		}
		switch d.Op {
		case "delete", "add", "modify":
		default:
			return nil, fmt.Errorf("unknown diff op %q", d.Op)
		}
		target := filepath.Join(s.baseDir, osRel)
		if relCheck, err := filepath.Rel(s.baseDir, target); err != nil || relCheck == "." || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
			return nil, fmt.Errorf("diff path %q escapes baseDir", d.Path)
		}
		resolved = append(resolved, resolvedDiff{diff: d, slashRel: slashRel, target: target})
		walFiles = append(walFiles, wal.FileChange{Path: slashRel, Operation: d.Op, SHA256: d.SHA256})
		if d.Op == "delete" {
			deletedPaths[slashRel] = struct{}{}
		}
	}
	for _, item := range resolved {
		if item.diff.Op != "add" && item.diff.Op != "modify" {
			continue
		}
		parts := strings.Split(item.slashRel, "/")
		ancestorsAllDirs := true
		for i := 0; i < len(parts)-1; i++ {
			ancSlash := strings.Join(parts[:i+1], "/")
			ancPath := filepath.Join(s.baseDir, filepath.FromSlash(ancSlash))
			ancInfo, ancErr := os.Lstat(ancPath)
			if ancErr != nil {
				if errors.Is(ancErr, os.ErrNotExist) {
					ancestorsAllDirs = false
					break
				}
				return nil, ancErr
			}
			if ancInfo.Mode()&fs.ModeSymlink != 0 {
				return nil, fmt.Errorf("%w: symlink ancestor %q for diff path %q", ErrUnsafeDiffPath, ancSlash, item.diff.Path)
			}
			if !ancInfo.IsDir() {
				if ancInfo.Mode().IsRegular() {
					if _, deleted := deletedPaths[ancSlash]; deleted {
						ancestorsAllDirs = false
						break
					}
				}
				return nil, fmt.Errorf("%w: non-directory ancestor %q for diff path %q", ErrUnsafeDiffPath, ancSlash, item.diff.Path)
			}
		}
		if !ancestorsAllDirs {
			continue
		}
		if info, statErr := os.Lstat(item.target); statErr == nil {
			if info.Mode()&fs.ModeSymlink != 0 {
				return nil, fmt.Errorf("%w: target %q is an existing symlink", ErrUnsafeDiffPath, item.diff.Path)
			}
			if info.IsDir() {
				if err := ensureDirOnlyEmptyOrNullspaceExcept(item.target, item.slashRel, item.diff.Path, deletedPaths); err != nil {
					return nil, err
				}
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return nil, statErr
		}
	}

	var tx *wal.Transaction
	if s.walStore != nil && len(diffs) > 0 {
		txID := fmt.Sprintf("tree-%d", time.Now().UnixNano())
		var err error
		tx, err = s.walStore.Begin(txID, "tree", s.baseDir, wal.StateID(expectedBase), ComputeDiffDigest(expectedBase, diffs), walFiles, nil)
		if err != nil {
			return nil, fmt.Errorf("begin tree WAL: %w", err)
		}
		tx.State = wal.StateApplyingFS
		if err := s.walStore.Save(tx); err != nil {
			_ = s.walStore.RollbackFS(tx, err.Error())
			return nil, fmt.Errorf("persist tree APPLYING_FS: %w", err)
		}
	}

	rollbackOnErr := func(cause error) (*StagedRevision, error) {
		if tx != nil {
			if rbErr := s.walStore.RollbackFS(tx, cause.Error()); rbErr != nil {
				if actual, hErr := HashDirectory(s.baseDir); hErr == nil {
					s.baseHash = actual
				}
				return nil, fmt.Errorf("%w (rollback failed: %v)", cause, rbErr)
			}
		}
		return nil, cause
	}

	// Pass 1: apply deletes and prune empty ancestor directories so dir-to-file
	// replacements do not fail with EISDIR in Pass 2.
	for _, item := range resolved {
		if item.diff.Op != "delete" {
			continue
		}
		target := item.target
		if err := os.RemoveAll(target); err != nil {
			return rollbackOnErr(err)
		}
		parent := filepath.Dir(target)
		if err := syncDir(parent); err != nil {
			return rollbackOnErr(err)
		}
		if err := pruneEmptyParentsSynced(s.baseDir, parent); err != nil {
			return rollbackOnErr(err)
		}
	}
	// Pass 2: apply adds and modifies.
	for _, item := range resolved {
		d := item.diff
		if d.Op != "add" && d.Op != "modify" {
			continue
		}
		target := item.target
		if err := mkdirAllSynced(s.baseDir, filepath.Dir(target)); err != nil {
			return rollbackOnErr(err)
		}
		if info, statErr := os.Lstat(target); statErr == nil {
			if info.IsDir() {
				if err := ensureDirOnlyEmptyOrNullspace(target, d.Path); err != nil {
					return rollbackOnErr(err)
				}
				if err := os.RemoveAll(target); err != nil {
					return rollbackOnErr(err)
				}
				if err := syncDir(filepath.Dir(target)); err != nil {
					return rollbackOnErr(err)
				}
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return rollbackOnErr(statErr)
		}
		if err := writeFileSyncedAtomic(target, d.Data, 0o644); err != nil {
			return rollbackOnErr(err)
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
	var walTxID string
	if tx != nil {
		tx.NewRoot = wal.StateID(newHash)
		tx.State = wal.StatePrepared
		if err := s.walStore.Save(tx); err != nil {
			return rollbackOnErr(fmt.Errorf("mark tree WAL prepared: %w", err))
		}
		walTxID = tx.TxID
	}
	nextSeq := s.revSeq + 1
	return &StagedRevision{
		WalTxID: walTxID,
		NewRev:  fmt.Sprintf("r%d", nextSeq),
		NewHash: newHash,
		newSeq:  nextSeq,
		tx:      tx,
	}, nil
}

func (s *Store) finalizeStagedLocked(st *StagedRevision) error {
	if st == nil {
		return errors.New("tree: nil staged revision")
	}
	s.baseHash = st.NewHash
	if st.newSeq > s.revSeq {
		s.revSeq = st.newSeq
	}
	if st.tx != nil && s.walStore != nil {
		st.tx.State = wal.StateCommitted
		if err := s.walStore.Save(st.tx); err != nil {
			s.pendingWALTx = st.tx
			s.walBlockedErr = fmt.Errorf("%w: tx %s: %v", ErrWALFinalizationBlocked, st.tx.TxID, err)
			return s.walBlockedErr
		}
		s.walStore.CleanupBackup(st.tx.TxID)
	}
	return nil
}

// CheckOrthogonal verifies structural preconditions for local commutation: both ReadSets Known,
// same Base, disjoint write/write and write/read paths (including file-vs-directory prefix collisions),
// no directory-read membership conflicts, and disjoint delivery slots.
func CheckOrthogonal(p1, p2 PatchFootprint) ([]FileDiff, error) {
	if !p1.ReadSetKnown || !p2.ReadSetKnown {
		return nil, ErrUnknownFootprint
	}
	if p1.Base != p2.Base {
		return nil, fmt.Errorf("%w: mismatched base %s vs %s", ErrBaseDriftConflict, p1.Base, p2.Base)
	}
	r1Files, r1Dirs := splitNormalizedReadSet(p1.ReadSet)
	r2Files, r2Dirs := splitNormalizedReadSet(p2.ReadSet)
	w1 := normalizedWriteSet(p1.WriteSet, p1.FileDiffs)
	w2 := normalizedWriteSet(p2.WriteSet, p2.FileDiffs)

	for a := range w1 {
		for b := range w2 {
			if pathsOverlap(a, b) {
				return nil, fmt.Errorf("%w: write-write conflict on %s vs %s", ErrNonOrthogonal, a, b)
			}
		}
		for b := range r2Files {
			if pathsOverlap(a, b) {
				return nil, fmt.Errorf("%w: write-read conflict on %s vs %s", ErrNonOrthogonal, a, b)
			}
		}
	}
	for a := range w2 {
		for b := range r1Files {
			if pathsOverlap(a, b) {
				return nil, fmt.Errorf("%w: read-write conflict on %s vs %s", ErrNonOrthogonal, b, a)
			}
		}
	}
	if err := checkDirReadConflict(r1Dirs, p2.FileDiffs, p2.WriteSet); err != nil {
		return nil, err
	}
	if err := checkDirReadConflict(r2Dirs, p1.FileDiffs, p1.WriteSet); err != nil {
		return nil, err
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

// IsNullspacePath returns true for repository metadata (.git and case/Windows aliases),
// transient caches, and temp debris stripped during projection (Axiom 4).
func IsNullspacePath(rel string) bool {
	slash := filepath.ToSlash(rel)
	parts := strings.Split(slash, "/")
	for _, p := range parts {
		if isGitMetadataSegment(p) {
			return true
		}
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

func isGitMetadataSegment(p string) bool {
	if strings.EqualFold(p, ".git") {
		return true
	}
	trimmed := strings.TrimRight(p, ". ")
	return strings.EqualFold(trimmed, ".git") || strings.EqualFold(trimmed, "git~1")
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
	return hashCollectedFiles(files), nil
}

func hashCollectedFiles(files map[string]fileEntry) string {
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		fmt.Fprintf(h, "%s=%s\n", k, files[k].sum)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

type fileEntry struct {
	sum  string
	data []byte
}

func collectFiles(root string) (map[string]fileEntry, error) {
	return collectFilesWithOptions(root, false)
}

func collectFilesWithOptions(root string, rejectSymlinks bool) (map[string]fileEntry, error) {
	if rejectSymlinks {
		if info, err := os.Lstat(root); err != nil {
			return nil, err
		} else if info.Mode()&fs.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: branch root %q is a symlink", ErrUnsafeDiffPath, filepath.Base(root))
		}
	}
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
		if strings.ContainsRune(rel, '\\') {
			return fmt.Errorf("unsafe path containing backslash %q", rel)
		}
		if rejectSymlinks && d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink %q in branch directory", ErrUnsafeDiffPath, filepath.ToSlash(rel))
		}
		if d.IsDir() {
			return nil
		}
		if d.Type()&fs.ModeSymlink == 0 && !d.Type().IsRegular() {
			return fmt.Errorf("%w: non-regular file %q", ErrUnsafeDiffPath, filepath.ToSlash(rel))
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

func diffFileMaps(baseFiles, branchFiles map[string]fileEntry) []FileDiff {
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
	return diffs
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
		if d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink %q in base directory", ErrUnsafeDiffPath, filepath.ToSlash(rel))
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink %q in base directory", ErrUnsafeDiffPath, filepath.ToSlash(rel))
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			return fmt.Errorf("%w: non-regular file %q in base directory", ErrUnsafeDiffPath, filepath.ToSlash(rel))
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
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

func normalizeFootprintPath(raw string) (string, bool) {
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

func splitNormalizedReadSet(items []string) (files map[string]struct{}, dirs []string) {
	files = make(map[string]struct{}, len(items))
	dirSet := make(map[string]struct{})
	for _, it := range items {
		norm, isDir := normalizeFootprintPath(it)
		if isDir {
			dirSet[norm] = struct{}{}
		} else {
			files[norm] = struct{}{}
		}
	}
	for d := range dirSet {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	return files, dirs
}

func normalizedWriteSet(writeSet []string, diffs []FileDiff) map[string]struct{} {
	m := make(map[string]struct{}, len(writeSet)+len(diffs))
	for _, it := range writeSet {
		norm, _ := normalizeFootprintPath(it)
		m[strings.TrimSuffix(norm, "/")] = struct{}{}
	}
	for _, d := range diffs {
		norm, _ := normalizeFootprintPath(d.Path)
		m[strings.TrimSuffix(norm, "/")] = struct{}{}
	}
	return m
}

func pathsOverlap(a, b string) bool {
	return a == b || strings.HasPrefix(b, a+"/") || strings.HasPrefix(a, b+"/")
}

func checkDirReadConflict(dirMarkers []string, otherDiffs []FileDiff, otherWriteSet []string) error {
	if len(dirMarkers) == 0 {
		return nil
	}
	diffSeen := make(map[string]struct{}, len(otherDiffs))
	type mut struct {
		path string
		op   string
	}
	muts := make([]mut, 0, len(otherDiffs)+len(otherWriteSet))
	for _, d := range otherDiffs {
		norm, _ := normalizeFootprintPath(d.Path)
		p := strings.TrimSuffix(norm, "/")
		diffSeen[p] = struct{}{}
		muts = append(muts, mut{path: p, op: d.Op})
	}
	for _, w := range otherWriteSet {
		norm, _ := normalizeFootprintPath(w)
		p := strings.TrimSuffix(norm, "/")
		if _, ok := diffSeen[p]; !ok {
			muts = append(muts, mut{path: p, op: "write"})
		}
	}
	for _, dirMarker := range dirMarkers {
		dirBare := strings.TrimSuffix(dirMarker, "/")
		for _, m := range muts {
			if m.op == "modify" {
				if dirMarker != "." && (m.path == dirBare || strings.HasPrefix(dirMarker, m.path+"/")) {
					return fmt.Errorf("%w: directory-read conflict on %s vs %s %s", ErrNonOrthogonal, dirMarker, m.op, m.path)
				}
				continue
			}
			if dirMarker == "." || strings.HasPrefix(m.path, dirMarker) || m.path == dirBare || strings.HasPrefix(dirMarker, m.path+"/") {
				return fmt.Errorf("%w: directory-read conflict on %s vs %s %s", ErrNonOrthogonal, dirMarker, m.op, m.path)
			}
		}
	}
	return nil
}

func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func ensureDirOnlyEmptyOrNullspace(target, relPath string) error {
	return ensureDirOnlyEmptyOrNullspaceExcept(target, "", relPath, nil)
}

func ensureDirOnlyEmptyOrNullspaceExcept(target, targetSlashRel, relPath string, deletedPaths map[string]struct{}) error {
	return filepath.WalkDir(target, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == target {
			return nil
		}
		rel, err := filepath.Rel(target, p)
		if err != nil {
			return err
		}
		if IsNullspacePath(rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%w: cannot replace directory %q containing symlink %q", ErrUnsafeDiffPath, relPath, filepath.ToSlash(rel))
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%w: cannot replace directory %q containing symlink %q", ErrUnsafeDiffPath, relPath, filepath.ToSlash(rel))
		}
		if info.IsDir() {
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: cannot replace directory %q containing non-regular entry %q", ErrUnsafeDiffPath, relPath, filepath.ToSlash(rel))
		}
		if len(deletedPaths) > 0 {
			fullSlashRel := targetSlashRel + "/" + filepath.ToSlash(rel)
			if _, ok := deletedPaths[fullSlashRel]; ok {
				return nil
			}
		}
		return fmt.Errorf("%w: cannot replace directory %q containing non-nullspace entry %q", ErrUnsafeDiffPath, relPath, filepath.ToSlash(rel))
	})
}

func pruneEmptyParentsSynced(rootDir, dir string) error {
	rootClean := filepath.Clean(rootDir)
	cur := filepath.Clean(dir)
	for cur != rootClean {
		rel, err := filepath.Rel(rootClean, cur)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			break
		}
		parent := filepath.Dir(cur)
		if err := os.Remove(cur); err != nil {
			break
		}
		if err := syncDir(parent); err != nil {
			return err
		}
		cur = parent
	}
	return nil
}

func mkdirAllSynced(rootDir, dir string) error {
	rootClean := filepath.Clean(rootDir)
	dirClean := filepath.Clean(dir)
	var toCreate []string
	cur := dirClean
	for {
		if _, err := os.Stat(cur); err == nil {
			break
		} else if !os.IsNotExist(err) {
			return err
		}
		toCreate = append(toCreate, cur)
		if cur == rootClean {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	if len(toCreate) == 0 {
		return nil
	}
	if err := os.MkdirAll(dirClean, 0o755); err != nil {
		return err
	}
	for _, created := range toCreate {
		if err := syncDir(created); err != nil {
			return err
		}
	}
	return syncDir(cur)
}

func writeFileSyncedAtomic(target string, data []byte, perm os.FileMode) error {
	tmp := target + ".aios-tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(filepath.Dir(target))
}

func canonicalizeDiffPath(raw string) (string, string, error) {
	if strings.TrimSpace(raw) == "" || strings.ContainsRune(raw, 0) {
		return "", "", fmt.Errorf("unsafe empty or null diff path %q", raw)
	}
	if strings.ContainsRune(raw, '\\') {
		return "", "", fmt.Errorf("unsafe diff path containing backslash %q", raw)
	}
	if strings.HasPrefix(raw, "/") || filepath.IsAbs(raw) || filepath.VolumeName(raw) != "" || (len(raw) >= 2 && raw[1] == ':') {
		return "", "", fmt.Errorf("unsafe absolute diff path %q", raw)
	}
	osRel := filepath.Clean(filepath.FromSlash(raw))
	if osRel == "." || osRel == ".." ||
		strings.HasPrefix(osRel, ".."+string(filepath.Separator)) ||
		filepath.IsAbs(osRel) ||
		strings.ContainsRune(osRel, '\\') {
		return "", "", fmt.Errorf("unsafe diff path %q", raw)
	}
	slashRel := filepath.ToSlash(osRel)
	if strings.ContainsRune(slashRel, '\\') {
		return "", "", fmt.Errorf("unsafe diff path containing backslash %q", raw)
	}
	return slashRel, osRel, nil
}

func toSet(items []string) map[string]struct{} {
	m := make(map[string]struct{}, len(items))
	for _, it := range items {
		m[filepath.ToSlash(it)] = struct{}{}
	}
	return m
}
