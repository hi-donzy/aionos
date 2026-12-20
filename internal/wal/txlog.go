package wal

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// StateID uniquely identifies an immutable workspace snapshot.
type StateID string

// FileChange represents a single net file mutation between base and head.
type FileChange struct {
	Path      string `json:"path"`
	Operation string `json:"operation"` // "add" | "modify" | "delete"
	SHA256    string `json:"sha256,omitempty"`
}

// StagedAction represents an intercepted external write action held in the Outbox.
type StagedAction struct {
	ID         string    `json:"id"`
	Method     string    `json:"method"`
	TargetHost string    `json:"target_host"`
	TargetPath string    `json:"target_path"`
	PayloadSum string    `json:"payload_sha256"`
	CreatedAt  time.Time `json:"created_at"`
}

// TxState tracks the durable lifecycle of an Apply + Outbox transaction.
type TxState string

const (
	StatePreparing            TxState = "PREPARING"
	StateApplyingFS           TxState = "APPLYING_FS"
	StatePrepared             TxState = "PREPARED" // FS staged with backup intact; awaiting Log COMMITTED linearization M
	StateFSCommitted          TxState = "FS_COMMITTED"
	StateDispatchingOutbox    TxState = "DISPATCHING_OUTBOX"
	StateCommitted            TxState = "COMMITTED"
	StateRolledBack           TxState = "ROLLED_BACK"
	StatePartialOutboxFailed  TxState = "PARTIAL_OUTBOX_FAILED"
	StatePartialOutboxUnknown TxState = "PARTIAL_OUTBOX_UNKNOWN"
)

// OutboxState tracks each external side-effect across Point A (in-flight fence).
type OutboxState string

const (
	OutboxPending          OutboxState = "PENDING"
	OutboxInFlight         OutboxState = "IN_FLIGHT"          // Point A persisted before network write
	OutboxDispatched       OutboxState = "DISPATCHED"         // Upstream receipt received
	OutboxFailed           OutboxState = "FAILED"             // Definite failure returned
	OutboxUnknownMaybeSent OutboxState = "UNKNOWN_MAYBE_SENT" // Crashed after Point A; NEVER auto-retry
)

// FileBackupRecord captures how to roll back one file mutation on mid-apply crash.
type FileBackupRecord struct {
	Path        string `json:"path"`
	Operation   string `json:"operation"` // "add" | "modify" | "delete"
	HadOriginal bool   `json:"hadOriginal"`
	BackupRel   string `json:"backupRel,omitempty"`
}

// OutboxEntry records durable delivery state for one external write action.
type OutboxEntry struct {
	Action        StagedAction `json:"action"`
	State         OutboxState  `json:"state"`
	ReceiptStatus int          `json:"receiptStatus,omitempty"`
	Error         string       `json:"error,omitempty"`
	UpdatedAt     time.Time    `json:"updatedAt"`
}

// Transaction is the durable WAL record persisted on host disk via fsync + atomic rename.
type Transaction struct {
	TxID        string             `json:"txID"`
	SessionID   string             `json:"sessionID"`
	RepoDir     string             `json:"repoDir"`
	BaseRoot    StateID            `json:"baseRoot"`
	NewRoot     StateID            `json:"newRoot,omitempty"`
	DeltaDigest string             `json:"deltaDigest"`
	State       TxState            `json:"state"`
	Files       []FileBackupRecord `json:"files"`
	Outbox      []OutboxEntry      `json:"outbox"`
	Signature   string             `json:"signature,omitempty"` // Hybrid Ed25519 + ML-DSA-65 audit signature
	Error       string             `json:"error,omitempty"`
	CreatedAt   time.Time          `json:"createdAt"`
	UpdatedAt   time.Time          `json:"updatedAt"`
}

// Store manages durable WAL records and per-transaction backup snapshots under Dir.
type Store struct {
	Dir               string
	AllowedRepoDir    string
	VerifyRollForward func(tx Transaction) error
	syncDirFn         func(dir string) error
	mu                sync.Mutex
}

// NewStore creates or opens a WAL directory on disk.
func NewStore(dir string) (*Store, error) {
	return newStoreWithSync(dir, syncDir)
}

func newStoreWithSync(dir string, syncFn func(string) error) (*Store, error) {
	if syncFn == nil {
		syncFn = syncDir
	}
	if err := mkdirAllSynced(dir, 0o755, syncFn); err != nil {
		return nil, err
	}
	if err := syncDirAncestry(dir, syncFn); err != nil {
		return nil, err
	}
	return &Store{Dir: dir, syncDirFn: syncFn}, nil
}

func (s *Store) syncDir(dir string) error {
	if s.syncDirFn != nil {
		return s.syncDirFn(dir)
	}
	return syncDir(dir)
}

func (s *Store) mkdirAllSynced(dir string, perm os.FileMode) error {
	return mkdirAllSynced(dir, perm, s.syncDir)
}

func (s *Store) copyFileSynced(src, dst string) error {
	return copyFileSyncedWithSync(src, dst, s.syncDir)
}

// Begin prepares a new transaction, backing up all affected original host files BEFORE any mutation.
func (s *Store) Begin(txID, sessionID, repoDir string, baseRoot StateID, deltaDigest string, files []FileChange, outbox []StagedAction) (*Transaction, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := validateTxID(txID); err != nil {
		return nil, fmt.Errorf("wal begin: %w", err)
	}
	repoClean, err := s.validateRepoDir(repoDir)
	if err != nil {
		return nil, fmt.Errorf("wal begin: %w", err)
	}

	backupDir := s.backupDir(txID)
	if err := rejectSymlink(backupDir); err != nil {
		return nil, fmt.Errorf("wal begin: %w", err)
	}
	validated := make([]struct {
		change   FileChange
		canonRel string
		origPath string
		dstPath  string
	}, 0, len(files))
	for _, f := range files {
		cleanRel, err := validateRelPath(f.Path)
		if err != nil {
			return nil, fmt.Errorf("wal begin: %w", err)
		}
		origPath, err := resolveContainedNoSymlink(repoClean, cleanRel)
		if err != nil {
			return nil, fmt.Errorf("wal begin: %w", err)
		}
		dstPath, err := resolveContainedNoSymlink(backupDir, cleanRel)
		if err != nil {
			return nil, fmt.Errorf("wal begin: %w", err)
		}
		validated = append(validated, struct {
			change   FileChange
			canonRel string
			origPath string
			dstPath  string
		}{change: f, canonRel: filepath.ToSlash(cleanRel), origPath: origPath, dstPath: dstPath})
	}

	if err := s.mkdirAllSynced(backupDir, 0o755); err != nil {
		_ = os.RemoveAll(backupDir)
		return nil, fmt.Errorf("wal begin create backup dir: %w", err)
	}

	backupClean := filepath.Clean(backupDir)
	dirtyBackupDirs := map[string]struct{}{
		filepath.Clean(s.Dir): {},
		backupClean:           {},
	}

	now := time.Now().UTC()
	recs := make([]FileBackupRecord, 0, len(validated))
	for _, item := range validated {
		f := item.change
		rec := FileBackupRecord{
			Path:      item.canonRel,
			Operation: f.Operation,
		}
		if info, err := os.Lstat(item.origPath); err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				_ = os.RemoveAll(backupDir)
				return nil, fmt.Errorf("wal begin: symlink path %q rejected", item.canonRel)
			}
			if !info.IsDir() {
				rec.HadOriginal = true
				rec.BackupRel = item.canonRel
				if err := s.mkdirAllSynced(filepath.Dir(item.dstPath), 0o755); err != nil {
					_ = os.RemoveAll(backupDir)
					return nil, fmt.Errorf("backup dir %s: %w", item.canonRel, err)
				}
				if err := s.copyFileSynced(item.origPath, item.dstPath); err != nil {
					_ = os.RemoveAll(backupDir)
					return nil, fmt.Errorf("backup original %s: %w", item.canonRel, err)
				}
				for dir := filepath.Dir(item.dstPath); ; dir = filepath.Dir(dir) {
					dirtyBackupDirs[dir] = struct{}{}
					if dir == backupClean || filepath.Dir(dir) == dir {
						break
					}
				}
			}
		} else if !os.IsNotExist(err) && !errors.Is(err, syscall.ENOTDIR) {
			_ = os.RemoveAll(backupDir)
			return nil, fmt.Errorf("wal begin stat %s: %w", item.canonRel, err)
		}
		recs = append(recs, rec)
	}

	backupDirsToSync := make([]string, 0, len(dirtyBackupDirs))
	for d := range dirtyBackupDirs {
		backupDirsToSync = append(backupDirsToSync, d)
	}
	sort.Strings(backupDirsToSync)
	for _, d := range backupDirsToSync {
		if err := s.syncDir(d); err != nil {
			_ = os.RemoveAll(backupDir)
			return nil, fmt.Errorf("wal begin sync dir %s: %w", d, err)
		}
	}

	ob := make([]OutboxEntry, 0, len(outbox))
	for _, act := range outbox {
		ob = append(ob, OutboxEntry{
			Action:    act,
			State:     OutboxPending,
			UpdatedAt: now,
		})
	}

	tx := &Transaction{
		TxID:        txID,
		SessionID:   sessionID,
		RepoDir:     repoClean,
		BaseRoot:    baseRoot,
		DeltaDigest: deltaDigest,
		State:       StatePreparing,
		Files:       recs,
		Outbox:      ob,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := s.persistLocked(tx); err != nil {
		return nil, err
	}
	return tx, nil
}

// Save atomically persists updated transaction state (fsync + rename).
func (s *Store) Save(tx *Transaction) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := validateTxID(tx.TxID); err != nil {
		return fmt.Errorf("wal save: %w", err)
	}
	tx.UpdatedAt = time.Now().UTC()
	return s.persistLocked(tx)
}

// CleanupBackup removes temporary backup files once a transaction reaches terminal durable state.
func (s *Store) CleanupBackup(txID string) {
	if err := validateTxID(txID); err != nil {
		return
	}
	_ = os.RemoveAll(s.backupDir(txID))
}

// RollbackFS restores RepoDir byte-for-byte from a transaction's backup directory and marks ROLLED_BACK.
func (s *Store) RollbackFS(tx *Transaction, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := validateTxID(tx.TxID); err != nil {
		return fmt.Errorf("wal rollback: %w", err)
	}
	repoClean, err := s.validateRepoDir(tx.RepoDir)
	if err != nil {
		return fmt.Errorf("wal rollback: %w", err)
	}
	backupDir := s.backupDir(tx.TxID)
	if err := rejectSymlink(backupDir); err != nil {
		return fmt.Errorf("wal rollback: %w", err)
	}

	type resolvedRec struct {
		rec    FileBackupRecord
		target string
		src    string
	}
	resolved := make([]resolvedRec, 0, len(tx.Files))
	for _, rec := range tx.Files {
		cleanRel, err := validateRelPath(rec.Path)
		if err != nil {
			return fmt.Errorf("wal rollback: %w", err)
		}
		target, err := resolveContainedNoSymlink(repoClean, cleanRel)
		if err != nil {
			return fmt.Errorf("wal rollback: %w", err)
		}
		src, err := resolveContainedNoSymlink(backupDir, cleanRel)
		if err != nil {
			return fmt.Errorf("wal rollback: %w", err)
		}
		resolved = append(resolved, resolvedRec{rec: rec, target: target, src: src})
	}

	dirtyDirs := make(map[string]struct{})

	// Pass 1: Remove newly added paths and prune empty directories created during the interrupted apply
	// BEFORE restoring original files (handles valid file-to-directory transitions like delete "a", add "a/b").
	for _, item := range resolved {
		if item.rec.HadOriginal {
			continue
		}
		if _, statErr := os.Lstat(item.target); statErr != nil {
			if !os.IsNotExist(statErr) && !errors.Is(statErr, syscall.ENOTDIR) {
				return fmt.Errorf("wal rollback stat %s: %w", item.rec.Path, statErr)
			}
		} else {
			if err := os.RemoveAll(item.target); err != nil {
				return fmt.Errorf("wal rollback remove %s: %w", item.rec.Path, err)
			}
			purgeDirtySubtree(dirtyDirs, item.target)
			dirtyDirs[filepath.Dir(item.target)] = struct{}{}
		}
		// Prune now-empty ancestor directories strictly inside RepoDir.
		survivingDir := repoClean
		for dir := filepath.Dir(item.target); dir != repoClean && strings.HasPrefix(dir, repoClean+string(os.PathSeparator)); dir = filepath.Dir(dir) {
			dInfo, dErr := os.Lstat(dir)
			if dErr != nil {
				if os.IsNotExist(dErr) {
					delete(dirtyDirs, dir)
					continue
				}
				if errors.Is(dErr, syscall.ENOTDIR) {
					break
				}
				return fmt.Errorf("wal rollback stat dir %s: %w", dir, dErr)
			}
			if !dInfo.IsDir() {
				break
			}
			err := os.Remove(dir)
			if err == nil {
				purgeDirtySubtree(dirtyDirs, dir)
				dirtyDirs[filepath.Dir(dir)] = struct{}{}
				continue
			}
			if os.IsNotExist(err) {
				delete(dirtyDirs, dir)
				continue
			}
			if errors.Is(err, syscall.ENOTEMPTY) || errors.Is(err, syscall.EEXIST) {
				dirtyDirs[dir] = struct{}{}
				survivingDir = dir
				break
			}
			if entries, rErr := os.ReadDir(dir); rErr == nil && len(entries) > 0 {
				dirtyDirs[dir] = struct{}{}
				survivingDir = dir
				break
			}
			return fmt.Errorf("wal rollback prune dir %s: %w", dir, err)
		}
		if info, err := os.Lstat(survivingDir); err == nil && info.IsDir() {
			dirtyDirs[survivingDir] = struct{}{}
		}
	}

	// Pass 2: Restore backed-up original files, clearing any conflicting directory topology first.
	for _, item := range resolved {
		if !item.rec.HadOriginal {
			continue
		}
		info, err := os.Lstat(item.target)
		if err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("wal rollback stat %s: %w", item.rec.Path, err)
		}
		if err == nil && info.IsDir() {
			if rmErr := os.RemoveAll(item.target); rmErr != nil {
				return fmt.Errorf("clear conflicting dir %s before restore: %w", item.rec.Path, rmErr)
			}
			purgeDirtySubtree(dirtyDirs, item.target)
			dirtyDirs[filepath.Dir(item.target)] = struct{}{}
		}
		if err := s.mkdirAllSynced(filepath.Dir(item.target), 0o755); err != nil {
			return fmt.Errorf("wal rollback mkdir %s: %w", item.rec.Path, err)
		}
		if err := s.copyFileSynced(item.src, item.target); err != nil {
			return fmt.Errorf("restore backup %s: %w", item.rec.Path, err)
		}
		for dir := filepath.Dir(item.target); ; dir = filepath.Dir(dir) {
			dirtyDirs[dir] = struct{}{}
			if dir == repoClean || filepath.Dir(dir) == dir {
				break
			}
		}
	}

	if len(dirtyDirs) > 0 {
		dirs := make([]string, 0, len(dirtyDirs))
		for d := range dirtyDirs {
			dirs = append(dirs, d)
		}
		sort.Strings(dirs)
		for _, d := range dirs {
			if err := s.syncDir(d); err != nil {
				return fmt.Errorf("wal rollback sync dir %s: %w", d, err)
			}
		}
	}

	tx.State = StateRolledBack
	tx.Error = reason
	tx.UpdatedAt = time.Now().UTC()
	if err := s.persistLocked(tx); err != nil {
		return err
	}
	_ = os.RemoveAll(backupDir)
	return nil
}

// RecoverAll scans all WAL records on startup and rolls back any uncommitted transactions.
func (s *Store) RecoverAll() ([]Transaction, error) {
	return s.RecoverWithCommitted(nil)
}

// RecoverWithCommitted scans all WAL records on startup and reconciles StatePrepared against Log COMMITTED M:
//   - PREPARING / APPLYING_FS -> restores backed-up host files and marks ROLLED_BACK
//   - PREPARED with TxID in committedTxIDs -> promotes to COMMITTED and removes backup (post-M crash roll-forward)
//   - PREPARED without TxID in committedTxIDs -> restores backed-up host files and marks ROLLED_BACK (pre-M crash rollback)
//   - DISPATCHING_OUTBOX with IN_FLIGHT -> marks action UNKNOWN_MAYBE_SENT (never auto-retries external I/O)
func (s *Store) RecoverWithCommitted(committedTxIDs map[string]bool) ([]Transaction, error) {
	txs, err := s.listStrict()
	if err != nil {
		return nil, err
	}
	var recovered []Transaction
	for i := range txs {
		tx := &txs[i]
		switch tx.State {
		case StatePreparing, StateApplyingFS:
			if err := s.RollbackFS(tx, "recovered from crash during filesystem apply"); err != nil {
				return recovered, err
			}
			recovered = append(recovered, *tx)

		case StatePrepared:
			if committedTxIDs != nil && committedTxIDs[tx.TxID] {
				repoClean, err := s.validateRepoDir(tx.RepoDir)
				if err != nil {
					return recovered, fmt.Errorf("wal recover: %w", err)
				}
				for _, rec := range tx.Files {
					cleanRel, err := validateRelPath(rec.Path)
					if err != nil {
						return recovered, fmt.Errorf("wal recover: %w", err)
					}
					if _, err := resolveContainedNoSymlink(repoClean, cleanRel); err != nil {
						return recovered, fmt.Errorf("wal recover: %w", err)
					}
				}
				if s.VerifyRollForward != nil {
					if err := s.VerifyRollForward(*tx); err != nil {
						return recovered, fmt.Errorf("wal recover roll-forward verify %s: %w", tx.TxID, err)
					}
				}
				tx.State = StateCommitted
				if err := s.Save(tx); err != nil {
					return recovered, err
				}
				s.CleanupBackup(tx.TxID)
				recovered = append(recovered, *tx)
			} else {
				if err := s.RollbackFS(tx, "rolled back uncommitted staged WAL before Log COMMITTED M"); err != nil {
					return recovered, err
				}
				recovered = append(recovered, *tx)
			}

		case StateDispatchingOutbox, StateFSCommitted:
			hasUnknown := false
			for j := range tx.Outbox {
				if tx.Outbox[j].State == OutboxInFlight {
					tx.Outbox[j].State = OutboxUnknownMaybeSent
					tx.Outbox[j].Error = "daemon crashed after Point A before upstream receipt; manual verification required (no auto-retry)"
					tx.Outbox[j].UpdatedAt = time.Now().UTC()
					hasUnknown = true
				}
			}
			if hasUnknown {
				tx.State = StatePartialOutboxUnknown
				tx.Error = "crashed with in-flight external side effect(s)"
				if err := s.Save(tx); err != nil {
					return recovered, err
				}
				recovered = append(recovered, *tx)
			}

		case StateCommitted, StateRolledBack, StatePartialOutboxFailed, StatePartialOutboxUnknown:
			// Terminal states require no recovery mutations.

		default:
			return recovered, fmt.Errorf("wal recover: unknown transaction state %q in %s", tx.State, tx.TxID)
		}
	}
	return recovered, nil
}

func (s *Store) listStrict() ([]Transaction, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []Transaction
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(s.Dir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("wal read %s: %w", e.Name(), err)
		}
		var tx Transaction
		if err := json.Unmarshal(data, &tx); err != nil {
			return nil, fmt.Errorf("wal parse %s: %w", e.Name(), err)
		}
		if err := validateTxID(tx.TxID); err != nil {
			return nil, fmt.Errorf("wal %s: %w", e.Name(), err)
		}
		if e.Name() != tx.TxID+".json" {
			return nil, fmt.Errorf("wal filename %q does not match txID %q", e.Name(), tx.TxID)
		}
		out = append(out, tx)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

// List returns all recorded transactions sorted newest-first.
func (s *Store) List() ([]Transaction, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []Transaction
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(s.Dir, e.Name()))
		if err != nil {
			continue
		}
		var tx Transaction
		if err := json.Unmarshal(data, &tx); err == nil {
			out = append(out, tx)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (s *Store) txPath(txID string) string {
	return filepath.Join(s.Dir, txID+".json")
}

func (s *Store) backupDir(txID string) string {
	return filepath.Join(s.Dir, txID+".backup")
}

func validateTxID(txID string) error {
	if strings.TrimSpace(txID) == "" || txID == "." || txID == ".." ||
		strings.ContainsAny(txID, "/\\\x00") || strings.Contains(txID, "..") ||
		filepath.Base(txID) != txID {
		return fmt.Errorf("unsafe txID %q", txID)
	}
	return nil
}

func validateRelPath(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" || strings.ContainsRune(raw, 0) {
		return "", fmt.Errorf("unsafe path %q", raw)
	}
	if strings.ContainsRune(raw, '\\') {
		return "", fmt.Errorf("unsafe path containing backslash %q", raw)
	}
	if strings.HasPrefix(raw, "/") || filepath.IsAbs(raw) ||
		filepath.VolumeName(raw) != "" ||
		(len(raw) >= 2 && raw[1] == ':') {
		return "", fmt.Errorf("unsafe absolute path %q", raw)
	}
	cleanRel := filepath.Clean(filepath.FromSlash(raw))
	if cleanRel == "." || cleanRel == ".." ||
		strings.HasPrefix(cleanRel, ".."+string(os.PathSeparator)) ||
		filepath.IsAbs(cleanRel) ||
		strings.ContainsRune(cleanRel, '\\') {
		return "", fmt.Errorf("unsafe path %q", raw)
	}
	return cleanRel, nil
}

func rejectSymlink(p string) error {
	info, err := os.Lstat(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("symlink path %q rejected", p)
	}
	return nil
}

func resolveContainedNoSymlink(rootDir, cleanRel string) (string, error) {
	rootClean := filepath.Clean(rootDir)
	target := filepath.Join(rootClean, cleanRel)
	rel, err := filepath.Rel(rootClean, target)
	if err != nil || rel == "." || rel == ".." ||
		strings.HasPrefix(rel, ".."+string(os.PathSeparator)) ||
		filepath.IsAbs(rel) {
		return "", fmt.Errorf("path %q escapes root %q", cleanRel, rootClean)
	}
	segs := strings.Split(filepath.ToSlash(cleanRel), "/")
	cur := rootClean
	for i, seg := range segs {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		info, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				break
			}
			return "", fmt.Errorf("inspect path component %q: %w", cur, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("symlink traversal rejected at %q", cleanRel)
		}
		if !info.IsDir() && i < len(segs)-1 {
			// An ancestor is a regular file (e.g. valid file-to-dir transition); no deeper symlink can exist.
			break
		}
	}
	return target, nil
}

func canonicalizePath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	abs = filepath.Clean(abs)
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return filepath.Clean(resolved), nil
	} else if !os.IsNotExist(err) {
		return "", err
	}
	var suffix []string
	cur := abs
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs, nil
		}
		suffix = append(suffix, filepath.Base(cur))
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := make([]string, 0, 1+len(suffix))
			parts = append(parts, filepath.Clean(resolved))
			for i := len(suffix) - 1; i >= 0; i-- {
				parts = append(parts, suffix[i])
			}
			return filepath.Clean(filepath.Join(parts...)), nil
		} else if !os.IsNotExist(err) {
			return "", err
		}
	}
}

func (s *Store) validateRepoDir(repoDir string) (string, error) {
	if strings.TrimSpace(repoDir) == "" || strings.ContainsRune(repoDir, 0) {
		return "", fmt.Errorf("unsafe repoDir %q", repoDir)
	}
	clean := filepath.Clean(repoDir)
	if clean == "." || clean == ".." || clean == string(os.PathSeparator) {
		return "", fmt.Errorf("unsafe repoDir %q", repoDir)
	}
	canonRepo, err := canonicalizePath(clean)
	if err != nil {
		return "", fmt.Errorf("canonicalize repoDir %q: %w", repoDir, err)
	}
	if canonRepo == string(os.PathSeparator) {
		return "", fmt.Errorf("unsafe repoDir %q", repoDir)
	}
	if s.AllowedRepoDir != "" {
		canonAllowed, err := canonicalizePath(s.AllowedRepoDir)
		if err != nil {
			return "", fmt.Errorf("canonicalize allowed repoDir: %w", err)
		}
		if canonRepo != canonAllowed {
			return "", fmt.Errorf("repoDir %q outside allowed workspace root %q", repoDir, s.AllowedRepoDir)
		}
	}
	return canonRepo, nil
}

func (s *Store) persistLocked(tx *Transaction) error {
	data, err := json.MarshalIndent(tx, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.Dir, ".wal-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, s.txPath(tx.TxID)); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return s.syncDir(s.Dir)
}

func purgeDirtySubtree(dirtyDirs map[string]struct{}, target string) {
	delete(dirtyDirs, target)
	prefix := target + string(os.PathSeparator)
	for d := range dirtyDirs {
		if strings.HasPrefix(d, prefix) {
			delete(dirtyDirs, d)
		}
	}
}

func mkdirAllSynced(dir string, perm os.FileMode, syncFn func(string) error) error {
	if syncFn == nil {
		syncFn = syncDir
	}
	clean := filepath.Clean(dir)
	cur := clean
	var missing []string
	for {
		info, err := os.Stat(cur)
		if err == nil {
			if !info.IsDir() {
				return fmt.Errorf("mkdir %s: %s is not a directory", clean, cur)
			}
			break
		}
		if !os.IsNotExist(err) {
			return err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return err
		}
		missing = append(missing, cur)
		cur = parent
	}
	if len(missing) == 0 {
		return nil
	}
	for i := len(missing) - 1; i >= 0; i-- {
		p := missing[i]
		if err := os.Mkdir(p, perm); err != nil {
			if os.IsExist(err) {
				linfo, lerr := os.Lstat(p)
				if lerr != nil {
					return lerr
				}
				if linfo.Mode()&os.ModeSymlink != 0 || !linfo.IsDir() {
					return fmt.Errorf("mkdir %s: existing path is not a directory", p)
				}
				continue
			}
			return err
		}
	}
	for _, p := range missing {
		if err := syncFn(p); err != nil {
			return err
		}
	}
	return syncFn(cur)
}

func isAncestrySyncBoundaryErr(err error) bool {
	return errors.Is(err, os.ErrPermission) ||
		errors.Is(err, syscall.EROFS) ||
		errors.Is(err, syscall.EINVAL) ||
		errors.Is(err, syscall.ENOTSUP)
}

func syncDirAncestry(dir string, syncFn func(string) error) error {
	if syncFn == nil {
		syncFn = syncDir
	}
	absDir, err := filepath.Abs(filepath.Clean(dir))
	if err != nil {
		return err
	}
	if err := syncFn(absDir); err != nil {
		return err
	}
	for cur := filepath.Dir(absDir); cur != absDir; cur = filepath.Dir(cur) {
		if err := syncFn(cur); err != nil {
			if isAncestrySyncBoundaryErr(err) {
				break
			}
			return err
		}
		if filepath.Dir(cur) == cur {
			break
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

func copyFileSynced(src, dst string) error {
	return copyFileSyncedWithSync(src, dst, syncDir)
}

func copyFileSyncedWithSync(src, dst string, syncFn func(string) error) error {
	if syncFn == nil {
		syncFn = syncDir
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp(filepath.Dir(dst), ".wal-copy-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(info.Mode().Perm()); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return syncFn(filepath.Dir(dst))
}
