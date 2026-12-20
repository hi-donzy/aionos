package log

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Kind classifies entries in the strictly monotonic append-only Log (Axiom 1).
type Kind string

const (
	KindFact      Kind = "fact"
	KindScar      Kind = "scar"
	KindWAL       Kind = "wal"
	KindPointA    Kind = "point_a"
	KindCommitted Kind = "committed"
	KindBudget    Kind = "budget"
)

// BudgetEvent durably captures a goal budget lifecycle transition in the hash-chained Log.
type BudgetEvent struct {
	Op                string `json:"op"`
	ContractDigest    string `json:"contract_digest,omitempty"`
	StepID            string `json:"step_id,omitempty"`
	Steps             int    `json:"steps,omitempty"`
	Tokens            int    `json:"tokens,omitempty"`
	CostMicros        int64  `json:"cost_micros,omitempty"`
	DiskBytes         int64  `json:"disk_bytes,omitempty"`
	MaxSteps          int    `json:"max_steps,omitempty"`
	MaxTokens         int    `json:"max_tokens,omitempty"`
	MaxCostMicros     int64  `json:"max_cost_micros,omitempty"`
	MaxWallTimeNS     int64  `json:"max_wall_time_ns,omitempty"`
	MaxDiskBytes      int64  `json:"max_disk_bytes,omitempty"`
	StartedAtUnixNano int64  `json:"started_at_unix_nano,omitempty"`
	DeadlineUnixNano  int64  `json:"deadline_unix_nano,omitempty"`
	HaltReason        string `json:"halt_reason,omitempty"`
}

// CommittedObligation durably captures one ordered external Draft registered in COMMITTED linearization M (A6).
type CommittedObligation struct {
	ActionID       string `json:"action_id"`
	Connector      string `json:"connector"`
	Operation      string `json:"operation"`
	Target         string `json:"target"`
	SlotKey        string `json:"slot_key,omitempty"`
	PayloadSHA256  string `json:"payload_sha256,omitempty"`
	PayloadB64     string `json:"payload_b64,omitempty"`
	ProposalDigest string `json:"proposal_digest,omitempty"`
	JudgeID        string `json:"judge_id,omitempty"`
	ProofSigHex    string `json:"proof_sig_hex,omitempty"`
	RingID         string `json:"ring_id,omitempty"`
	SealSigHex     string `json:"seal_sig_hex,omitempty"`
	PolicyVersion  string `json:"policy_version,omitempty"`
	DisplayDigest  string `json:"display_digest,omitempty"`
}

// ErrLedgerLocked is returned when another process/instance already holds exclusive ownership of the ledger.
var ErrLedgerLocked = errors.New("log: ledger exclusively locked by another active instance")

// ErrLedgerClosed is returned when Append is called after Close.
var ErrLedgerClosed = errors.New("log: ledger closed")

// ErrLedgerAppendFenced is returned when Append is called after an ambiguous write or fsync failure
// before Reconcile has truncated the ledger back to its last durable offset.
var ErrLedgerAppendFenced = errors.New("log: append halted after ambiguous write pending reconciliation")

// Entry is an immutable append-only record in Log.
// By A1, rewinding Tree NEVER deletes or rewinds Entry records.
type Entry struct {
	SchemaVersion int                   `json:"schema_version,omitempty"`
	Seq           uint64                `json:"seq"`
	Kind          Kind                  `json:"kind"`
	TaskID        string                `json:"task_id,omitempty"`
	TxID          string                `json:"tx_id,omitempty"`
	WalTxID       string                `json:"wal_tx_id,omitempty"`
	Revision      string                `json:"revision,omitempty"`
	BaseState     string                `json:"base_state,omitempty"`
	DiffDigest    string                `json:"diff_digest,omitempty"`
	ApprovalID    string                `json:"approval_id,omitempty"`
	ActionID      string                `json:"action_id,omitempty"`
	SlotKey       string                `json:"slot_key,omitempty"`
	SlotKnown     bool                  `json:"slot_known,omitempty"`
	Status        string                `json:"status,omitempty"`
	Summary       string                `json:"summary"`
	Provenance    string                `json:"provenance_sha256,omitempty"`
	TaintLevel    int                   `json:"taint_level"`
	Obligations   []CommittedObligation `json:"obligations,omitempty"`
	Budget        *BudgetEvent          `json:"budget,omitempty"`
	PrevHash      string                `json:"prev_hash"`
	EntryHash     string                `json:"entry_hash"`
	CreatedAt     time.Time             `json:"created_at"`
}

// HandoffView is the clearance-filtered snapshot presented when handing a task
// from Model A to Model B without leaking higher-taint facts or losing Scars.
type HandoffView struct {
	TaskID       string  `json:"task_id"`
	CursorSeq    uint64  `json:"cursor_seq"`
	MaxClearance int     `json:"max_clearance"`
	Facts        []Entry `json:"facts"`
	Scars        []Entry `json:"scars"`
	PendingActs  []Entry `json:"pending_actions"`
}

type appendFile interface {
	Write([]byte) (int, error)
	Sync() error
	Close() error
}

// Ledger implements the monotonic append-only Log with hash-chaining, exclusive lock, and fsync durability.
type Ledger struct {
	mu             sync.Mutex
	path           string
	lockFile       *os.File
	closed         bool
	entries        []Entry
	lastHash       string
	validBytes     int64
	dirtyAppendErr error
	openAppend     func(path string) (appendFile, error)
	syncDirFn      func(dir string) error
}

// Open loads or creates an append-only durable Log file at path under an exclusive OS file lock.
func Open(path string) (*Ledger, error) {
	return openWithSync(path, syncDir)
}

func openWithSync(path string, syncFn func(string) error) (*Ledger, error) {
	return openWithSyncFuncs(path, syncFn, nil)
}

func openWithSyncFuncs(path string, syncFn func(string) error, syncFileFn func(*os.File) error) (*Ledger, error) {
	if syncFn == nil {
		syncFn = syncDir
	}
	if syncFileFn == nil {
		syncFileFn = func(f *os.File) error { return f.Sync() }
	}
	dir := filepath.Dir(path)
	if err := mkdirAllSynced(dir, 0o700, syncFn); err != nil {
		return nil, fmt.Errorf("create log dir: %w", err)
	}
	if err := syncDirAncestry(dir, syncFn); err != nil {
		return nil, fmt.Errorf("fsync log dir ancestry %s: %w", dir, err)
	}
	lf, err := acquireExclusiveLock(path + ".lock")
	if err != nil {
		return nil, fmt.Errorf("lock log %s: %w", path, err)
	}
	l := &Ledger{
		path:     path,
		lockFile: lf,
		lastHash: "genesis",
		openAppend: func(p string) (appendFile, error) {
			return os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		},
		syncDirFn: syncFn,
	}
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		cf, createErr := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if createErr != nil {
			_ = releaseExclusiveLock(lf)
			return nil, fmt.Errorf("create log %s: %w", path, createErr)
		}
		if syncErr := syncFileFn(cf); syncErr != nil {
			_ = cf.Close()
			_ = releaseExclusiveLock(lf)
			return nil, fmt.Errorf("fsync new log %s: %w", path, syncErr)
		}
		if closeErr := cf.Close(); closeErr != nil {
			_ = releaseExclusiveLock(lf)
			return nil, fmt.Errorf("close new log %s: %w", path, closeErr)
		}
		if dirErr := syncFn(dir); dirErr != nil {
			_ = releaseExclusiveLock(lf)
			return nil, fmt.Errorf("fsync log dir %s: %w", dir, dirErr)
		}
		l.validBytes = 0
		return l, nil
	}
	if err != nil {
		_ = releaseExclusiveLock(lf)
		return nil, fmt.Errorf("open log %s: %w", path, err)
	}
	fClosed := false
	defer func() {
		if !fClosed {
			_ = f.Close()
		}
	}()

	reader := bufio.NewReader(f)
	var validBytes int64
	tornTail := false
	needsTrailingNL := false
	for {
		rawLine, readErr := reader.ReadBytes('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			_ = releaseExclusiveLock(lf)
			return nil, fmt.Errorf("read log %s: %w", path, readErr)
		}
		if len(rawLine) == 0 && errors.Is(readErr, io.EOF) {
			break
		}
		lineEndsWithNL := rawLine[len(rawLine)-1] == '\n'
		trimmed := rawLine
		if lineEndsWithNL {
			trimmed = trimmed[:len(trimmed)-1]
			trimmed = bytes.TrimSuffix(trimmed, []byte{'\r'})
		}
		if len(trimmed) == 0 {
			validBytes += int64(len(rawLine))
			needsTrailingNL = !lineEndsWithNL
			if errors.Is(readErr, io.EOF) {
				break
			}
			continue
		}
		var e Entry
		if err := json.Unmarshal(trimmed, &e); err != nil {
			// Only an unterminated final fragment (power loss mid-append before '\n') may be truncated.
			if lineEndsWithNL || !errors.Is(readErr, io.EOF) {
				_ = releaseExclusiveLock(lf)
				return nil, fmt.Errorf("corrupt log entry: %w", err)
			}
			tornTail = true
			break
		}
		expectedSeq := uint64(len(l.entries) + 1)
		if e.Seq != expectedSeq {
			_ = releaseExclusiveLock(lf)
			return nil, fmt.Errorf("log sequence violation: got seq %d, want %d", e.Seq, expectedSeq)
		}
		if err := validateEntrySchema(e); err != nil {
			_ = releaseExclusiveLock(lf)
			return nil, fmt.Errorf("invalid log entry at seq %d: %w", e.Seq, err)
		}
		expectedHash := computeEntryHash(e)
		if e.PrevHash != l.lastHash || e.EntryHash != expectedHash {
			_ = releaseExclusiveLock(lf)
			return nil, fmt.Errorf("log hash chain integrity violation at seq %d", e.Seq)
		}
		l.entries = append(l.entries, e)
		l.lastHash = e.EntryHash
		validBytes += int64(len(rawLine))
		needsTrailingNL = !lineEndsWithNL
		if errors.Is(readErr, io.EOF) {
			break
		}
	}
	if tornTail {
		_ = f.Close()
		fClosed = true
		tf, err := os.OpenFile(path, os.O_WRONLY, 0o600)
		if err != nil {
			_ = releaseExclusiveLock(lf)
			return nil, fmt.Errorf("open log for torn-tail truncation %s: %w", path, err)
		}
		if err := tf.Truncate(validBytes); err != nil {
			tf.Close()
			_ = releaseExclusiveLock(lf)
			return nil, fmt.Errorf("truncate torn tail in %s: %w", path, err)
		}
		if err := syncFileFn(tf); err != nil {
			tf.Close()
			_ = releaseExclusiveLock(lf)
			return nil, fmt.Errorf("fsync torn-tail truncation in %s: %w", path, err)
		}
		if err := tf.Close(); err != nil {
			_ = releaseExclusiveLock(lf)
			return nil, fmt.Errorf("close torn-tail truncation in %s: %w", path, err)
		}
	} else if needsTrailingNL && validBytes > 0 {
		// Ensure a complete hash-valid final JSON line ends with '\n'; fail closed on I/O errors.
		_ = f.Close()
		fClosed = true
		af, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			_ = releaseExclusiveLock(lf)
			return nil, fmt.Errorf("repair missing trailing newline: %w", err)
		}
		if _, err := af.Write([]byte{'\n'}); err != nil {
			af.Close()
			_ = releaseExclusiveLock(lf)
			return nil, fmt.Errorf("write trailing newline: %w", err)
		}
		if err := syncFileFn(af); err != nil {
			af.Close()
			_ = releaseExclusiveLock(lf)
			return nil, fmt.Errorf("fsync trailing newline: %w", err)
		}
		if err := af.Close(); err != nil {
			_ = releaseExclusiveLock(lf)
			return nil, fmt.Errorf("close trailing newline repair: %w", err)
		}
		validBytes++
	} else {
		fClosed = true
		if err := f.Close(); err != nil {
			_ = releaseExclusiveLock(lf)
			return nil, fmt.Errorf("close log %s: %w", path, err)
		}
		sf, err := os.OpenFile(path, os.O_WRONLY, 0o600)
		if err != nil {
			_ = releaseExclusiveLock(lf)
			return nil, fmt.Errorf("open log for sync %s: %w", path, err)
		}
		if err := syncFileFn(sf); err != nil {
			_ = sf.Close()
			_ = releaseExclusiveLock(lf)
			return nil, fmt.Errorf("fsync log %s: %w", path, err)
		}
		if err := sf.Close(); err != nil {
			_ = releaseExclusiveLock(lf)
			return nil, fmt.Errorf("close log %s: %w", path, err)
		}
	}
	l.validBytes = validBytes
	if err := syncFn(dir); err != nil {
		_ = releaseExclusiveLock(lf)
		return nil, fmt.Errorf("fsync log dir %s: %w", dir, err)
	}
	return l, nil
}

// Close marks the ledger closed and releases the exclusive OS lock held by this Ledger instance.
func (l *Ledger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	if l.lockFile == nil {
		return nil
	}
	err := releaseExclusiveLock(l.lockFile)
	l.lockFile = nil
	return err
}

// Append durably appends a new entry with fsync, advancing the monotonic sequence counter.
func (l *Ledger) Append(e Entry) (Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return Entry{}, ErrLedgerClosed
	}
	if l.dirtyAppendErr != nil {
		return Entry{}, fmt.Errorf("%w: %v", ErrLedgerAppendFenced, l.dirtyAppendErr)
	}

	if e.SchemaVersion == 0 {
		if e.Budget != nil || e.Kind == KindBudget {
			e.SchemaVersion = 4
		} else {
			e.SchemaVersion = 3
		}
	}
	if err := validateEntrySchema(e); err != nil {
		return Entry{}, err
	}
	e.Seq = uint64(len(l.entries) + 1)
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	} else {
		e.CreatedAt = e.CreatedAt.UTC()
	}
	e.PrevHash = l.lastHash
	normalizeEntryUTF8(&e)
	e.EntryHash = computeEntryHash(e)

	raw, err := json.Marshal(e)
	if err != nil {
		return Entry{}, fmt.Errorf("marshal log entry: %w", err)
	}
	line := append(raw, '\n')
	f, err := l.openAppend(l.path)
	if err != nil {
		return Entry{}, fmt.Errorf("open log for append: %w", err)
	}
	n, err := f.Write(line)
	if err != nil || n != len(line) {
		_ = f.Close()
		writeErr := err
		if writeErr == nil {
			writeErr = io.ErrShortWrite
		}
		l.dirtyAppendErr = writeErr
		return Entry{}, fmt.Errorf("write log entry: %w", writeErr)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		l.dirtyAppendErr = err
		return Entry{}, fmt.Errorf("fsync log entry: %w", err)
	}
	// Once Write and Sync succeed, the record is durable on disk; advance the
	// in-memory chain even if Close returns an error.
	_ = f.Close()

	l.validBytes += int64(len(line))
	l.entries = append(l.entries, e)
	l.lastHash = e.EntryHash
	return e, nil
}

// Reconcile truncates the underlying ledger file back to the last durably verified byte offset,
// fsyncs the truncation, and clears the append fence once the on-disk size is confirmed.
func (l *Ledger) Reconcile() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return ErrLedgerClosed
	}
	if l.dirtyAppendErr == nil {
		return nil
	}
	tf, err := os.OpenFile(l.path, os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open log for reconcile %s: %w", l.path, err)
	}
	if err := tf.Truncate(l.validBytes); err != nil {
		_ = tf.Close()
		return fmt.Errorf("truncate log for reconcile %s: %w", l.path, err)
	}
	if err := tf.Sync(); err != nil {
		_ = tf.Close()
		return fmt.Errorf("fsync log reconcile %s: %w", l.path, err)
	}
	if err := tf.Close(); err != nil {
		return fmt.Errorf("close log reconcile %s: %w", l.path, err)
	}
	info, err := os.Stat(l.path)
	if err != nil {
		return fmt.Errorf("stat log after reconcile %s: %w", l.path, err)
	}
	if info.Size() != l.validBytes {
		return fmt.Errorf("reconcile size mismatch for %s: got %d, want %d", l.path, info.Size(), l.validBytes)
	}
	l.dirtyAppendErr = nil
	return nil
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

// RecordFact appends a verified Fact entry with provenance hash and taint classification.
func (l *Ledger) RecordFact(taskID, baseState, summary, provenance string, taintLevel int) (Entry, error) {
	return l.Append(Entry{
		Kind:       KindFact,
		TaskID:     taskID,
		BaseState:  baseState,
		Summary:    summary,
		Provenance: provenance,
		TaintLevel: taintLevel,
	})
}

// RecordScar appends a pruned branch failure Scar so future retries or models do not repeat dead ends.
func (l *Ledger) RecordScar(taskID, baseState, diffDigest, reason string) (Entry, error) {
	return l.Append(Entry{
		Kind:       KindScar,
		TaskID:     taskID,
		BaseState:  baseState,
		DiffDigest: diffDigest,
		Summary:    reason,
	})
}

// Len returns the strictly monotonic entry count.
func (l *Ledger) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}

// List returns an immutable snapshot copy of all recorded entries.
func (l *Ledger) List() []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Entry, len(l.entries))
	copy(out, l.entries)
	return out
}

// ProjectHandoff builds a clearance-filtered view for cross-model handoff.
// Entries whose TaintLevel exceeds maxClearance are omitted without leaking existence counts.
func (l *Ledger) ProjectHandoff(taskID string, maxClearance int) HandoffView {
	l.mu.Lock()
	defer l.mu.Unlock()

	view := HandoffView{
		TaskID:       taskID,
		CursorSeq:    uint64(len(l.entries)),
		MaxClearance: maxClearance,
	}
	latestAct := make(map[string]Entry)
	for _, e := range l.entries {
		if taskID != "" && e.TaskID != "" && e.TaskID != taskID {
			continue
		}
		if e.TaintLevel > maxClearance {
			continue
		}
		switch e.Kind {
		case KindFact:
			view.Facts = append(view.Facts, e)
		case KindScar:
			view.Scars = append(view.Scars, e)
		case KindPointA:
			if e.ActionID != "" {
				latestAct[e.ActionID] = e
			}
		}
	}
	for _, act := range latestAct {
		if act.Status != "ACKED" && act.Status != "CANCELLED" {
			view.PendingActs = append(view.PendingActs, act)
		}
	}
	return view
}

func normalizeEntryUTF8(e *Entry) {
	e.Kind = Kind(strings.ToValidUTF8(string(e.Kind), "\uFFFD"))
	e.TaskID = strings.ToValidUTF8(e.TaskID, "\uFFFD")
	e.TxID = strings.ToValidUTF8(e.TxID, "\uFFFD")
	e.WalTxID = strings.ToValidUTF8(e.WalTxID, "\uFFFD")
	e.Revision = strings.ToValidUTF8(e.Revision, "\uFFFD")
	e.BaseState = strings.ToValidUTF8(e.BaseState, "\uFFFD")
	e.DiffDigest = strings.ToValidUTF8(e.DiffDigest, "\uFFFD")
	e.ApprovalID = strings.ToValidUTF8(e.ApprovalID, "\uFFFD")
	e.ActionID = strings.ToValidUTF8(e.ActionID, "\uFFFD")
	e.SlotKey = strings.ToValidUTF8(e.SlotKey, "\uFFFD")
	e.Status = strings.ToValidUTF8(e.Status, "\uFFFD")
	e.Summary = strings.ToValidUTF8(e.Summary, "\uFFFD")
	e.Provenance = strings.ToValidUTF8(e.Provenance, "\uFFFD")
	e.PrevHash = strings.ToValidUTF8(e.PrevHash, "\uFFFD")
	if len(e.Obligations) > 0 {
		obs := make([]CommittedObligation, len(e.Obligations))
		copy(obs, e.Obligations)
		for i := range obs {
			obs[i].ActionID = strings.ToValidUTF8(obs[i].ActionID, "\uFFFD")
			obs[i].Connector = strings.ToValidUTF8(obs[i].Connector, "\uFFFD")
			obs[i].Operation = strings.ToValidUTF8(obs[i].Operation, "\uFFFD")
			obs[i].Target = strings.ToValidUTF8(obs[i].Target, "\uFFFD")
			obs[i].SlotKey = strings.ToValidUTF8(obs[i].SlotKey, "\uFFFD")
			obs[i].PayloadSHA256 = strings.ToValidUTF8(obs[i].PayloadSHA256, "\uFFFD")
			obs[i].PayloadB64 = strings.ToValidUTF8(obs[i].PayloadB64, "\uFFFD")
			obs[i].ProposalDigest = strings.ToValidUTF8(obs[i].ProposalDigest, "\uFFFD")
			obs[i].JudgeID = strings.ToValidUTF8(obs[i].JudgeID, "\uFFFD")
			obs[i].ProofSigHex = strings.ToValidUTF8(obs[i].ProofSigHex, "\uFFFD")
			obs[i].RingID = strings.ToValidUTF8(obs[i].RingID, "\uFFFD")
			obs[i].SealSigHex = strings.ToValidUTF8(obs[i].SealSigHex, "\uFFFD")
			obs[i].PolicyVersion = strings.ToValidUTF8(obs[i].PolicyVersion, "\uFFFD")
			obs[i].DisplayDigest = strings.ToValidUTF8(obs[i].DisplayDigest, "\uFFFD")
		}
		e.Obligations = obs
	}
	if e.Budget != nil {
		b := *e.Budget
		b.Op = strings.ToValidUTF8(b.Op, "\uFFFD")
		b.ContractDigest = strings.ToValidUTF8(b.ContractDigest, "\uFFFD")
		b.StepID = strings.ToValidUTF8(b.StepID, "\uFFFD")
		b.HaltReason = strings.ToValidUTF8(b.HaltReason, "\uFFFD")
		e.Budget = &b
	}
}

const maxSupportedSchemaVersion = 4

func validateEntrySchema(e Entry) error {
	if e.SchemaVersion < 0 || e.SchemaVersion > maxSupportedSchemaVersion {
		return fmt.Errorf("log: unsupported schema_version %d (supported 0..%d)", e.SchemaVersion, maxSupportedSchemaVersion)
	}
	if (e.Budget != nil || e.Kind == KindBudget) && e.SchemaVersion < 4 {
		return fmt.Errorf("log: budget entry requires schema_version >= 4, got %d", e.SchemaVersion)
	}
	return nil
}

func writeLenPrefixed(w io.Writer, s string) {
	fmt.Fprintf(w, "|%d:%s", len(s), s)
}

func computeEntryHash(e Entry) string {
	h := sha256.New()
	if e.SchemaVersion < 2 {
		// Backward-compatible legacy entry hash encoding (without SlotKey/SlotKnown fields).
		fmt.Fprintf(h, "%d|%s|%s|%s|%s|%s|%s|%s|%s|%d|%s",
			e.Seq, e.Kind, e.TaskID, e.BaseState, e.DiffDigest,
			e.ActionID, e.Status, e.Summary, e.Provenance, e.TaintLevel, e.PrevHash)
		return hex.EncodeToString(h.Sum(nil))
	}
	if e.SchemaVersion == 2 {
		fmt.Fprintf(h, "v2|%d|%s|%s|%s|%s|%s|%s|%t|%s|%s|%s|%d|%s",
			e.Seq, e.Kind, e.TaskID, e.BaseState, e.DiffDigest,
			e.ActionID, e.SlotKey, e.SlotKnown, e.Status, e.Summary, e.Provenance, e.TaintLevel, e.PrevHash)
		return hex.EncodeToString(h.Sum(nil))
	}
	if e.SchemaVersion == 3 {
		fmt.Fprintf(h, "v3|%d|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%t|%s|%s|%s|%d|%s|%d",
			e.Seq, e.Kind, e.TaskID, e.TxID, e.WalTxID, e.Revision, e.BaseState, e.DiffDigest, e.ApprovalID,
			e.ActionID, e.SlotKey, e.SlotKnown, e.Status, e.Summary, e.Provenance, e.TaintLevel, e.PrevHash, len(e.Obligations))
		for _, ob := range e.Obligations {
			fmt.Fprintf(h, "|ob:%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s",
				ob.ActionID, ob.Connector, ob.Operation, ob.Target, ob.SlotKey, ob.PayloadSHA256, ob.PayloadB64,
				ob.ProposalDigest, ob.JudgeID, ob.ProofSigHex, ob.RingID, ob.SealSigHex, ob.PolicyVersion, ob.DisplayDigest)
		}
		return hex.EncodeToString(h.Sum(nil))
	}
	fmt.Fprintf(h, "v4|%d|%d", e.SchemaVersion, e.Seq)
	writeLenPrefixed(h, string(e.Kind))
	writeLenPrefixed(h, e.TaskID)
	writeLenPrefixed(h, e.TxID)
	writeLenPrefixed(h, e.WalTxID)
	writeLenPrefixed(h, e.Revision)
	writeLenPrefixed(h, e.BaseState)
	writeLenPrefixed(h, e.DiffDigest)
	writeLenPrefixed(h, e.ApprovalID)
	writeLenPrefixed(h, e.ActionID)
	writeLenPrefixed(h, e.SlotKey)
	fmt.Fprintf(h, "|%t", e.SlotKnown)
	writeLenPrefixed(h, e.Status)
	writeLenPrefixed(h, e.Summary)
	writeLenPrefixed(h, e.Provenance)
	fmt.Fprintf(h, "|%d", e.TaintLevel)
	writeLenPrefixed(h, e.PrevHash)
	writeLenPrefixed(h, e.CreatedAt.UTC().Format(time.RFC3339Nano))
	fmt.Fprintf(h, "|%d", len(e.Obligations))
	for _, ob := range e.Obligations {
		fmt.Fprint(h, "|ob")
		writeLenPrefixed(h, ob.ActionID)
		writeLenPrefixed(h, ob.Connector)
		writeLenPrefixed(h, ob.Operation)
		writeLenPrefixed(h, ob.Target)
		writeLenPrefixed(h, ob.SlotKey)
		writeLenPrefixed(h, ob.PayloadSHA256)
		writeLenPrefixed(h, ob.PayloadB64)
		writeLenPrefixed(h, ob.ProposalDigest)
		writeLenPrefixed(h, ob.JudgeID)
		writeLenPrefixed(h, ob.ProofSigHex)
		writeLenPrefixed(h, ob.RingID)
		writeLenPrefixed(h, ob.SealSigHex)
		writeLenPrefixed(h, ob.PolicyVersion)
		writeLenPrefixed(h, ob.DisplayDigest)
	}
	if e.Budget == nil {
		fmt.Fprint(h, "|budget:0")
	} else {
		b := e.Budget
		fmt.Fprint(h, "|budget:1")
		writeLenPrefixed(h, b.Op)
		writeLenPrefixed(h, b.ContractDigest)
		writeLenPrefixed(h, b.StepID)
		fmt.Fprintf(h, "|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d",
			b.Steps, b.Tokens, b.CostMicros, b.DiskBytes,
			b.MaxSteps, b.MaxTokens, b.MaxCostMicros, b.MaxWallTimeNS, b.MaxDiskBytes,
			b.StartedAtUnixNano, b.DeadlineUnixNano)
		writeLenPrefixed(h, b.HaltReason)
	}
	return hex.EncodeToString(h.Sum(nil))
}
