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
	"strings"
	"sync"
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
)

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
	mu         sync.Mutex
	path       string
	lockFile   *os.File
	closed     bool
	entries    []Entry
	lastHash   string
	openAppend func(path string) (appendFile, error)
}

// Open loads or creates an append-only durable Log file at path under an exclusive OS file lock.
func Open(path string) (*Ledger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create log dir: %w", err)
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
	}
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return l, nil
	}
	if err != nil {
		_ = releaseExclusiveLock(lf)
		return nil, fmt.Errorf("open log %s: %w", path, err)
	}
	defer f.Close()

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
		if err := tf.Sync(); err != nil {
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
		if err := af.Sync(); err != nil {
			af.Close()
			_ = releaseExclusiveLock(lf)
			return nil, fmt.Errorf("fsync trailing newline: %w", err)
		}
		if err := af.Close(); err != nil {
			_ = releaseExclusiveLock(lf)
			return nil, fmt.Errorf("close trailing newline repair: %w", err)
		}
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

	if e.SchemaVersion == 0 {
		e.SchemaVersion = 3
	}
	e.Seq = uint64(len(l.entries) + 1)
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	e.PrevHash = l.lastHash
	normalizeEntryUTF8(&e)
	e.EntryHash = computeEntryHash(e)

	raw, err := json.Marshal(e)
	if err != nil {
		return Entry{}, fmt.Errorf("marshal log entry: %w", err)
	}
	f, err := l.openAppend(l.path)
	if err != nil {
		return Entry{}, fmt.Errorf("open log for append: %w", err)
	}
	if _, err := f.Write(append(raw, '\n')); err != nil {
		_ = f.Close()
		return Entry{}, fmt.Errorf("write log entry: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return Entry{}, fmt.Errorf("fsync log entry: %w", err)
	}
	// Once Write and Sync succeed, the record is durable on disk; advance the
	// in-memory chain even if Close returns an error.
	_ = f.Close()

	l.entries = append(l.entries, e)
	l.lastHash = e.EntryHash
	return e, nil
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
