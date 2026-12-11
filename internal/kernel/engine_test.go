package kernel

import (
	"context"
	"errors"
	"testing"
	"time"
)

type stubStore struct {
	root       StateID
	files      []FileChange
	discarded  bool
	applied    bool
	cleanBuilt bool
}

func (s *stubStore) CurrentRoot(context.Context) (StateID, error) { return s.root, nil }
func (s *stubStore) Checkout(_ context.Context, base StateID) (Cursor, error) {
	return Cursor{SessionID: "sess-1", BaseRoot: base, Current: base + "-head", Parent: base}, nil
}
func (s *stubStore) Project(_ context.Context, _ Cursor, _ []string) ([]FileChange, error) {
	return s.files, nil
}
func (s *stubStore) ReconstructClean(_ context.Context, _ StateID, _ []FileChange) (string, func() error, error) {
	s.cleanBuilt = true
	return "/tmp/clean-stub", func() error { return nil }, nil
}
func (s *stubStore) ApplyAtomic(_ context.Context, _ StateID, _ []FileChange) (StateID, error) {
	s.applied = true
	s.root = "root-v2"
	return s.root, nil
}
func (s *stubStore) Discard(_ context.Context, _ Cursor) error {
	s.discarded = true
	return nil
}

type stubProbes struct {
	pass      bool
	residuals int
}

func (p *stubProbes) Verify(_ context.Context, _ string, _ []FileChange) ([]ProbeResult, int, error) {
	return []ProbeResult{{Name: "unit-tests", Passed: p.pass, Summary: "stub"}}, p.residuals, nil
}

type stubOutbox struct {
	pending []StagedAction
	flushed bool
	dropped bool
}

func (o *stubOutbox) Pending(string) []StagedAction { return o.pending }
func (o *stubOutbox) Flush(context.Context, string, []StagedAction) error {
	o.flushed = true
	return nil
}
func (o *stubOutbox) Drop(string) { o.dropped = true }

type stubMemory struct {
	notes []FailureNote
}

func (m *stubMemory) AppendFailure(_ context.Context, n FailureNote) error {
	m.notes = append(m.notes, n)
	return nil
}
func (m *stubMemory) ListFailures(_ context.Context, _ string) ([]FailureNote, error) {
	return m.notes, nil
}

func TestApplyBlocksUnverifiedAndTOCTOU(t *testing.T) {
	ctx := context.Background()
	store := &stubStore{root: "root-v1", files: []FileChange{{Path: "main.go", Operation: "modify", SHA256: "abc"}}}
	probes := &stubProbes{pass: true, residuals: 0}
	outbox := &stubOutbox{}
	mem := &stubMemory{}
	eng := &Engine{Store: store, Probes: probes, Outbox: outbox, Memory: mem}

	cur, err := eng.Checkout(ctx)
	if err != nil {
		t.Fatal(err)
	}
	delta, err := eng.Project(ctx, cur, []string{"/tmp"})
	if err != nil {
		t.Fatal(err)
	}

	// Forged contract without VerifyClean must fail.
	forged := VerifiedContract{BaseRoot: "root-v1", DeltaDigest: delta.Digest, Checks: []ProbeResult{{Name: "fake", Passed: true}}}
	if _, err := eng.Apply(ctx, cur.SessionID, delta, forged, ApprovalProof{DeltaDigest: delta.Digest}); !errors.Is(err, ErrNotCleanRoomProven) {
		t.Fatalf("expected ErrNotCleanRoomProven, got %v", err)
	}

	contract, err := eng.VerifyClean(ctx, delta)
	if err != nil || !store.cleanBuilt {
		t.Fatalf("expected clean reconstruction verify, err=%v", err)
	}

	// Stale approval digest (TOCTOU) must fail.
	badProof := ApprovalProof{Approver: "human", DeltaDigest: "stale-digest", ContractDigest: contract.ContractDigest, ApprovedAt: time.Now()}
	if _, err := eng.Apply(ctx, cur.SessionID, delta, contract, badProof); !errors.Is(err, ErrApprovalMismatch) {
		t.Fatalf("expected ErrApprovalMismatch, got %v", err)
	}

	// Valid approval succeeds.
	goodProof := ApprovalProof{Approver: "human", DeltaDigest: delta.Digest, ContractDigest: contract.ContractDigest, ApprovedAt: time.Now()}
	newRoot, err := eng.Apply(ctx, cur.SessionID, delta, contract, goodProof)
	if err != nil || newRoot != "root-v2" {
		t.Fatalf("expected apply success, root=%s err=%v", newRoot, err)
	}
}

func TestApplyBlocksNonZeroResidual(t *testing.T) {
	ctx := context.Background()
	store := &stubStore{root: "root-v1", files: []FileChange{{Path: "secret.go", Operation: "modify", SHA256: "xyz"}}}
	eng := &Engine{Store: store, Probes: &stubProbes{pass: true, residuals: 1}, Outbox: &stubOutbox{}, Memory: &stubMemory{}}

	cur, _ := eng.Checkout(ctx)
	delta, _ := eng.Project(ctx, cur, nil)
	contract, _ := eng.VerifyClean(ctx, delta)
	proof := ApprovalProof{DeltaDigest: delta.Digest, ContractDigest: contract.ContractDigest}

	if _, err := eng.Apply(ctx, cur.SessionID, delta, contract, proof); !errors.Is(err, ErrNonZeroResidual) {
		t.Fatalf("expected ErrNonZeroResidual, got %v", err)
	}
}

func TestRollbackPreservesFailureMemory(t *testing.T) {
	ctx := context.Background()
	store := &stubStore{root: "root-v1"}
	outbox := &stubOutbox{}
	mem := &stubMemory{}
	eng := &Engine{Store: store, Probes: &stubProbes{}, Outbox: outbox, Memory: mem}

	cur, _ := eng.Checkout(ctx)
	if err := eng.Rollback(ctx, cur, "clean-room unit test failed: missing dep"); err != nil {
		t.Fatal(err)
	}
	if !store.discarded || !outbox.dropped {
		t.Fatalf("expected workspace discarded and outbox dropped")
	}
	notes, _ := mem.ListFailures(ctx, cur.SessionID)
	if len(notes) != 1 || notes[0].Reason == "" {
		t.Fatalf("expected failure memory preserved across rollback, got %+v", notes)
	}
}
