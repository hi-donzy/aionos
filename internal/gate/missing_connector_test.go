package gate

import (
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"

	aioslog "github.com/hi-donzy/aionos/internal/log"
)

type stubDispatchConnector struct {
	name    string
	sends   atomic.Int32
	receipt string
	sendErr error
}

func (c *stubDispatchConnector) Name() string { return c.name }

func (c *stubDispatchConnector) Observe(string) ([]byte, string, int, error) {
	return nil, "", TaintPublic, nil
}

func (c *stubDispatchConnector) Preview(d Draft) string { return d.Target }

func (c *stubDispatchConnector) Send(Draft) (string, error) {
	c.sends.Add(1)
	if c.sendErr != nil {
		return "", c.sendErr
	}
	return c.receipt, nil
}

func (c *stubDispatchConnector) QueryReceipt(string) (string, string, error) {
	return "UNKNOWN", "", nil
}

func TestReleaseAcrossPointA_MissingConnectorPreservesPendingAndSlot(t *testing.T) {
	tmp := t.TempDir()
	lg, err := aioslog.Open(filepath.Join(tmp, "ledger.jsonl"))
	if err != nil {
		t.Fatalf("aioslog.Open: %v", err)
	}
	defer lg.Close()

	airlock, err := New(lg, filepath.Join(tmp, "cas"))
	if err != nil {
		t.Fatalf("gate.New: %v", err)
	}

	d, err := airlock.StageDraft(Draft{
		ID:        "act-missing-1",
		BoxID:     "box-1",
		Connector: "email",
		Operation: "send",
		Target:    "ops@example.com",
		SlotKey:   "slot-missing-1",
		Payload:   []byte(`{"to":"ops@example.com","subject":"s","body":"b"}`),
	})
	if err != nil {
		t.Fatalf("StageDraft: %v", err)
	}
	airlock.PromoteCommitted([]string{d.ID})

	permit := ReleasePermit{
		ActionID:       d.ID,
		ProposalDigest: "prop-1",
		JudgeID:        "judge-1",
		ProofSigHex:    "aabb",
		RingID:         "ring-1",
		SealSigHex:     "ccdd",
		PolicyVersion:  "policy-v3.1",
		DisplayDigest:  "disp-1",
	}

	// Attempt release before connector is registered: must fail pre-Point-A with ErrMissingConnector.
	if _, err := airlock.ReleaseAcrossPointA(d.ID, permit); !errors.Is(err, ErrMissingConnector) {
		t.Fatalf("expected ErrMissingConnector, got %v", err)
	}

	got, ok := airlock.GetDraft(d.ID)
	if !ok {
		t.Fatalf("draft %s disappeared", d.ID)
	}
	if got.Status != "PENDING" {
		t.Fatalf("draft status = %q, want PENDING", got.Status)
	}
	for _, e := range lg.List() {
		if e.Kind == aioslog.KindPointA && e.ActionID == d.ID {
			t.Fatalf("unexpected Point-A ledger entry written on missing connector: %+v", e)
		}
	}

	// Register connector and release using the same draft & slot: must succeed cleanly.
	conn := &stubDispatchConnector{name: "email", receipt: "rcpt-ok-1"}
	airlock.RegisterConnector(conn)

	rcpt, err := airlock.ReleaseAcrossPointA(d.ID, permit)
	if err != nil {
		t.Fatalf("ReleaseAcrossPointA after registering connector failed: %v", err)
	}
	if rcpt != "rcpt-ok-1" {
		t.Fatalf("receipt = %q, want rcpt-ok-1", rcpt)
	}
	if conn.sends.Load() != 1 {
		t.Fatalf("sends = %d, want 1", conn.sends.Load())
	}
	got, _ = airlock.GetDraft(d.ID)
	if got.Status != "ACKED" || got.Receipt != "rcpt-ok-1" {
		t.Fatalf("unexpected draft state after send: %+v", got)
	}
}
