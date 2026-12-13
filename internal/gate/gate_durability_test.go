package gate_test

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/hi-donzy/aionos/internal/gate"
	aioslog "github.com/hi-donzy/aionos/internal/log"
)

type hookConnector struct {
	name   string
	onSend func(d gate.Draft) (string, error)
}

func (c *hookConnector) Name() string { return c.name }

func (c *hookConnector) Observe(_ string) ([]byte, string, int, error) {
	return nil, "", gate.TaintPublic, nil
}

func (c *hookConnector) Preview(d gate.Draft) string { return d.Target }

func (c *hookConnector) Send(d gate.Draft) (string, error) {
	return c.onSend(d)
}

func (c *hookConnector) QueryReceipt(_ string) (string, string, error) {
	return "UNKNOWN", "", nil
}

func dummyPermit(actionID string) gate.ReleasePermit {
	return gate.ReleasePermit{
		ActionID:       actionID,
		ProposalDigest: "prop-digest",
		JudgeID:        "judge-1",
		ProofSigHex:    "proof-sig",
		RingID:         "ring-1",
		SealSigHex:     "seal-sig",
		PolicyVersion:  "policy-v3.1",
		DisplayDigest:  "display-digest",
	}
}

func TestCancelPrePointA_PersistenceFailureDoesNotPublishCancelled(t *testing.T) {
	lg, err := aioslog.Open(filepath.Join(t.TempDir(), "ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	g, err := gate.New(lg, "")
	if err != nil {
		t.Fatal(err)
	}
	d, err := g.StageDraft(gate.Draft{
		BoxID:     "b1",
		Connector: "email",
		Operation: "send",
		Target:    "ops@example.com",
		Payload:   []byte(`{"to":"ops@example.com","subject":"s","body":"b"}`),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Close ledger so cancellation append fails.
	if err := lg.Close(); err != nil {
		t.Fatal(err)
	}

	if err := g.CancelPrePointA(d.ID); err == nil {
		t.Fatal("expected CancelPrePointA to fail when ledger append fails")
	}
	got, ok := g.GetDraft(d.ID)
	if !ok {
		t.Fatal("expected draft to remain present")
	}
	if got.Status != "DRAFT" {
		t.Fatalf("expected status to remain DRAFT after failed cancel append, got %q", got.Status)
	}
	// Retry must still propagate the persistence error rather than returning nil.
	if err := g.CancelPrePointA(d.ID); err == nil {
		t.Fatal("expected second CancelPrePointA attempt to fail when previous persistence failed")
	}
}

func TestReleaseAcrossPointA_ReceiptPersistenceFailureLocksUnknownAndRetainsSlot(t *testing.T) {
	lg, err := aioslog.Open(filepath.Join(t.TempDir(), "ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	g, err := gate.New(lg, "")
	if err != nil {
		t.Fatal(err)
	}
	g.RegisterConnector(&hookConnector{
		name: "email",
		onSend: func(d gate.Draft) (string, error) {
			// Close ledger after ATTEMPTED fence succeeded so ACKED receipt append fails.
			if err := lg.Close(); err != nil {
				return "", err
			}
			return "rcpt-1", nil
		},
	})

	d1, err := g.StageDraft(gate.Draft{
		BoxID:     "b1",
		Connector: "email",
		Operation: "send",
		Target:    "ops@example.com",
		SlotKey:   "slot-once-1",
		Payload:   []byte(`{"to":"ops@example.com","subject":"s1","body":"b1"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	d2, err := g.StageDraft(gate.Draft{
		BoxID:     "b1",
		Connector: "email",
		Operation: "send",
		Target:    "ops@example.com",
		SlotKey:   "slot-once-1",
		Payload:   []byte(`{"to":"ops@example.com","subject":"s2","body":"b2"}`),
	})
	if err != nil {
		t.Fatal(err)
	}

	rcpt, err := g.ReleaseAcrossPointA(d1.ID, dummyPermit(d1.ID))
	if err == nil {
		t.Fatalf("expected error when ACKED receipt persistence fails, got receipt %q", rcpt)
	}
	got1, _ := g.GetDraft(d1.ID)
	if got1.Status != "UNKNOWN" {
		t.Fatalf("expected status UNKNOWN after failed receipt append, got %q", got1.Status)
	}
	if got1.Receipt != "" {
		t.Fatalf("expected empty receipt when persistence failed, got %q", got1.Receipt)
	}

	// Consumed slot must remain locked so a second action cannot reuse it.
	if _, err := g.ReleaseAcrossPointA(d2.ID, dummyPermit(d2.ID)); !errors.Is(err, gate.ErrSlotExhausted) {
		t.Fatalf("expected ErrSlotExhausted for consumed slot after receipt failure, got %v", err)
	}
}
