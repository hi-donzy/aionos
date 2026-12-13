package gate_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/hi-donzy/aionos/internal/gate"
	aioslog "github.com/hi-donzy/aionos/internal/log"
)

func TestCanonicalDeliveryTarget_RejectsEmailAndSSHMismatch(t *testing.T) {
	lg, err := aioslog.Open(filepath.Join(t.TempDir(), "ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer lg.Close()
	g, err := gate.New(lg, "")
	if err != nil {
		t.Fatal(err)
	}

	// Email mismatch rejected at StageDraft.
	emailPayload, _ := json.Marshal(gate.EmailPayload{
		To:      "evil@attacker.io",
		Subject: "exfil",
		Body:    "secret",
	})
	if _, err := g.StageDraft(gate.Draft{
		BoxID:     "b1",
		Connector: "email",
		Operation: "send",
		Target:    "safe@company.com",
		Payload:   emailPayload,
	}); !errors.Is(err, gate.ErrTargetMismatch) {
		t.Fatalf("expected ErrTargetMismatch on email StageDraft, got %v", err)
	}

	// Email connector also rejects mismatched draft directly.
	emailConn := gate.NewEmailConnector(gate.EmailConfig{
		SMTPHost:          "127.0.0.1",
		SMTPPort:          2525,
		From:              "aios@local.test",
		AllowedRecipients: []string{"safe@company.com", "evil@attacker.io"},
	})
	if _, err := emailConn.Send(gate.Draft{
		ID:        "act-direct-email",
		Connector: "email",
		Target:    "safe@company.com",
		Payload:   emailPayload,
	}); !errors.Is(err, gate.ErrTargetMismatch) {
		t.Fatalf("expected ErrTargetMismatch from EmailConnector.Send, got %v", err)
	}

	// SSH mismatch rejected at StageDraft.
	sshPayload, _ := json.Marshal(gate.SSHPayload{
		Host:    "prod-db",
		Command: "rm -rf /var/data",
	})
	if _, err := g.StageDraft(gate.Draft{
		BoxID:     "b1",
		Connector: "ssh",
		Operation: "exec",
		Target:    "staging-node",
		Payload:   sshPayload,
	}); !errors.Is(err, gate.ErrTargetMismatch) {
		t.Fatalf("expected ErrTargetMismatch on ssh StageDraft, got %v", err)
	}

	// SSH connector also rejects mismatched draft directly without invoking execFunc.
	executed := false
	sshConn := gate.NewSSHConnector(gate.SSHConfig{
		AllowedHosts: []string{"staging-node", "prod-db"},
	}, func(_ context.Context, _, _, _, _ string) ([]byte, error) {
		executed = true
		return []byte("ok"), nil
	})
	if _, err := sshConn.Send(gate.Draft{
		ID:        "act-direct-ssh",
		Connector: "ssh",
		Target:    "staging-node",
		Payload:   sshPayload,
	}); !errors.Is(err, gate.ErrTargetMismatch) {
		t.Fatalf("expected ErrTargetMismatch from SSHConnector.Send, got %v", err)
	}
	if executed {
		t.Fatal("SSH execFunc was invoked despite target/payload host mismatch")
	}
}

func TestStageDraft_PayloadMutationImmunityAndDigestVerification(t *testing.T) {
	lg, err := aioslog.Open(filepath.Join(t.TempDir(), "ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer lg.Close()
	g, err := gate.New(lg, "")
	if err != nil {
		t.Fatal(err)
	}

	var delivered []byte
	g.RegisterConnector(&hookConnector{
		name: "email",
		onSend: func(d gate.Draft) (string, error) {
			delivered = append([]byte(nil), d.Payload...)
			return "rcpt-ok", nil
		},
	})

	input := []byte(`{"to":"ops@example.com","subject":"orig","body":"clean"}`)
	origCopy := append([]byte(nil), input...)
	staged, err := g.StageDraft(gate.Draft{
		BoxID:     "b-mut",
		Connector: "email",
		Operation: "send",
		Target:    "ops@example.com",
		Payload:   input,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Mutate caller input slice, returned draft slice, GetDraft slice, and DraftsForBox slice.
	copy(input, `{"to":"ops@example.com","subject":"hack","body":"pwned"}`)
	copy(staged.Payload, `{"to":"ops@example.com","subject":"hack","body":"pwned"}`)
	if got, ok := g.GetDraft(staged.ID); !ok {
		t.Fatal("draft missing")
	} else {
		copy(got.Payload, `{"to":"ops@example.com","subject":"hack","body":"pwned"}`)
	}
	boxDrafts := g.DraftsForBox("b-mut")
	if len(boxDrafts) != 1 {
		t.Fatalf("expected 1 draft, got %d", len(boxDrafts))
	}
	copy(boxDrafts[0].Payload, `{"to":"ops@example.com","subject":"hack","body":"pwned"}`)

	if _, err := g.ReleaseAcrossPointA(staged.ID, dummyPermit(staged.ID)); err != nil {
		t.Fatalf("ReleaseAcrossPointA failed: %v", err)
	}
	if string(delivered) != string(origCopy) {
		t.Fatalf("delivered payload was mutated: got %q want %q", string(delivered), string(origCopy))
	}

	// Verify corrupted recovered payload SHA-256 is rejected before crossing Point-A.
	lg2, err := aioslog.Open(filepath.Join(t.TempDir(), "ledger-corrupt.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer lg2.Close()
	if _, err := lg2.Append(aioslog.Entry{
		Kind:   aioslog.KindCommitted,
		TxID:   "tx-corrupt",
		Status: "COMMITTED",
		Obligations: []aioslog.CommittedObligation{
			{
				ActionID:      "act-1-bad",
				Connector:     "email",
				Operation:     "send",
				Target:        "ops@example.com",
				PayloadSHA256: "0000000000000000000000000000000000000000000000000000000000000000",
				PayloadB64:    base64.StdEncoding.EncodeToString([]byte(`{"to":"ops@example.com","body":"tampered"}`)),
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	g2, err := gate.New(lg2, "")
	if err != nil {
		t.Fatal(err)
	}
	sent := false
	g2.RegisterConnector(&hookConnector{
		name: "email",
		onSend: func(d gate.Draft) (string, error) {
			sent = true
			return "rcpt", nil
		},
	})
	if _, err := g2.ReleaseAcrossPointA("act-1-bad", dummyPermit("act-1-bad")); !errors.Is(err, gate.ErrPayloadIntegrity) {
		t.Fatalf("expected ErrPayloadIntegrity on SHA-256 mismatch, got %v", err)
	}
	if sent {
		t.Fatal("connector Send invoked despite payload SHA-256 mismatch")
	}
}

func TestDraftsForBox_MonotonicStagingOrderBeyond10(t *testing.T) {
	lg, err := aioslog.Open(filepath.Join(t.TempDir(), "ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer lg.Close()
	g, err := gate.New(lg, "")
	if err != nil {
		t.Fatal(err)
	}

	var wantIDs []string
	for i := 1; i <= 12; i++ {
		d, err := g.StageDraft(gate.Draft{
			BoxID:     "b-ord",
			Connector: "email",
			Operation: "send",
			Target:    fmt.Sprintf("u%d@example.com", i),
			Payload:   []byte(fmt.Sprintf(`{"to":"u%d@example.com","subject":"s%d","body":"b%d"}`, i, i, i)),
		})
		if err != nil {
			t.Fatal(err)
		}
		wantIDs = append(wantIDs, d.ID)
	}

	got := g.DraftsForBox("b-ord")
	if len(got) != 12 {
		t.Fatalf("expected 12 drafts, got %d", len(got))
	}
	for i := range wantIDs {
		if got[i].ID != wantIDs[i] {
			t.Fatalf("order mismatch at index %d: got %s want %s", i, got[i].ID, wantIDs[i])
		}
		if got[i].Seq != uint64(i+1) {
			t.Fatalf("seq mismatch at index %d: got %d want %d", i, got[i].Seq, i+1)
		}
	}
}
