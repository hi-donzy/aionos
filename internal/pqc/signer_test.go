package pqc

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestHybridEd25519MLDSA65SignVerifyAndTamperRejection(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "authority.key.json")
	signer, err := LoadOrGenerate(keyPath)
	if err != nil {
		t.Fatalf("LoadOrGenerate failed: %v", err)
	}

	// Reload from disk and verify KeyID is identical.
	reloaded, err := LoadOrGenerate(keyPath)
	if err != nil {
		t.Fatalf("reload failed: %v", err)
	}
	if reloaded.KeyID != signer.KeyID {
		t.Fatalf("expected identical KeyID on reload, got %s vs %s", reloaded.KeyID, signer.KeyID)
	}

	payload := ApprovalPayload("operator", "delta-hash-abc", "contract-hash-xyz")
	sig, err := signer.Sign("aionos-approval-v1", payload)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	// 1. Valid hybrid signature verifies cleanly on reloaded authority key.
	if err := reloaded.Verify("aionos-approval-v1", payload, sig); err != nil {
		t.Fatalf("Verify failed on valid signature: %v", err)
	}

	// 2. Tampering message digest MUST fail verification.
	badPayload := ApprovalPayload("operator", "delta-hash-TAMPERED", "contract-hash-xyz")
	if err := reloaded.Verify("aionos-approval-v1", badPayload, sig); err == nil {
		t.Fatalf("expected tampered payload to fail verification")
	}

	// 3. Tampering ONLY the ML-DSA-65 post-quantum signature (while Ed25519 stays valid) MUST fail!
	tamperedPQ := sig
	tamperedPQ.MLDSA65B64 = "AAAA" + sig.MLDSA65B64[4:]
	if err := reloaded.Verify("aionos-approval-v1", payload, tamperedPQ); !errors.Is(err, ErrInvalidMLDSA65Sig) {
		t.Fatalf("expected ErrInvalidMLDSA65Sig when PQ signature tampered, got %v", err)
	}

	// 4. Tampering ONLY the Ed25519 classical signature (while ML-DSA-65 stays valid) MUST fail!
	tamperedEd := sig
	tamperedEd.Ed25519B64 = "AAAA" + sig.Ed25519B64[4:]
	if err := reloaded.Verify("aionos-approval-v1", payload, tamperedEd); !errors.Is(err, ErrInvalidEd25519Sig) {
		t.Fatalf("expected ErrInvalidEd25519Sig when Ed25519 signature tampered, got %v", err)
	}
}

func TestHybridPQCInjectiveDomainAndKeyIDCheck(t *testing.T) {
	signer, err := Generate()
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	// 1. Injective domain framing: ("audit", "a:b") must NOT verify under ("audit:a", "b").
	sig, err := signer.Sign("audit", []byte("a:b"))
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	if err := signer.Verify("audit", []byte("a:b"), sig); err != nil {
		t.Fatalf("expected matching domain/msg to verify, got %v", err)
	}
	if err := signer.Verify("audit:a", []byte("b"), sig); err == nil {
		t.Fatal("expected ambiguous domain/msg pair (\"audit:a\", \"b\") to be rejected")
	}

	// 2. KeyID mismatch must be rejected before signature verification.
	otherSigner, err := Generate()
	if err != nil {
		t.Fatalf("Generate otherSigner failed: %v", err)
	}
	wrongKeySig := sig
	wrongKeySig.KeyID = otherSigner.KeyID
	if err := signer.Verify("audit", []byte("a:b"), wrongKeySig); !errors.Is(err, ErrKeyIDMismatch) {
		t.Fatalf("expected ErrKeyIDMismatch, got %v", err)
	}
	emptyKeySig := sig
	emptyKeySig.KeyID = ""
	if err := signer.Verify("audit", []byte("a:b"), emptyKeySig); !errors.Is(err, ErrKeyIDMismatch) {
		t.Fatalf("expected ErrKeyIDMismatch for empty KeyID, got %v", err)
	}
}
