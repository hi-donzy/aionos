package pqc

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"
)

var ed25519OrderL, _ = new(big.Int).SetString("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed", 16)

func revBytes(in []byte) []byte {
	out := make([]byte, len(in))
	for i := range in {
		out[len(in)-1-i] = in[i]
	}
	return out
}

func addOrderLLE(sLE []byte) []byte {
	val := new(big.Int).SetBytes(revBytes(sLE))
	val.Add(val, ed25519OrderL)
	sumBE := val.Bytes()
	padded := make([]byte, 32)
	copy(padded[32-len(sumBE):], sumBE)
	return revBytes(padded)
}

func TestWycheproofHybridPQCAdversarialCases(t *testing.T) {
	signer, err := Generate()
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	const domain = "agentvm-approval-v1"
	msg := ApprovalPayload("auditor", "delta-111", "contract-222")
	validSig, err := signer.Sign(domain, msg)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	if err := signer.Verify(domain, msg, validSig); err != nil {
		t.Fatalf("valid hybrid signature rejected: %v", err)
	}

	// 1. All-zero Ed25519 signature (with intact ML-DSA-65).
	zeroEd := validSig
	zeroEd.Ed25519B64 = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	if err := signer.Verify(domain, msg, zeroEd); !errors.Is(err, ErrInvalidEd25519Sig) {
		t.Fatalf("expected ErrInvalidEd25519Sig for all-zero Ed25519 sig, got %v", err)
	}

	// 2. Small-order R component (identity point 0100.. + S=0) in Ed25519 component.
	smallOrderSig := make([]byte, 64)
	smallOrderSig[0] = 0x01
	smallEd := validSig
	smallEd.Ed25519B64 = base64.StdEncoding.EncodeToString(smallOrderSig)
	if err := signer.Verify(domain, msg, smallEd); !errors.Is(err, ErrInvalidEd25519Sig) {
		t.Fatalf("expected ErrInvalidEd25519Sig for small-order Ed25519 R, got %v", err)
	}

	// 3. Non-canonical malleable S + L in Ed25519 component (while ML-DSA-65 remains intact).
	rawEd, err := base64.StdEncoding.DecodeString(validSig.Ed25519B64)
	if err != nil || len(rawEd) != 64 {
		t.Fatalf("decode valid Ed25519 sig failed")
	}
	malEdBytes := make([]byte, 64)
	copy(malEdBytes[:32], rawEd[:32])
	copy(malEdBytes[32:], addOrderLLE(rawEd[32:]))
	malEd := validSig
	malEd.Ed25519B64 = base64.StdEncoding.EncodeToString(malEdBytes)
	if err := signer.Verify(domain, msg, malEd); !errors.Is(err, ErrInvalidEd25519Sig) {
		t.Fatalf("expected ErrInvalidEd25519Sig for malleable S+L Ed25519 sig, got %v", err)
	}

	// 4. ML-DSA-65 tampered signatures (single-bit flips at start/mid/end, truncated, all-zero, bad base64).
	rawPQ, err := base64.StdEncoding.DecodeString(validSig.MLDSA65B64)
	if err != nil || len(rawPQ) == 0 {
		t.Fatalf("decode valid ML-DSA-65 sig failed")
	}
	for _, idx := range []int{0, len(rawPQ) / 2, len(rawPQ) - 1} {
		mut := append([]byte(nil), rawPQ...)
		mut[idx] ^= 0x80
		badPQ := validSig
		badPQ.MLDSA65B64 = base64.StdEncoding.EncodeToString(mut)
		if err := signer.Verify(domain, msg, badPQ); !errors.Is(err, ErrInvalidMLDSA65Sig) {
			t.Fatalf("expected ErrInvalidMLDSA65Sig for ML-DSA-65 flip at byte %d, got %v", idx, err)
		}
	}
	truncPQ := validSig
	truncPQ.MLDSA65B64 = base64.StdEncoding.EncodeToString(rawPQ[:len(rawPQ)-1])
	if err := signer.Verify(domain, msg, truncPQ); !errors.Is(err, ErrInvalidMLDSA65Sig) {
		t.Fatalf("expected ErrInvalidMLDSA65Sig for truncated ML-DSA-65 sig, got %v", err)
	}
	zeroPQ := validSig
	zeroPQ.MLDSA65B64 = base64.StdEncoding.EncodeToString(make([]byte, len(rawPQ)))
	if err := signer.Verify(domain, msg, zeroPQ); !errors.Is(err, ErrInvalidMLDSA65Sig) {
		t.Fatalf("expected ErrInvalidMLDSA65Sig for all-zero ML-DSA-65 sig, got %v", err)
	}
	badB64PQ := validSig
	badB64PQ.MLDSA65B64 = "!!!not-base64!!!"
	if err := signer.Verify(domain, msg, badB64PQ); !errors.Is(err, ErrInvalidMLDSA65Sig) {
		t.Fatalf("expected ErrInvalidMLDSA65Sig for malformed base64, got %v", err)
	}

	// 5. Wrong domain separation MUST fail.
	for _, badDomain := range []string{"agentvm-approval-v2", "", "agentvm-approval-v1 "} {
		if err := signer.Verify(badDomain, msg, validSig); err == nil {
			t.Fatalf("expected verification failure for wrong domain %q", badDomain)
		}
	}

	// 6. Wrong algorithm string MUST fail with ErrUnsupportedAlgorithm.
	for _, badAlg := range []string{"", "ed25519", "mldsa65", "none"} {
		bad := validSig
		bad.Algorithm = badAlg
		if err := signer.Verify(domain, msg, bad); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Fatalf("expected ErrUnsupportedAlgorithm for %q, got %v", badAlg, err)
		}
	}

	// 7. Cross-authority forgery MUST fail.
	other, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Verify(domain, msg, validSig); err == nil {
		t.Fatalf("expected cross-signer verification failure")
	}
}

func FuzzHybridPQCVerify(f *testing.F) {
	signer, err := Generate()
	if err != nil {
		f.Fatal(err)
	}
	const seedDomain = "agentvm-approval-v1"
	seedMsg := ApprovalPayload("fuzz", "delta-fuzz", "contract-fuzz")
	validSig, err := signer.Sign(seedDomain, seedMsg)
	if err != nil {
		f.Fatal(err)
	}

	f.Add(seedDomain, seedMsg, validSig.Algorithm, validSig.Ed25519B64, validSig.MLDSA65B64)
	f.Add("", []byte{}, "", "", "")
	smallOrder, _ := hex.DecodeString("01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")
	f.Add(seedDomain, seedMsg, AlgorithmHybridEd25519MLDSA65, base64.StdEncoding.EncodeToString(smallOrder), validSig.MLDSA65B64)

	f.Fuzz(func(t *testing.T, domain string, msg []byte, alg, edB64, pqB64 string) {
		sig := HybridSignature{
			Algorithm:  alg,
			KeyID:      signer.KeyID,
			Ed25519B64: edB64,
			MLDSA65B64: pqB64,
		}
		_, _ = DecodeHybridSignature(sig.Encode())
		err := signer.Verify(domain, msg, sig)
		if err == nil && (domain != seedDomain || string(msg) != string(seedMsg)) {
			t.Fatalf("unexpected hybrid verify pass for forged domain=%q msg=%q", domain, string(msg))
		}
	})
}
