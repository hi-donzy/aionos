package ring

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/hi-donzy/aionos/internal/judge"
)

// ed25519OrderL is the prime subgroup order L = 2^252 + 27742317777372353535851937790883648493.
var ed25519OrderL, _ = new(big.Int).SetString("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed", 16)

func sampleProof() judge.Proof {
	brief := judge.Brief{
		PolicyVersion: judge.DefaultPolicyVersion,
		Revision:      "r1",
		Base:          "base-commit-0001",
		FilesChanged:  []string{"internal/ring/ring.go"},
		DraftPreviews: []string{"POST https://api.example.com/v1/deploy"},
		TaintLevel:    1,
		RuleID:        "rule-sec-audit",
		ResidualCount: 0,
		SummaryDigest: "summary-digest-abcd1234",
	}
	brief.DisplayDigest = judge.ComputeDisplayDigest(brief)
	return judge.Proof{
		JudgeID:        "judge-001122334455",
		Revision:       "r1",
		Base:           brief.Base,
		DiffDigest:     "diff-digest-1111",
		DraftDigest:    "draft-digest-2222",
		ProposalDigest: "proposal-digest-3333",
		Brief:          brief,
		SignatureHex:   "aa11bb22cc33dd44ee55ff6600112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233",
	}
}

func reverseBytes(in []byte) []byte {
	out := make([]byte, len(in))
	for i := range in {
		out[len(in)-1-i] = in[i]
	}
	return out
}

func addOrderLToScalarLE(sLE []byte) []byte {
	sBE := reverseBytes(sLE)
	val := new(big.Int).SetBytes(sBE)
	val.Add(val, ed25519OrderL)
	sumBE := val.Bytes()
	padded := make([]byte, 32)
	copy(padded[32-len(sumBE):], sumBE)
	return reverseBytes(padded)
}

func TestRFC8032Vector1MatchesRingKeyDerivation(t *testing.T) {
	seed, err := hex.DecodeString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	if err != nil {
		t.Fatal(err)
	}
	dev, err := fromSeed("rfc8032-vec1", seed)
	if err != nil {
		t.Fatalf("fromSeed failed: %v", err)
	}
	const wantPub = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
	const wantSig = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
		"5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"

	if got := dev.Identity().PublicKeyHex; got != wantPub {
		t.Fatalf("RFC 8032 vector 1 pub mismatch: got %s want %s", got, wantPub)
	}
	sig := ed25519.Sign(dev.priv, nil)
	if got := hex.EncodeToString(sig); got != wantSig {
		t.Fatalf("RFC 8032 vector 1 sig mismatch: got %s want %s", got, wantSig)
	}
}

func TestWycheproofEd25519AdversarialSeals(t *testing.T) {
	dev, err := Generate("wycheproof-ring")
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	id := dev.Identity()
	proof := sampleProof()
	validSeal := dev.SignSeal(proof)

	if err := VerifySeal(id, proof, validSeal); err != nil {
		t.Fatalf("valid seal rejected: %v", err)
	}

	// 1. All-zero pubkey and all-zero signature.
	zeroPubHex := hex.EncodeToString(make([]byte, ed25519.PublicKeySize))
	zeroSum := sha256.Sum256(make([]byte, ed25519.PublicKeySize))
	zeroRingID := "ring-" + hex.EncodeToString(zeroSum[:6])
	zeroID := PublicIdentity{RingID: zeroRingID, DeviceLabel: "zero", PublicKeyHex: zeroPubHex}
	zeroSeal := validSeal
	zeroSeal.RingID = zeroRingID
	zeroSeal.SignatureHex = hex.EncodeToString(make([]byte, ed25519.SignatureSize))
	if err := VerifySeal(zeroID, proof, zeroSeal); !errors.Is(err, ErrInvalidSeal) {
		t.Fatalf("expected ErrInvalidSeal for all-zero pubkey/signature, got %v", err)
	}

	// 2. Small-order / torsion points (Wycheproof low-order public keys & R components).
	smallOrderPoints := []string{
		"0100000000000000000000000000000000000000000000000000000000000000", // order 1 (identity)
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // order 2
		"0000000000000000000000000000000000000000000000000000000000000000", // order 4
		"0000000000000000000000000000000000000000000000000000000000000080", // order 4
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", // order 8
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", // order 8
	}
	zeroScalarHex := hex.EncodeToString(make([]byte, 32))
	for _, ptHex := range smallOrderPoints {
		ptBytes, _ := hex.DecodeString(ptHex)
		sum := sha256.Sum256(ptBytes)
		rid := "ring-" + hex.EncodeToString(sum[:6])
		advID := PublicIdentity{RingID: rid, DeviceLabel: "small-order", PublicKeyHex: ptHex}
		advSeal := validSeal
		advSeal.RingID = rid
		advSeal.SignatureHex = ptHex + zeroScalarHex // R = small-order point, S = 0
		if err := VerifySeal(advID, proof, advSeal); !errors.Is(err, ErrInvalidSeal) {
			t.Fatalf("expected ErrInvalidSeal for small-order point %s, got %v", ptHex, err)
		}
		// Also test small-order R against valid public key.
		advSealValidKey := validSeal
		advSealValidKey.SignatureHex = ptHex + zeroScalarHex
		if err := VerifySeal(id, proof, advSealValidKey); !errors.Is(err, ErrInvalidSeal) {
			t.Fatalf("expected ErrInvalidSeal for small-order R %s on valid key, got %v", ptHex, err)
		}
	}

	// 3. Non-canonical malleable signature (S + L >= L) MUST be rejected.
	rawSig, err := hex.DecodeString(validSeal.SignatureHex)
	if err != nil || len(rawSig) != 64 {
		t.Fatalf("invalid validSeal signature hex")
	}
	malleableSig := make([]byte, 64)
	copy(malleableSig[:32], rawSig[:32])
	copy(malleableSig[32:], addOrderLToScalarLE(rawSig[32:]))
	malleableSeal := validSeal
	malleableSeal.SignatureHex = hex.EncodeToString(malleableSig)
	if err := VerifySeal(id, proof, malleableSeal); !errors.Is(err, ErrInvalidSeal) {
		t.Fatalf("expected ErrInvalidSeal for malleable S+L signature, got %v", err)
	}

	// Also test S == L directly.
	lLE := reverseBytes(ed25519OrderL.Bytes())
	sEqL := make([]byte, 64)
	copy(sEqL[:32], rawSig[:32])
	copy(sEqL[32:], lLE)
	sEqLSeal := validSeal
	sEqLSeal.SignatureHex = hex.EncodeToString(sEqL)
	if err := VerifySeal(id, proof, sEqLSeal); !errors.Is(err, ErrInvalidSeal) {
		t.Fatalf("expected ErrInvalidSeal for S == L signature, got %v", err)
	}

	// 4. Bit-flipped signature, payload, policy, and rendered display digest.
	flippedSig := append([]byte(nil), rawSig...)
	flippedSig[0] ^= 0x01
	badSigSeal := validSeal
	badSigSeal.SignatureHex = hex.EncodeToString(flippedSig)
	if err := VerifySeal(id, proof, badSigSeal); !errors.Is(err, ErrInvalidSeal) {
		t.Fatalf("expected ErrInvalidSeal for bit-flipped signature, got %v", err)
	}

	tamperedPolicyProof := proof
	tamperedPolicyProof.Brief.PolicyVersion = "policy-v9.9-tampered"
	if err := VerifySeal(id, tamperedPolicyProof, validSeal); !errors.Is(err, ErrInvalidSeal) {
		t.Fatalf("expected ErrInvalidSeal for tampered policy version, got %v", err)
	}

	tamperedDisplayProof := proof
	tamperedDisplayProof.Brief.FilesChanged = []string{"internal/ring/ring.go", "evil.sh"}
	if err := VerifySeal(id, tamperedDisplayProof, validSeal); !errors.Is(err, ErrInvalidSeal) {
		t.Fatalf("expected ErrInvalidSeal for tampered display digest, got %v", err)
	}

	tamperedProposalProof := proof
	tamperedProposalProof.ProposalDigest = "proposal-digest-EVIL"
	if err := VerifySeal(id, tamperedProposalProof, validSeal); !errors.Is(err, ErrInvalidSeal) {
		t.Fatalf("expected ErrInvalidSeal for tampered proposal digest, got %v", err)
	}

	// 4b. Seal v3 checks: ABA revision mismatch, proof-chain mismatch, missing ApprovalID, and expiry.
	tamperedRevProof := proof
	tamperedRevProof.Revision = "r3"
	tamperedRevProof.Brief.Revision = "r3"
	if err := VerifySeal(id, tamperedRevProof, validSeal); !errors.Is(err, ErrInvalidSeal) {
		t.Fatalf("expected ErrInvalidSeal for ABA revision mismatch, got %v", err)
	}

	tamperedProofSig := proof
	tamperedProofSig.SignatureHex = "00" + proof.SignatureHex[2:]
	if err := VerifySeal(id, tamperedProofSig, validSeal); !errors.Is(err, ErrInvalidSeal) {
		t.Fatalf("expected ErrInvalidSeal for proof signature chain mismatch, got %v", err)
	}

	noApprovalSeal := validSeal
	noApprovalSeal.ApprovalID = ""
	if err := VerifySeal(id, proof, noApprovalSeal); !errors.Is(err, ErrInvalidSeal) {
		t.Fatalf("expected ErrInvalidSeal for missing ApprovalID, got %v", err)
	}

	expiredSeal := dev.SignSealWithExpiry(proof, "apv-expired", -10*time.Second)
	if err := VerifySeal(id, proof, expiredSeal); !errors.Is(err, ErrInvalidSeal) {
		t.Fatalf("expected ErrInvalidSeal for expired seal, got %v", err)
	}

	// 5. Truncated / odd-length / non-hex keys & signatures.
	malformedCases := []struct {
		name string
		pub  string
		sig  string
	}{
		{"truncated-pub", id.PublicKeyHex[:60], validSeal.SignatureHex},
		{"odd-len-pub", id.PublicKeyHex[:63], validSeal.SignatureHex},
		{"non-hex-pub", "zzzz" + id.PublicKeyHex[4:], validSeal.SignatureHex},
		{"truncated-sig", id.PublicKeyHex, validSeal.SignatureHex[:124]},
		{"odd-len-sig", id.PublicKeyHex, validSeal.SignatureHex[:127]},
		{"non-hex-sig", id.PublicKeyHex, "gggg" + validSeal.SignatureHex[4:]},
		{"empty-sig", id.PublicKeyHex, ""},
	}
	for _, tc := range malformedCases {
		badID := id
		badID.PublicKeyHex = tc.pub
		badSeal := validSeal
		badSeal.SignatureHex = tc.sig
		if err := VerifySeal(badID, proof, badSeal); !errors.Is(err, ErrInvalidSeal) {
			t.Fatalf("case %s: expected ErrInvalidSeal, got %v", tc.name, err)
		}
	}
}

func FuzzVerifySeal(f *testing.F) {
	seed, _ := hex.DecodeString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	dev, err := fromSeed("fuzz-ring", seed)
	if err != nil {
		f.Fatal(err)
	}
	id := dev.Identity()
	proof := sampleProof()
	valid := dev.SignSeal(proof)

	f.Add(id.RingID, id.PublicKeyHex, valid.Base, valid.ProposalDigest, valid.PolicyVersion, valid.DisplayDigest, valid.SummaryDigest, valid.SignatureHex)
	f.Add("", "", "", "", "", "", "", "")
	f.Add(id.RingID, "0100000000000000000000000000000000000000000000000000000000000000", valid.Base, valid.ProposalDigest, valid.PolicyVersion, valid.DisplayDigest, valid.SummaryDigest, "01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")
	f.Add(id.RingID, id.PublicKeyHex, valid.Base, valid.ProposalDigest, valid.PolicyVersion, valid.DisplayDigest, valid.SummaryDigest, "deadbeef")

	f.Fuzz(func(t *testing.T, ringID, pubHex, base, propDigest, policyVer, displayDigest, summaryDigest, sigHex string) {
		fuzzID := PublicIdentity{
			RingID:       ringID,
			DeviceLabel:  "fuzz",
			PublicKeyHex: pubHex,
		}
		fuzzSeal := Seal{
			RingID:         ringID,
			Revision:       valid.Revision,
			Base:           base,
			ProposalDigest: propDigest,
			ProofSigHex:    valid.ProofSigHex,
			PolicyVersion:  policyVer,
			DisplayDigest:  displayDigest,
			SummaryDigest:  summaryDigest,
			ApprovalID:     valid.ApprovalID,
			ExpiresAt:      valid.ExpiresAt,
			SignatureHex:   sigHex,
		}
		err := VerifySeal(fuzzID, proof, fuzzSeal)
		// If the input matches the valid fixed pubkey & proof, only the exact valid signature may verify.
		if err == nil && pubHex == id.PublicKeyHex && sigHex != valid.SignatureHex {
			t.Fatalf("unexpected verification success for mutated signature %q", sigHex)
		}
	})
}
