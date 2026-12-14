package pqc

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const AlgorithmHybridEd25519MLDSA65 = "hybrid-ed25519-mldsa65"

var (
	ErrUnsupportedAlgorithm = errors.New("unsupported signature algorithm")
	ErrKeyIDMismatch        = errors.New("signature key ID mismatch")
	ErrInvalidEd25519Sig    = errors.New("ed25519 signature verification failed")
	ErrInvalidMLDSA65Sig    = errors.New("ML-DSA-65 post-quantum signature verification failed")
)

// HybridSignature holds dual classical (Ed25519) + NIST FIPS 204 post-quantum (ML-DSA-65) signatures.
// Verification succeeds ONLY if BOTH signatures verify over the exact domain-separated message.
type HybridSignature struct {
	Algorithm  string `json:"algorithm"`
	KeyID      string `json:"keyID"`
	Ed25519B64 string `json:"ed25519"`
	MLDSA65B64 string `json:"mldsa65"`
}

// Encode serializes HybridSignature into a compact JSON string for ApprovalProof.Signature or WAL records.
func (h HybridSignature) Encode() string {
	b, _ := json.Marshal(h)
	return string(b)
}

// DecodeHybridSignature parses an encoded HybridSignature string.
func DecodeHybridSignature(raw string) (HybridSignature, error) {
	var h HybridSignature
	if err := json.Unmarshal([]byte(raw), &h); err != nil {
		return HybridSignature{}, fmt.Errorf("decode hybrid signature: %w", err)
	}
	if h.Algorithm != AlgorithmHybridEd25519MLDSA65 {
		return HybridSignature{}, fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, h.Algorithm)
	}
	return h, nil
}

type persistedKeyFile struct {
	Algorithm   string `json:"algorithm"`
	KeyID       string `json:"keyID"`
	Ed25519Seed string `json:"ed25519SeedB64"`
	MLDSA65Seed string `json:"mldsa65SeedB64"`
}

// Signer holds the host trust-anchor hybrid keypair (Ed25519 + FIPS 204 ML-DSA-65).
// Private keys live strictly on the host with 0600 permissions and NEVER enter any MicroVM.
type Signer struct {
	KeyID   string
	edPriv  ed25519.PrivateKey
	edPub   ed25519.PublicKey
	pqPriv  *mldsa.PrivateKey
	pqPub   *mldsa.PublicKey
}

// Generate creates an ephemeral in-memory hybrid Ed25519 + ML-DSA-65 keypair.
func Generate() (*Signer, error) {
	edSeed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(edSeed); err != nil {
		return nil, err
	}
	pqPriv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, fmt.Errorf("generate ML-DSA-65 key: %w", err)
	}
	return fromSeeds(edSeed, pqPriv.Bytes())
}

// LoadOrGenerate loads an existing hybrid authority keypair from path, or creates and saves one (chmod 600).
func LoadOrGenerate(path string) (*Signer, error) {
	if data, err := os.ReadFile(path); err == nil {
		var pf persistedKeyFile
		if err := json.Unmarshal(data, &pf); err != nil {
			return nil, fmt.Errorf("parse key file %s: %w", path, err)
		}
		edSeed, err := base64.StdEncoding.DecodeString(pf.Ed25519Seed)
		if err != nil {
			return nil, err
		}
		pqSeed, err := base64.StdEncoding.DecodeString(pf.MLDSA65Seed)
		if err != nil {
			return nil, err
		}
		return fromSeeds(edSeed, pqSeed)
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	s, err := Generate()
	if err != nil {
		return nil, err
	}
	pf := persistedKeyFile{
		Algorithm:   AlgorithmHybridEd25519MLDSA65,
		KeyID:       s.KeyID,
		Ed25519Seed: base64.StdEncoding.EncodeToString(s.edPriv.Seed()),
		MLDSA65Seed: base64.StdEncoding.EncodeToString(s.pqPriv.Bytes()),
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(pf, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return nil, err
	}
	return s, nil
}

func fromSeeds(edSeed, pqSeed []byte) (*Signer, error) {
	if len(edSeed) != ed25519.SeedSize {
		return nil, fmt.Errorf("invalid ed25519 seed length: %d", len(edSeed))
	}
	edPriv := ed25519.NewKeyFromSeed(edSeed)
	edPub := edPriv.Public().(ed25519.PublicKey)

	pqPriv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), pqSeed)
	if err != nil {
		return nil, fmt.Errorf("load ML-DSA-65 seed: %w", err)
	}
	pqPub := pqPriv.PublicKey()

	h := sha256.New()
	h.Write(edPub)
	h.Write(pqPub.Bytes())
	keyID := "pqc-" + hex.EncodeToString(h.Sum(nil))[:12]

	return &Signer{
		KeyID:  keyID,
		edPriv: edPriv,
		edPub:  edPub,
		pqPriv: pqPriv,
		pqPub:  pqPub,
	}, nil
}

// Sign signs msg with BOTH Ed25519 and FIPS 204 ML-DSA-65.
func (s *Signer) Sign(domain string, msg []byte) (HybridSignature, error) {
	full := domainMessage(domain, msg)
	edSig := ed25519.Sign(s.edPriv, full)
	pqSig, err := s.pqPriv.Sign(nil, full, nil)
	if err != nil {
		return HybridSignature{}, fmt.Errorf("ML-DSA-65 sign: %w", err)
	}
	return HybridSignature{
		Algorithm:  AlgorithmHybridEd25519MLDSA65,
		KeyID:      s.KeyID,
		Ed25519B64: base64.StdEncoding.EncodeToString(edSig),
		MLDSA65B64: base64.StdEncoding.EncodeToString(pqSig),
	}, nil
}

// Verify verifies BOTH Ed25519 AND ML-DSA-65 signatures; fails if either is invalid.
func (s *Signer) Verify(domain string, msg []byte, sig HybridSignature) error {
	if sig.Algorithm != AlgorithmHybridEd25519MLDSA65 {
		return fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, sig.Algorithm)
	}
	if sig.KeyID != s.KeyID {
		return fmt.Errorf("%w: got %q want %q", ErrKeyIDMismatch, sig.KeyID, s.KeyID)
	}
	full := domainMessage(domain, msg)

	edBytes, err := base64.StdEncoding.DecodeString(sig.Ed25519B64)
	if err != nil || !ed25519.Verify(s.edPub, full, edBytes) {
		return ErrInvalidEd25519Sig
	}

	pqBytes, err := base64.StdEncoding.DecodeString(sig.MLDSA65B64)
	if err != nil {
		return ErrInvalidMLDSA65Sig
	}
	if err := mldsa.Verify(s.pqPub, full, pqBytes, nil); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidMLDSA65Sig, err)
	}
	return nil
}

// ApprovalPayload constructs the canonical domain-bound bytes for an Apply approval proof.
func ApprovalPayload(approver, deltaDigest, contractDigest string) []byte {
	return []byte(fmt.Sprintf("approver=%s|delta=%s|contract=%s", approver, deltaDigest, contractDigest))
}

func domainMessage(domain string, msg []byte) []byte {
	out := make([]byte, 4+len(domain)+len(msg))
	binary.BigEndian.PutUint32(out[:4], uint32(len(domain)))
	copy(out[4:], domain)
	copy(out[4+len(domain):], msg)
	return out
}
