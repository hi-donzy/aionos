package ring

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/judge"
)

var (
	ErrInvalidSeal = errors.New("ring: sovereign Seal signature verification failed")
)

// PublicIdentity is the ONLY material exported from Ring to a server Core during pairing.
// By Axiom 5 (sk_Ring ∉ Mem(Spine)), the private key never leaves the watch/glasses/phone/CLI device.
type PublicIdentity struct {
	RingID       string `json:"ring_id"`
	DeviceLabel  string `json:"device_label"`
	PublicKeyHex string `json:"public_key_hex"`
}

// TaggedInput represents voice, camera, or text input locally stamped with provenance & privacy taint on Ring.
type TaggedInput struct {
	Source           string    `json:"source"` // e.g., "glasses-cam", "watch-mic", "cli"
	TaintLevel       int       `json:"taint_level"`
	ProvenanceSHA256 string    `json:"provenance_sha256"`
	StampedAt        time.Time `json:"stamped_at"`
}

// Goal represents D = (G, A, I, H, Q) dispatched from Ring to Core.
type Goal struct {
	ID           string          `json:"id"`
	Objective    string          `json:"objective"`
	AllowedHosts []string        `json:"allowed_hosts,omitempty"`
	Rules        judge.RuleSuite `json:"rules"`
	HighRisk     bool            `json:"high_risk"`
	Quota        box.Quota       `json:"quota"`
	IssuedByRing string          `json:"issued_by_ring"`
	IssuedAt     time.Time       `json:"issued_at"`
}

// Seal is the cryptographic authorization produced on Ring after inspecting rendered D_π(P) (Math-v2.1 Axiom 5).
type Seal struct {
	RingID         string    `json:"ring_id"`
	Base           string    `json:"base"`
	ProposalDigest string    `json:"proposal_digest"`
	PolicyVersion  string    `json:"policy_version"`
	DisplayDigest  string    `json:"display_digest"`
	SummaryDigest  string    `json:"summary_digest"`
	SignatureHex   string    `json:"signature_hex"`
	SealedAt       time.Time `json:"sealed_at"`
}

type storedRingKey struct {
	RingID      string `json:"ring_id"`
	DeviceLabel string `json:"device_label"`
	SeedHex     string `json:"seed_hex"`
}

// Device represents an edge Sovereign Ring instance (runs natively on watch, smart glasses, phone, or CLI).
type Device struct {
	RingID      string
	DeviceLabel string
	priv        ed25519.PrivateKey
	pub         ed25519.PublicKey
}

// Generate creates a fresh in-memory Ring keypair.
func Generate(label string) (*Device, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	return fromSeed(label, seed)
}

// LoadOrCreate loads an existing Ring private key from disk (0600) or creates one locally.
func LoadOrCreate(path, label string) (*Device, error) {
	if raw, err := os.ReadFile(path); err == nil {
		var sk storedRingKey
		if err := json.Unmarshal(raw, &sk); err != nil {
			return nil, fmt.Errorf("parse ring key %s: %w", path, err)
		}
		seed, err := hex.DecodeString(sk.SeedHex)
		if err != nil {
			return nil, err
		}
		return fromSeed(sk.DeviceLabel, seed)
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	dev, err := Generate(label)
	if err != nil {
		return nil, err
	}
	sk := storedRingKey{
		RingID:      dev.RingID,
		DeviceLabel: dev.DeviceLabel,
		SeedHex:     hex.EncodeToString(dev.priv.Seed()),
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(sk, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return nil, err
	}
	return dev, nil
}

// Identity exports ONLY the public identity for pairing with a local or remote Core.
func (d *Device) Identity() PublicIdentity {
	return PublicIdentity{
		RingID:       d.RingID,
		DeviceLabel:  d.DeviceLabel,
		PublicKeyHex: hex.EncodeToString(d.pub),
	}
}

// TagInput locally hashes sensor/voice bytes and assigns a privacy taint floor before transmission.
func (d *Device) TagInput(payload []byte, source string, taintLevel int) TaggedInput {
	sum := sha256.Sum256(payload)
	return TaggedInput{
		Source:           source,
		TaintLevel:       taintLevel,
		ProvenanceSHA256: hex.EncodeToString(sum[:]),
		StampedAt:        time.Now().UTC(),
	}
}

// SignSeal computes D_π(P) locally from proof.Brief and signs the exact rendered decision view on Ring (Axiom 5).
func (d *Device) SignSeal(proof judge.Proof) Seal {
	policyVer := proof.Brief.PolicyVersion
	if policyVer == "" {
		policyVer = judge.DefaultPolicyVersion
	}
	displayDigest := judge.ComputeDisplayDigest(proof.Brief)
	msg := sealSignBytes(d.RingID, proof.Base, proof.ProposalDigest, policyVer, displayDigest, proof.Brief.SummaryDigest)
	sig := ed25519.Sign(d.priv, msg)
	return Seal{
		RingID:         d.RingID,
		Base:           proof.Base,
		ProposalDigest: proof.ProposalDigest,
		PolicyVersion:  policyVer,
		DisplayDigest:  displayDigest,
		SummaryDigest:  proof.Brief.SummaryDigest,
		SignatureHex:   hex.EncodeToString(sig),
		SealedAt:       time.Now().UTC(),
	}
}

// VerifySeal verifies a Seal on Core using ONLY the enrolled PublicIdentity against expected rendered D_π(P).
func VerifySeal(id PublicIdentity, expectedProof judge.Proof, s Seal) error {
	if s.RingID != id.RingID {
		return fmt.Errorf("%w: ring ID mismatch (%s vs %s)", ErrInvalidSeal, s.RingID, id.RingID)
	}
	expectedPolicy := expectedProof.Brief.PolicyVersion
	if expectedPolicy == "" {
		expectedPolicy = judge.DefaultPolicyVersion
	}
	expectedDisplay := judge.ComputeDisplayDigest(expectedProof.Brief)
	if s.Base != expectedProof.Base ||
		s.ProposalDigest != expectedProof.ProposalDigest ||
		s.PolicyVersion != expectedPolicy ||
		s.DisplayDigest != expectedDisplay ||
		s.SummaryDigest != expectedProof.Brief.SummaryDigest {
		return fmt.Errorf("%w: seal payload or rendered D_pi(P) binding mismatch (anti-TOCTOU)", ErrInvalidSeal)
	}
	pubBytes, err := hex.DecodeString(id.PublicKeyHex)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: malformed public key", ErrInvalidSeal)
	}
	sigBytes, err := hex.DecodeString(s.SignatureHex)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return fmt.Errorf("%w: malformed signature", ErrInvalidSeal)
	}
	msg := sealSignBytes(id.RingID, expectedProof.Base, expectedProof.ProposalDigest, expectedPolicy, expectedDisplay, expectedProof.Brief.SummaryDigest)
	if !ed25519.Verify(ed25519.PublicKey(pubBytes), msg, sigBytes) {
		return ErrInvalidSeal
	}
	return nil
}

func fromSeed(label string, seed []byte) (*Device, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("invalid ed25519 seed size %d", len(seed))
	}
	if label == "" {
		label = "sovereign-ring"
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(pub)
	return &Device{
		RingID:      "ring-" + hex.EncodeToString(sum[:6]),
		DeviceLabel: label,
		priv:        priv,
		pub:         pub,
	}, nil
}

func sealSignBytes(ringID, base, proposalDigest, policyVersion, displayDigest, summaryDigest string) []byte {
	return []byte(fmt.Sprintf("aios-ring-seal-v2.1|%s|%s|%s|%s|%s|%s",
		ringID, base, proposalDigest, policyVersion, displayDigest, summaryDigest))
}
