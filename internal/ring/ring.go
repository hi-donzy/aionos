package ring

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/judge"
)

var (
	ErrInvalidSeal     = errors.New("ring: sovereign Seal signature verification failed")
	ErrInvalidIdentity = errors.New("ring: invalid public identity")
)

// ValidatePublicIdentity verifies that a paired Ring PublicIdentity has a valid ring_id
// and a non-small-order 32-byte Ed25519 public key.
func ValidatePublicIdentity(id PublicIdentity) error {
	if id.RingID == "" || strings.TrimSpace(id.RingID) != id.RingID {
		return fmt.Errorf("%w: valid ring_id required", ErrInvalidIdentity)
	}
	for _, r := range id.RingID {
		if r <= 0x20 || r == 0x7f {
			return fmt.Errorf("%w: ring_id must not contain whitespace or control characters", ErrInvalidIdentity)
		}
	}
	pubBytes, err := hex.DecodeString(id.PublicKeyHex)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: valid 32-byte hex public_key_hex required", ErrInvalidIdentity)
	}
	if isSmallOrderEd25519Point(pubBytes) {
		return fmt.Errorf("%w: small-order Ed25519 public key rejected", ErrInvalidIdentity)
	}
	return nil
}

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

// ContractDigest excludes issuance time so identical terms can be rebound.
func (g Goal) ContractDigest() string {
	return judge.ComputeGoalContractDigest(judge.GoalContract{
		GoalID: g.ID, Objective: g.Objective, AllowedHosts: g.AllowedHosts, HighRisk: g.HighRisk, IssuedByRing: g.IssuedByRing,
		MaxSteps: g.Quota.MaxSteps, MaxTokens: g.Quota.MaxTokens, MaxCostMicros: g.Quota.MaxCostMicros,
		MaxWallTimeNS: int64(g.Quota.MaxWallTime), MaxDiskBytes: g.Quota.MaxDiskBytes, Rules: g.Rules,
	})
}

// Seal is the cryptographic authorization produced on Ring over the canonical rendered view.
type Seal struct {
	RingID         string    `json:"ring_id"`
	Revision       string    `json:"revision"`
	Base           string    `json:"base"`
	ProposalDigest string    `json:"proposal_digest"`
	ProofSigHex    string    `json:"proof_sig_hex"`
	PolicyVersion  string    `json:"policy_version"`
	DisplayDigest  string    `json:"display_digest"`
	SummaryDigest  string    `json:"summary_digest"`
	ApprovalID     string    `json:"approval_id"`
	ExpiresAt      time.Time `json:"expires_at"`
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

// SignSeal computes V_π(x) locally from proof.Brief and signs seal-v3 with a fresh single-use ApprovalID and 5-minute TTL (A5).
func (d *Device) SignSeal(proof judge.Proof) Seal {
	return d.SignSealWithExpiry(proof, "", 5*time.Minute)
}

// SignSealWithExpiry signs seal-v3 binding revision, proof signature, single-use approvalID, and expiry.
func (d *Device) SignSealWithExpiry(proof judge.Proof, approvalID string, ttl time.Duration) Seal {
	rev := proof.Revision
	if rev == "" {
		rev = proof.Brief.Revision
	}
	if rev == "" {
		rev = "r0"
	}
	brief := proof.Brief
	if brief.Revision == "" {
		brief.Revision = rev
	}
	policyVer := brief.PolicyVersion
	if policyVer == "" {
		policyVer = judge.DefaultPolicyVersion
	}
	displayDigest := judge.ComputeDisplayDigest(brief)
	if approvalID == "" {
		var rnd [8]byte
		_, _ = rand.Read(rnd[:])
		approvalID = "apv-" + hex.EncodeToString(rnd[:])
	}
	now := time.Now().UTC().Truncate(time.Second)
	if ttl == 0 {
		ttl = 5 * time.Minute
	}
	expiresAt := now.Add(ttl).UTC().Truncate(time.Second)
	msg := sealSignBytes(d.RingID, rev, proof.Base, proof.ProposalDigest, proof.SignatureHex, policyVer, displayDigest, approvalID, expiresAt.Unix())
	sig := ed25519.Sign(d.priv, msg)
	return Seal{
		RingID:         d.RingID,
		Revision:       rev,
		Base:           proof.Base,
		ProposalDigest: proof.ProposalDigest,
		ProofSigHex:    proof.SignatureHex,
		PolicyVersion:  policyVer,
		DisplayDigest:  displayDigest,
		SummaryDigest:  proof.Brief.SummaryDigest,
		ApprovalID:     approvalID,
		ExpiresAt:      expiresAt,
		SignatureHex:   hex.EncodeToString(sig),
		SealedAt:       now,
	}
}

// VerifySeal verifies a seal-v3 on Core using ONLY the enrolled PublicIdentity against expectedProof at the current UTC clock.
func VerifySeal(id PublicIdentity, expectedProof judge.Proof, s Seal) error {
	return VerifySealAt(id, expectedProof, time.Now().UTC(), s)
}

// VerifySealAt verifies a seal-v3 against expectedProof at an explicit clock timestamp now.
func VerifySealAt(id PublicIdentity, expectedProof judge.Proof, now time.Time, s Seal) error {
	if s.RingID != id.RingID {
		return fmt.Errorf("%w: ring ID mismatch (%s vs %s)", ErrInvalidSeal, s.RingID, id.RingID)
	}
	if s.ApprovalID == "" {
		return fmt.Errorf("%w: missing single-use approval_id", ErrInvalidSeal)
	}
	if s.ExpiresAt.IsZero() || now.After(s.ExpiresAt) {
		return fmt.Errorf("%w: seal expired or missing expires_at", ErrInvalidSeal)
	}
	expectedRev := expectedProof.Revision
	if expectedRev == "" {
		expectedRev = expectedProof.Brief.Revision
	}
	if expectedRev == "" {
		expectedRev = "r0"
	}
	expectedBrief := expectedProof.Brief
	if expectedBrief.Revision == "" {
		expectedBrief.Revision = expectedRev
	}
	expectedPolicy := expectedBrief.PolicyVersion
	if expectedPolicy == "" {
		expectedPolicy = judge.DefaultPolicyVersion
	}
	expectedDisplay := judge.ComputeDisplayDigest(expectedBrief)
	if s.Revision != expectedRev ||
		s.Base != expectedProof.Base ||
		s.ProposalDigest != expectedProof.ProposalDigest ||
		s.ProofSigHex != expectedProof.SignatureHex ||
		s.PolicyVersion != expectedPolicy ||
		s.DisplayDigest != expectedDisplay ||
		s.SummaryDigest != expectedProof.Brief.SummaryDigest {
		return fmt.Errorf("%w: seal-v3 payload, revision, proof-chain, or rendered V_pi(x) binding mismatch", ErrInvalidSeal)
	}
	pubBytes, err := hex.DecodeString(id.PublicKeyHex)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: malformed public key", ErrInvalidSeal)
	}
	if isSmallOrderEd25519Point(pubBytes) {
		return fmt.Errorf("%w: small-order public key rejected", ErrInvalidSeal)
	}
	sigBytes, err := hex.DecodeString(s.SignatureHex)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return fmt.Errorf("%w: malformed signature", ErrInvalidSeal)
	}
	if isSmallOrderEd25519Point(sigBytes[:32]) {
		return fmt.Errorf("%w: small-order signature R point rejected", ErrInvalidSeal)
	}
	msg := sealSignBytes(id.RingID, expectedRev, expectedProof.Base, expectedProof.ProposalDigest, expectedProof.SignatureHex, expectedPolicy, expectedDisplay, s.ApprovalID, s.ExpiresAt.Unix())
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

func sealSignBytes(ringID, revision, base, proposalDigest, proofSigHex, policyVersion, displayDigest, approvalID string, expiresAtUnix int64) []byte {
	return []byte(fmt.Sprintf("aios-ring-seal-v3|%s|%s|%s|%s|%s|%s|%s|%s|%d",
		ringID, revision, base, proposalDigest, proofSigHex, policyVersion, displayDigest, approvalID, expiresAtUnix))
}

// smallOrderEd25519Points lists all canonical and non-canonical encodings of the 8-element
// Curve25519 torsion subgroup E[8] (Wycheproof / NIST SP 800-186 strict small-order rejection).
var smallOrderEd25519Points = [][32]byte{
	// Order 1 (identity, y = 1)
	{0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
	{0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80},
	// Order 2 (y = p - 1)
	{0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
	{0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
	// Order 4 (y = 0)
	{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
	{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80},
	// Order 8 (4 torsion points)
	{0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a},
	{0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0xfa},
	{0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05},
	{0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x85},
	// Non-canonical y = p and y = p + 1
	{0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
	{0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
	{0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
	{0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
}

func isSmallOrderEd25519Point(pt []byte) bool {
	if len(pt) != 32 {
		return false
	}
	match := 0
	for i := range smallOrderEd25519Points {
		match |= subtle.ConstantTimeCompare(pt, smallOrderEd25519Points[i][:])
	}
	return match == 1
}
