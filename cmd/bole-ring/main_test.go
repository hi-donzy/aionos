package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/ring"
	"github.com/hi-donzy/aionos/internal/tree"
)

type testTTY struct {
	io.Reader
	io.Writer
}

func (testTTY) Close() error { return nil }

func TestSealConfirmation(t *testing.T) {
	old := openConfirmTTY
	defer func() { openConfirmTTY = old }()
	dir := t.TempDir()
	seed := make([]byte, ed25519.SeedSize)
	judgeKey := filepath.Join(dir, "judge")
	data, err := json.Marshal(map[string]string{"seed_hex": hex.EncodeToString(seed)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(judgeKey, data, 0600); err != nil {
		t.Fatal(err)
	}
	pub := hex.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	v, err := judge.LoadOrCreate(judgeKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	baseHash, err := tree.HashDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	p, scar, err := v.VerifyWithContract(t.Context(), dir, "r2", baseHash, nil, nil, 0, judge.RuleSuite{ExplicitNA: true}, "goal", strings.Repeat("a", 64))
	if err != nil || scar != nil {
		t.Fatalf("proof: %v %v", err, scar)
	}
	view := judge.CanonicalRenderedView(p.Brief)
	p.Brief.Revision = ""
	key := filepath.Join(dir, "key")
	dev, err := ring.LoadOrCreate(key, "test")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "proof")
	writeProof := func(proof judge.Proof) {
		data, err := json.Marshal(proof)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeProof(*p)
	args := []string{"--key", key, "--proof", path}
	for _, tc := range []struct {
		name, input string
		success     bool
	}{
		{"unavailable", "", false}, {"no", "no\n", false}, {"empty", "", false}, {"blank", "\n", false}, {"lowercase", "yes\n", false}, {"space", "YES \n", false}, {"confirmed", "YES\r\n", true}, {"unsafe", "", true}, {"verified", "YES\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var screen, out, warn bytes.Buffer
			openConfirmTTY = func() (io.ReadWriteCloser, error) {
				if tc.name == "unsafe" {
					t.Fatal("unexpected tty")
				}
				if tc.name == "unavailable" {
					return nil, errors.New("no tty")
				}
				return testTTY{strings.NewReader(tc.input), &screen}, nil
			}
			flags := args
			if tc.name == "verified" {
				flags = append(flags, "--judge-pub", pub)
			}
			if tc.name == "unsafe" {
				flags = append(flags, "--non-interactive-unsafe")
			}
			err := runSeal(flags, &out, &warn)
			if !tc.success {
				if err == nil || out.Len() != 0 {
					t.Fatal("expected rejection without seal")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			rendered := screen.String()
			if tc.name == "unsafe" {
				rendered = warn.String()
				if !strings.Contains(rendered, "WARNING") {
					t.Fatal("missing warning")
				}
			} else if !strings.HasSuffix(rendered, "Type YES to sign this Ring Seal: ") {
				t.Fatal("missing prompt")
			}
			for _, field := range []string{"Judge-verified", "goal_id=", "goal_digest=", "rule_suite_digest="} {
				if strings.Contains(rendered, field) != (tc.name == "verified") {
					t.Errorf("incorrect verification display for %s", field)
				}
			}
			for _, want := range []string{view, "ring_id=" + dev.RingID, "proof_sig_hex=" + p.SignatureHex, "proposal_digest=" + p.ProposalDigest, "display_digest=" + p.Brief.DisplayDigest} {
				if !strings.Contains(rendered, want) {
					t.Errorf("missing %q", want)
				}
			}
			var seal ring.Seal
			if err := json.Unmarshal(out.Bytes(), &seal); err != nil {
				t.Fatal(err)
			}
			if err := ring.VerifySeal(dev.Identity(), *p, seal); err != nil {
				t.Fatal(err)
			}
		})
	}
	openConfirmTTY = func() (io.ReadWriteCloser, error) { t.Fatal("prompt before validation"); return nil, nil }
	reject := func(q judge.Proof, extra ...string) {
		t.Helper()
		writeProof(q)
		var out bytes.Buffer
		if err := runSeal(append(args, extra...), &out, io.Discard); err == nil || out.Len() != 0 {
			t.Fatal("accepted invalid proof")
		}
	}
	q := *p
	for _, field := range []*string{&q.JudgeID, &q.Base, &q.Brief.Base, &q.DiffDigest, &q.DraftDigest, &q.ProposalDigest, &q.RuleSuiteDigest, &q.EvidenceDigest, &q.GoalDigest, &q.SignatureHex, &q.Brief.DisplayDigest, &q.Brief.SummaryDigest} {
		q = *p
		if field == &q.JudgeID {
			*field = ""
		} else {
			*field = strings.Repeat("z", len(*field))
		}
		reject(q)
	}
	q = *p
	q.ProposalDigest = strings.Repeat("0", 64)
	reject(q)
	q = *p
	q.GoalID = "tampered"
	reject(q, "--judge-pub", pub)
	reject(*p, "--judge-pub", strings.Repeat("1", 64))
	reject(*p, "--judge-pub=")
	q = *p
	q.Brief.Revision = q.Revision
	q.Brief.FilesChanged = []string{"\x1b[2J\x1b[H\ngoal_id=fake"}
	q.Brief.DisplayDigest = judge.ComputeDisplayDigest(q.Brief)
	q.Brief.SummaryDigest = q.Brief.DisplayDigest
	writeProof(q)
	var tty bytes.Buffer
	openConfirmTTY = func() (io.ReadWriteCloser, error) { return testTTY{strings.NewReader("YES\n"), &tty}, nil }
	for _, unsafe := range []bool{false, true} {
		tty.Reset()
		flags := args
		if unsafe {
			flags = append(args, "--non-interactive-unsafe")
		}
		if err := runSeal(flags, io.Discard, &tty); err != nil {
			t.Fatal(err)
		}
		got := tty.String()
		if strings.Contains(got, "\x1b") || strings.Contains(got, "\ngoal_id=") || !strings.Contains(got, "\\x1b[2J\\x1b[H\\x0a") || !strings.Contains(got, q.Brief.DisplayDigest) {
			t.Fatalf("unsafe view %q", got)
		}
	}
}

func TestSanitizeTerminalText(t *testing.T) {
	if got := sanitizeTerminalText("\u061c\u200e\u200f"); got != `\u061c\u200e\u200f` {
		t.Fatalf("%q", got)
	}
	if got := sanitizeTerminalText("é\x00\x7f\u0080\u009f\u202a\u202e\u2066\u2069"); got != "é\\x00\\x7f\\x80\\x9f\\u202a\\u202e\\u2066\\u2069" {
		t.Fatalf("%q", got)
	}
}
