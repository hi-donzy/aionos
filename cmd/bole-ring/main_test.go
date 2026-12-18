package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/ring"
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
	v, err := judge.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	p, scar, err := v.VerifyWithContract(t.Context(), dir, "r2", "base", nil, nil, 0, judge.RuleSuite{ExplicitNA: true}, "goal", "digest")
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
		{"unavailable", "", false}, {"no", "no\n", false}, {"empty", "", false}, {"blank", "\n", false}, {"lowercase", "yes\n", false}, {"space", "YES \n", false}, {"confirmed", "YES\r\n", true}, {"unsafe", "", true},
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
			for _, want := range []string{view, "ring_id=" + dev.RingID, "goal_id=" + p.GoalID, "goal_digest=" + p.GoalDigest, "rule_suite_digest=" + p.RuleSuiteDigest, "proposal_digest=" + p.ProposalDigest, "display_digest=" + p.Brief.DisplayDigest} {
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
	for i := range 3 {
		q := *p
		*([]*string{&q.Base, &q.ProposalDigest, &q.SignatureHex}[i]) = ""
		writeProof(q)
		var out bytes.Buffer
		if err := runSeal(append(args, "--non-interactive-unsafe"), &out, io.Discard); err == nil || out.Len() != 0 {
			t.Fatal("accepted incomplete proof")
		}
	}
}
