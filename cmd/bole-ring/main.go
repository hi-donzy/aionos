package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/remote"
	"github.com/hi-donzy/aionos/internal/ring"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	sub := os.Args[1]
	args := os.Args[2:]

	var err error
	switch sub {
	case "init":
		err = cmdInit(args)
	case "enroll":
		err = cmdEnroll(args)
	case "seal":
		err = cmdSeal(args)
	case "tag":
		err = cmdTag(args)
	default:
		usage()
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "[bole-ring] error: %s\n", sanitizeTerminalText(err.Error()))
		os.Exit(1)
	}
}

func sanitizeTerminalText(s string) string {
	var out strings.Builder
	for len(s) > 0 {
		r, n := utf8.DecodeRuneInString(s)
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&out, "\\x%02x", s[0])
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			fmt.Fprintf(&out, "\\x%02x", r)
		case r == 0x061c || r == 0x200e || r == 0x200f ||
			(r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069):
			fmt.Fprintf(&out, "\\u%04x", r)
		default:
			out.WriteRune(r)
		}
		s = s[n:]
	}
	return out.String()
}

type flagOutput struct{}

func (flagOutput) Write(p []byte) (int, error) {
	_, err := fmt.Fprintln(os.Stderr, sanitizeTerminalText(strings.TrimSuffix(string(p), "\n")))
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func terminalFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	fs.SetOutput(flagOutput{})
	return fs
}

func defaultKeyPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".aios", "ring.key.json")
}

func cmdInit(args []string) error {
	fs := terminalFlags("init")
	keyPath := fs.String("key", defaultKeyPath(), "Local sovereign private key path (0600, never uploaded)")
	label := fs.String("label", "wearable-ring0", "Device label (e.g., watch-w5, glasses-xr, phone)")
	_ = fs.Parse(args)

	dev, err := ring.LoadOrCreate(*keyPath, *label)
	if err != nil {
		return err
	}
	out, _ := json.MarshalIndent(dev.Identity(), "", "  ")
	fmt.Println(string(out))
	return nil
}

func cmdEnroll(args []string) error {
	fs := terminalFlags("enroll")
	keyPath := fs.String("key", defaultKeyPath(), "Local sovereign private key path")
	label := fs.String("label", "wearable-ring0", "Device label if creating key")
	server := fs.String("server", "http://127.0.0.1:49983", "Remote Core Spine URL")
	token := fs.String("token", os.Getenv("BOLE_TOKEN"), "API Bearer token")
	caCert := fs.String("ca-cert", os.Getenv("BOLE_CA_CERT"), "Pinned boled TLS CA certificate PEM (default: BOLE_CA_CERT or ~/.aionos/tls.crt)")
	_ = fs.Parse(args)

	httpClient, err := remote.NewHTTPClient(*caCert, 30*time.Second)
	if err != nil {
		return err
	}
	dev, err := ring.LoadOrCreate(*keyPath, *label)
	if err != nil {
		return err
	}
	body, _ := json.Marshal(dev.Identity())
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(*server, "/")+"/v2/rings", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if *token != "" {
		req.Header.Set("Authorization", "Bearer "+*token)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBytes, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	fmt.Println(strings.TrimSpace(string(respBytes)))
	return nil
}

var openConfirmTTY = func() (io.ReadWriteCloser, error) {
	return os.OpenFile("/dev/tty", os.O_RDWR, 0)
}

func confirmSeal(screen string) error {
	tty, err := openConfirmTTY()
	if err != nil {
		return fmt.Errorf("refusing unattended signing: /dev/tty unavailable: %w", err)
	}
	defer tty.Close()
	if _, err := io.WriteString(tty, screen+"Type YES to sign this Ring Seal: "); err != nil {
		return err
	}
	line, err := bufio.NewReader(tty).ReadSlice('\n')
	if err != nil || strings.TrimSuffix(strings.TrimSuffix(string(line), "\n"), "\r") != "YES" {
		return fmt.Errorf("Ring Seal signing aborted")
	}
	return nil
}

func cmdSeal(args []string) error {
	return runSeal(args, os.Stdout, os.Stderr)
}

// Escape only field values, preserving the canonical view's line breaks.
func terminalView(b judge.Brief) string {
	b.PolicyVersion = sanitizeTerminalText(b.PolicyVersion)
	b.Revision = sanitizeTerminalText(b.Revision)
	b.Base = sanitizeTerminalText(b.Base)
	b.RuleID = sanitizeTerminalText(b.RuleID)
	b.FilesChanged = slices.Clone(b.FilesChanged)
	b.DraftPreviews = slices.Clone(b.DraftPreviews)
	for i, v := range b.FilesChanged {
		b.FilesChanged[i] = sanitizeTerminalText(v)
	}
	for i, v := range b.DraftPreviews {
		b.DraftPreviews[i] = sanitizeTerminalText(v)
	}
	return judge.CanonicalRenderedView(b)
}

func validHex(s string, size int) bool {
	if len(s) != size*2 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func validateProof(p judge.Proof) error {
	for _, digest := range []string{p.DiffDigest, p.DraftDigest, p.ProposalDigest, p.RuleSuiteDigest, p.EvidenceDigest} {
		if !validHex(digest, sha256.Size) {
			return fmt.Errorf("invalid Judge digest")
		}
	}
	if p.GoalDigest != "" && !validHex(p.GoalDigest, sha256.Size) {
		return fmt.Errorf("invalid goal digest")
	}
	if !validHex(p.SignatureHex, ed25519.SignatureSize) {
		return fmt.Errorf("invalid Judge signature encoding")
	}
	expected := judge.ComputeDisplayDigest(p.Brief)
	if p.JudgeID == "" || p.Base == "" || p.Base != p.Brief.Base || (p.Revision != "" && p.Revision != p.Brief.Revision) ||
		p.ProposalDigest != judge.ComputeProposalDigest(p.Base, p.DiffDigest, p.DraftDigest) ||
		p.Brief.DisplayDigest != expected || p.Brief.SummaryDigest != expected {
		return fmt.Errorf("inconsistent Judge proof")
	}
	return nil
}

func runSeal(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("seal", flag.ContinueOnError)
	fs.SetOutput(flagOutput{})
	keyPath := fs.String("key", defaultKeyPath(), "Local sovereign private key path")
	nonInteractive := fs.Bool("non-interactive-unsafe", false, "Sign without human confirmation (unsafe)")
	proofArg := fs.String("proof", "", "Path to Judge Proof JSON file (or '-' for stdin)")
	var pub ed25519.PublicKey
	fs.Func("judge-pub", "Trusted Judge Ed25519 public key (64 hex characters)", func(value string) error {
		if !validHex(value, ed25519.PublicKeySize) {
			return fmt.Errorf("expected 64 hex characters")
		}
		pub, _ = hex.DecodeString(value)
		return nil
	})
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected seal arguments")
	}

	if *proofArg == "" {
		return fmt.Errorf("--proof is required")
	}
	var err error
	var raw []byte
	if *proofArg == "-" {
		raw, err = io.ReadAll(os.Stdin)
	} else {
		raw, err = os.ReadFile(*proofArg)
	}
	if err != nil {
		return err
	}
	var proof judge.Proof
	if err := json.Unmarshal(raw, &proof); err != nil {
		return fmt.Errorf("parse Judge Proof: %w", err)
	}

	if proof.Brief.Revision == "" {
		proof.Brief.Revision = proof.Revision
	}
	if err := validateProof(proof); err != nil {
		return err
	}
	if pub != nil {
		if err := judge.VerifyProofWithPublicKey(pub, proof.JudgeID, proof); err != nil {
			return err
		}
	}
	dev, err := ring.LoadOrCreate(*keyPath, "wearable-ring0")
	if err != nil {
		return err
	}
	screen := fmt.Sprintf("%sring_id=%s\ndisplay_digest=%s\nproposal_digest=%s\nproof_sig_hex=%s\n",
		terminalView(proof.Brief), sanitizeTerminalText(dev.RingID), proof.Brief.DisplayDigest, proof.ProposalDigest, proof.SignatureHex)
	if pub != nil {
		screen += fmt.Sprintf("Judge-verified:\ngoal_id=%s\ngoal_digest=%s\nrule_suite_digest=%s\n", sanitizeTerminalText(proof.GoalID), proof.GoalDigest, proof.RuleSuiteDigest)
	}
	if *nonInteractive {
		if _, err := fmt.Fprint(stderr, "WARNING: --non-interactive-unsafe signs without human confirmation\n", screen); err != nil {
			return err
		}
	} else if err := confirmSeal(screen); err != nil {
		return err
	}

	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(dev.SignSeal(proof))
}

func cmdTag(args []string) error {
	fs := terminalFlags("tag")
	keyPath := fs.String("key", defaultKeyPath(), "Local sovereign private key path")
	source := fs.String("source", "glasses-sensor", "Input sensor source")
	taint := fs.Int("taint", 1, "Privacy taint level (0=public,1=internal,2=confidential,3=local-only)")
	text := fs.String("text", "", "Inline payload to tag")
	_ = fs.Parse(args)

	dev, err := ring.LoadOrCreate(*keyPath, "wearable-ring0")
	if err != nil {
		return err
	}
	tagged := dev.TagInput([]byte(*text), *source, *taint)
	out, _ := json.MarshalIndent(tagged, "", "  ")
	fmt.Println(string(out))
	return nil
}

func usage() {
	fmt.Fprintln(os.Stderr, "Usage: bole-ring <init|enroll|seal|tag> [flags]")
}
