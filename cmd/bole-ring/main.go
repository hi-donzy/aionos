package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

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
		fmt.Fprintf(os.Stderr, "[bole-ring] error: %v\n", err)
		os.Exit(1)
	}
}

func defaultKeyPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".aios", "ring.key.json")
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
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
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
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

func cmdSeal(args []string) error {
	fs := flag.NewFlagSet("seal", flag.ExitOnError)
	keyPath := fs.String("key", defaultKeyPath(), "Local sovereign private key path")
	proofArg := fs.String("proof", "", "Path to Judge Proof JSON file (or '-' for stdin)")
	_ = fs.Parse(args)

	if *proofArg == "" {
		return fmt.Errorf("--proof is required")
	}
	dev, err := ring.LoadOrCreate(*keyPath, "wearable-ring0")
	if err != nil {
		return err
	}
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

	fmt.Fprintf(os.Stderr, "[RING 5s BRIEF] Base=%s | Files=%d | Drafts=%d | Taint=%d | Residual=%d\n",
		proof.Brief.Base, len(proof.Brief.FilesChanged), len(proof.Brief.DraftPreviews),
		proof.Brief.TaintLevel, proof.Brief.ResidualCount)
	for _, f := range proof.Brief.FilesChanged {
		fmt.Fprintf(os.Stderr, "  * %s\n", f)
	}
	for _, dr := range proof.Brief.DraftPreviews {
		fmt.Fprintf(os.Stderr, "  ! %s\n", dr)
	}

	seal := dev.SignSeal(proof)
	out, _ := json.MarshalIndent(seal, "", "  ")
	fmt.Println(string(out))
	return nil
}

func cmdTag(args []string) error {
	fs := flag.NewFlagSet("tag", flag.ExitOnError)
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
