package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/hi-donzy/aionos/internal/daemon"
	"github.com/hi-donzy/aionos/internal/pqc"
	"github.com/hi-donzy/aionos/internal/proxy"
)

func main() {
	home, _ := os.UserHomeDir()
	defaultImgDir := filepath.Join(home, "agentvm-images")

	listenAddr := flag.String("listen", "127.0.0.1:49983", "TCP address for local E2B-compatible HTTP API")
	unixSock := flag.String("unix", "/tmp/agentvmd.sock", "Unix socket path for local CLI control (empty to disable)")
	kernelPath := flag.String("kernel", filepath.Join(defaultImgDir, "vmlinux"), "Guest vmlinux kernel path")
	rootfsPath := flag.String("rootfs", filepath.Join(defaultImgDir, "dev-rootfs.img"), "Guest rootfs image path")
	memoryFile := flag.String("memory", filepath.Join(home, ".agentvm", "dead-ends.json"), "Host failure memory file")
	policyPath := flag.String("policy", filepath.Join(home, ".agentvm", "policy.json"), "Optional host zero-trust secret & egress policy JSON")
	keyFile := flag.String("key-file", filepath.Join(home, ".agentvm", "authority.key.json"), "Hybrid Ed25519+ML-DSA-65 authority key file")
	tokenFile := flag.String("token-file", filepath.Join(home, ".agentvm", "api.token"), "Bearer auth token file (auto-generated chmod 600)")
	noAuth := flag.Bool("no-auth", false, "Disable HTTP Bearer token authentication (local dev only)")
	flag.Parse()

	mgr := daemon.NewManager(*kernelPath, *rootfsPath, *memoryFile)

	signer, err := pqc.LoadOrGenerate(*keyFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[agentvmd] failed loading hybrid PQC authority key %s: %v\n", *keyFile, err)
		os.Exit(1)
	}
	mgr.Signer = signer
	fmt.Printf("[agentvmd] Hybrid PQC authority ready: keyID=%s alg=%s\n", signer.KeyID, pqc.AlgorithmHybridEd25519MLDSA65)

	authToken := ""
	if !*noAuth && *tokenFile != "" {
		tok, err := loadOrGenerateToken(*tokenFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[agentvmd] failed loading auth token %s: %v\n", *tokenFile, err)
			os.Exit(1)
		}
		authToken = tok
		fmt.Printf("[agentvmd] API Bearer auth enabled (token stored at %s, chmod 600)\n", *tokenFile)
	}

	if *policyPath != "" {
		if pf, err := proxy.LoadPolicyFile(*policyPath); err == nil {
			mgr.Policy = pf
			fmt.Printf("[agentvmd] Loaded policy %s (%d allowHosts, %d inferenceHosts, %d secrets, %d taintedPaths)\n",
				*policyPath, len(pf.AllowHosts), len(pf.InferenceHosts), len(pf.Secrets), len(pf.TaintedPaths))
		} else if !os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "[agentvmd] failed loading policy %s: %v\n", *policyPath, err)
			os.Exit(1)
		}
	}
	handler := daemon.NewHTTPHandlerWithAuth(mgr, authToken)

	var servers []*http.Server

	if *listenAddr != "" {
		srv := &http.Server{
			Addr:              *listenAddr,
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
		}
		servers = append(servers, srv)
		go func() {
			fmt.Printf("[agentvmd] HTTP API listening on http://%s (E2B-compatible + fork/verify/apply)\n", *listenAddr)
			if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				fmt.Fprintf(os.Stderr, "[agentvmd] http server error: %v\n", err)
			}
		}()
	}

	if *unixSock != "" {
		_ = os.Remove(*unixSock)
		ln, err := net.Listen("unix", *unixSock)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[agentvmd] listen unix %s failed: %v\n", *unixSock, err)
			os.Exit(1)
		}
		_ = os.Chmod(*unixSock, 0o666)
		srv := &http.Server{
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
		}
		servers = append(servers, srv)
		go func() {
			fmt.Printf("[agentvmd] Unix socket listening on %s\n", *unixSock)
			if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
				fmt.Fprintf(os.Stderr, "[agentvmd] unix server error: %v\n", err)
			}
		}()
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	fmt.Println("\n[agentvmd] Shutting down all active sandboxes...")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, srv := range servers {
		_ = srv.Shutdown(ctx)
	}
	mgr.ShutdownAll(ctx)
	if *unixSock != "" {
		_ = os.Remove(*unixSock)
	}
	fmt.Println("[agentvmd] Clean shutdown complete.")
}

func loadOrGenerateToken(path string) (string, error) {
	if raw, err := os.ReadFile(path); err == nil {
		if tok := strings.TrimSpace(string(raw)); tok != "" {
			return tok, nil
		}
	} else if !os.IsNotExist(err) {
		return "", err
	}
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	tok := "avm_" + hex.EncodeToString(buf)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(tok+"\n"), 0o600); err != nil {
		return "", err
	}
	return tok, nil
}
