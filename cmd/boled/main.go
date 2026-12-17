package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/hi-donzy/aionos/internal/daemon"
	"github.com/hi-donzy/aionos/internal/gate"
	"github.com/hi-donzy/aionos/internal/pqc"
	"github.com/hi-donzy/aionos/internal/proxy"
)

func main() {
	home, _ := os.UserHomeDir()
	defaultImgDir := filepath.Join(home, "aionos-images")

	listenAddr := flag.String("listen", "127.0.0.1:49983", "TCP address for local HTTP API")
	gateListen := flag.String("gate-listen", "", "Optional loopback TCP address for Gate phantom-key LLM proxy serving host/local-mode Box agents (MicroVM guests route via vsock 127.0.0.1:8080; empty to disable)")
	unixSock := flag.String("unix", "/tmp/boled.sock", "Unix socket path for local CLI control (empty to disable)")
	kernelPath := flag.String("kernel", filepath.Join(defaultImgDir, "vmlinux"), "Guest vmlinux kernel path")
	rootfsPath := flag.String("rootfs", filepath.Join(defaultImgDir, "dev-rootfs.img"), "Guest rootfs image path")
	memoryFile := flag.String("memory", filepath.Join(home, ".aionos", "dead-ends.json"), "Host failure memory file")
	ringsFile := flag.String("rings-file", "", "Durable paired Ring public identities JSON file (defaults to rings.json in --key-file directory)")
	policyPath := flag.String("policy", filepath.Join(home, ".aionos", "policy.json"), "Optional host zero-trust secret & egress policy JSON")
	keyFile := flag.String("key-file", filepath.Join(home, ".aionos", "authority.key.json"), "Hybrid Ed25519+ML-DSA-65 authority key file")
	tokenFile := flag.String("token-file", filepath.Join(home, ".aionos", "api.token"), "Admin/sovereign Bearer auth token file (auto-generated chmod 600)")
	agentTokenFile := flag.String("agent-token-file", "", "Optional Agent/proposal Bearer auth token file (auto-generated chmod 600; requires --token-file)")
	noAuth := flag.Bool("no-auth", false, "Disable HTTP Bearer token authentication (local dev only)")
	tlsAuto := flag.Bool("tls-auto", false, "Auto-generate/load self-signed ECDSA P-256 TLS 1.3 cert in key-file dir for Secure Context")
	tlsCert := flag.String("tls-cert", "", "Path to TLS server certificate PEM (requires --tls-key)")
	tlsKey := flag.String("tls-key", "", "Path to TLS server private key PEM (requires --tls-cert)")
	flag.Parse()

	if (*tlsCert != "") != (*tlsKey != "") {
		fmt.Fprintln(os.Stderr, "[boled] --tls-cert and --tls-key must be specified together")
		os.Exit(2)
	}

	resolvedCert, resolvedKey := *tlsCert, *tlsKey
	if resolvedCert == "" && *tlsAuto {
		tlsDir := filepath.Dir(*keyFile)
		resolvedCert = filepath.Join(tlsDir, "tls.crt")
		resolvedKey = filepath.Join(tlsDir, "tls.key")
		if err := ensureAutoTLSCert(resolvedCert, resolvedKey); err != nil {
			fmt.Fprintf(os.Stderr, "[boled] failed preparing auto TLS cert: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("[boled] Auto TLS 1.3 cert ready: cert=%s key=%s (chmod 600)\n", resolvedCert, resolvedKey)
	}

	resolvedRingsFile := resolveRingsFile(*ringsFile, *keyFile, *memoryFile, home)

	mgr := daemon.NewManager(*kernelPath, *rootfsPath, *memoryFile)
	mgr.RingsFile = resolvedRingsFile

	signer, err := pqc.LoadOrGenerate(*keyFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[boled] failed loading hybrid PQC authority key %s: %v\n", *keyFile, err)
		os.Exit(1)
	}
	mgr.Signer = signer
	fmt.Printf("[boled] Hybrid PQC authority ready: keyID=%s alg=%s\n", signer.KeyID, pqc.AlgorithmHybridEd25519MLDSA65)

	authCfg, err := loadAuthConfig(*noAuth, *tokenFile, *agentTokenFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[boled] auth configuration failed: %v\n", err)
		os.Exit(1)
	}
	if authCfg.AdminToken != "" {
		fmt.Printf("[boled] API Admin Bearer auth enabled (token stored at %s, chmod 600)\n", *tokenFile)
	}
	if authCfg.AgentToken != "" {
		fmt.Printf("[boled] API Agent/proposal Bearer auth enabled (token stored at %s, chmod 600)\n", *agentTokenFile)
	}

	pf, loadedPolicy, err := loadPolicyForStartup(*policyPath, *gateListen != "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "[boled] failed loading policy %s: %v\n", *policyPath, err)
		os.Exit(1)
	}
	var resolvedConns *proxy.PolicyConnectors
	if loadedPolicy {
		if pf.Connectors != nil {
			resolvedConns, err = pf.ResolveConnectors()
			if err != nil {
				fmt.Fprintf(os.Stderr, "[boled] failed resolving policy connectors %s: %v\n", *policyPath, err)
				os.Exit(1)
			}
		}
		mgr.Policy = pf
		fmt.Printf("[boled] Loaded policy %s (%d allowHosts, %d inferenceHosts, %d secrets, %d taintedPaths)\n",
			*policyPath, len(pf.AllowHosts), len(pf.InferenceHosts), len(pf.Secrets), len(pf.TaintedPaths))
	}

	if err := mgr.InitV2(); err != nil {
		fmt.Fprintf(os.Stderr, "[boled] failed initializing v2 spine hub (rings=%s): %v\n", resolvedRingsFile, err)
		os.Exit(1)
	}
	mgr.V2.SetPolicy(mgr.Policy)
	if resolvedConns != nil {
		mgr.V2.SetDefaultConnectors(resolvedConns)
	}
	if resolvedRingsFile != "" {
		fmt.Printf("[boled] Durable Ring pairing ready: file=%s (%d enrolled)\n", resolvedRingsFile, len(mgr.V2.ListRings()))
	}

	var servers []*http.Server

	if *gateListen != "" {
		gateSrv, gateGW, gateURL, ruleCount, err := startGateProxy(*gateListen, mgr.Policy, mgr.Approvals, mgr.V2.ResolveProxySession)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[boled] failed starting loopback Gate proxy on %s: %v\n", *gateListen, err)
			os.Exit(1)
		}
		mgr.GateURL = gateURL
		mgr.GateEvents = gateGW.Events
		mgr.V2.SetGateURL(gateURL)
		mgr.V2.SetGateEvents(gateGW.Events)
		mgr.V2.SetGateGateway(gateGW)
		mgr.V2.SetOnSessionRevoke(gateGW.Drop)
		servers = append(servers, gateSrv)
		fmt.Printf("[boled] Loopback Gate phantom-key proxy listening on %s (%d inferenceHosts, %d secret rules)\n",
			gateURL, len(mgr.Policy.InferenceHosts), ruleCount)
	}

	handler, err := daemon.NewHTTPHandlerWithAuthConfig(mgr, authCfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[boled] failed building HTTP handler: %v\n", err)
		os.Exit(1)
	}

	if *listenAddr != "" {
		srv := &http.Server{
			Addr:              *listenAddr,
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
		}
		if resolvedCert != "" {
			srv.TLSConfig = &tls.Config{
				MinVersion: tls.VersionTLS13,
			}
		}
		servers = append(servers, srv)
		go func() {
			if resolvedCert != "" {
				fmt.Printf("[boled] HTTPS API (TLS 1.3) listening on https://%s (pinned TLS 1.3 API)\n", *listenAddr)
				if err := srv.ListenAndServeTLS(resolvedCert, resolvedKey); err != nil && err != http.ErrServerClosed {
					fmt.Fprintf(os.Stderr, "[boled] https server error: %v\n", err)
				}
				return
			}
			fmt.Printf("[boled] HTTP API listening on http://%s (Bole 7-Module Spine /v2 API)\n", *listenAddr)
			if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				fmt.Fprintf(os.Stderr, "[boled] http server error: %v\n", err)
			}
		}()
	}

	if *unixSock != "" {
		_ = os.Remove(*unixSock)
		ln, err := net.Listen("unix", *unixSock)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[boled] listen unix %s failed: %v\n", *unixSock, err)
			os.Exit(1)
		}
		_ = os.Chmod(*unixSock, 0o666)
		srv := &http.Server{
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
		}
		servers = append(servers, srv)
		go func() {
			fmt.Printf("[boled] Unix socket listening on %s\n", *unixSock)
			if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
				fmt.Fprintf(os.Stderr, "[boled] unix server error: %v\n", err)
			}
		}()
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	fmt.Println("\n[boled] Shutting down Bole daemon...")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, srv := range servers {
		_ = srv.Shutdown(ctx)
	}
	mgr.ShutdownAll(ctx)
	if *unixSock != "" {
		_ = os.Remove(*unixSock)
	}
	fmt.Println("[boled] Clean shutdown complete.")
}

func validateLoopbackListenAddr(addr string) error {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return fmt.Errorf("gate listen address is empty")
	}
	host, port, err := net.SplitHostPort(trimmed)
	if err != nil {
		return fmt.Errorf("invalid --gate-listen %q: %w", addr, err)
	}
	if strings.TrimSpace(port) == "" {
		return fmt.Errorf("invalid --gate-listen %q: port required", addr)
	}
	if host == "" {
		return fmt.Errorf("--gate-listen %q must bind strictly to a loopback address (127.0.0.1, ::1, or localhost)", addr)
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("--gate-listen %q must bind strictly to a loopback address (127.0.0.1, ::1, or localhost)", addr)
	}
	return nil
}

func loadPolicyForStartup(policyPath string, gateEnabled bool) (proxy.PolicyFile, bool, error) {
	trimmed := strings.TrimSpace(policyPath)
	if trimmed == "" {
		if gateEnabled {
			return proxy.PolicyFile{}, false, fmt.Errorf("--gate-listen requires a readable --policy file")
		}
		return proxy.PolicyFile{}, false, nil
	}
	pf, err := proxy.LoadPolicyFile(trimmed)
	if err != nil {
		if os.IsNotExist(err) && !gateEnabled {
			return proxy.PolicyFile{}, false, nil
		}
		return proxy.PolicyFile{}, false, err
	}
	if pf.Connectors != nil && runtime.GOOS != "windows" {
		fi, statErr := os.Stat(trimmed)
		if statErr != nil {
			return proxy.PolicyFile{}, false, statErr
		}
		if fi.Mode().Perm()&0o077 != 0 {
			return proxy.PolicyFile{}, false, fmt.Errorf("policy file %s declares host-vault connectors and has overly permissive mode %04o; run chmod 0600 %s", trimmed, fi.Mode().Perm(), trimmed)
		}
	}
	return pf, true, nil
}

func startGateProxy(listenAddr string, pol proxy.PolicyFile, approvals *proxy.ApprovalBroker, sessionResolver func(string) (proxy.SessionInfo, bool)) (*http.Server, *proxy.Gateway, string, int, error) {
	if err := validateLoopbackListenAddr(listenAddr); err != nil {
		return nil, nil, "", 0, err
	}
	if sessionResolver == nil {
		return nil, nil, "", 0, fmt.Errorf("gate proxy requires a non-nil box session resolver")
	}
	rules, err := pol.ResolveRules()
	if err != nil {
		return nil, nil, "", 0, fmt.Errorf("invalid gate policy secrets: %w", err)
	}
	ln, err := net.Listen("tcp", strings.TrimSpace(listenAddr))
	if err != nil {
		return nil, nil, "", 0, err
	}
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || tcpAddr.IP == nil || !tcpAddr.IP.IsLoopback() {
		_ = ln.Close()
		return nil, nil, "", 0, fmt.Errorf("--gate-listen %q resolved to non-loopback address %s", listenAddr, ln.Addr().String())
	}

	gw := proxy.NewGateway(pol.AllowHosts, pol.InferenceHosts, rules)
	gw.Broker = approvals
	gw.ConfigureTaint(pol.TaintAllowedHosts)
	gw.SessionResolver = sessionResolver
	// Defense-in-depth fail-closed fallback: unattributed taint lookups never default to TaintPublic (0).
	gw.TaintWatermark = func(_ string) int {
		return gate.TaintLocalOnly
	}

	srv := &http.Server{
		Handler:           gw.HTTPHandler(""),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			fmt.Fprintf(os.Stderr, "[boled] gate proxy server error: %v\n", err)
		}
	}()
	return srv, gw, "http://" + ln.Addr().String(), len(rules), nil
}

func resolveRingsFile(ringsFile, keyFile, memoryFile, home string) string {
	if ringsFile != "" {
		return ringsFile
	}
	if keyFile != "" {
		return filepath.Join(filepath.Dir(keyFile), "rings.json")
	}
	if memoryFile != "" {
		return filepath.Join(filepath.Dir(memoryFile), "rings.json")
	}
	return filepath.Join(home, ".aionos", "rings.json")
}

func loadAuthConfig(noAuth bool, tokenFile, agentTokenFile string) (daemon.AuthConfig, error) {
	if agentTokenFile != "" && (noAuth || tokenFile == "") {
		return daemon.AuthConfig{}, fmt.Errorf("--agent-token-file requires --token-file and cannot be combined with --no-auth")
	}
	if noAuth || tokenFile == "" {
		return daemon.AuthConfig{}, nil
	}
	adminTok, err := loadOrGenerateToken(tokenFile)
	if err != nil {
		return daemon.AuthConfig{}, fmt.Errorf("failed loading auth token %s: %w", tokenFile, err)
	}
	cfg := daemon.AuthConfig{AdminToken: adminTok}
	if agentTokenFile != "" {
		agentTok, err := loadOrGenerateToken(agentTokenFile)
		if err != nil {
			return daemon.AuthConfig{}, fmt.Errorf("failed loading agent auth token %s: %w", agentTokenFile, err)
		}
		cfg.AgentToken = agentTok
	}
	if err := cfg.Validate(); err != nil {
		return daemon.AuthConfig{}, err
	}
	return cfg, nil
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
	if err := writeSecretFileAtomic(path, []byte(tok+"\n")); err != nil {
		return "", err
	}
	return tok, nil
}

func writeSecretFileAtomic(path string, data []byte) error {
	return writeFileAtomic(path, data, 0o600)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

const autoTLSRenewWindow = 7 * 24 * time.Hour

func shouldReuseAutoTLSCert(certPath, keyPath string, now time.Time) bool {
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil || len(pair.Certificate) == 0 {
		return false
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return false
	}
	if !cert.IsCA {
		return false
	}
	if now.Before(cert.NotBefore) {
		return false
	}
	return now.Add(autoTLSRenewWindow).Before(cert.NotAfter)
}

func ensureAutoTLSCert(certPath, keyPath string) error {
	now := time.Now().UTC()
	if shouldReuseAutoTLSCert(certPath, keyPath, now) {
		return nil
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate ECDSA P-256 key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return fmt.Errorf("generate cert serial: %w", err)
	}

	dnsNames := []string{"localhost"}
	if host, err := os.Hostname(); err == nil && host != "" && host != "localhost" {
		dnsNames = append(dnsNames, host)
	}
	seenIP := map[string]bool{}
	var ips []net.IP
	addIP := func(ip net.IP) {
		if ip == nil {
			return
		}
		s := ip.String()
		if !seenIP[s] {
			seenIP[s] = true
			ips = append(ips, ip)
		}
	}
	addIP(net.ParseIP("127.0.0.1"))
	addIP(net.ParseIP("::1"))
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
				addIP(ipNet.IP)
			}
		}
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "AionOS Bole Local Authority",
			Organization: []string{"AionOS"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return fmt.Errorf("create self-signed certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return fmt.Errorf("marshal EC private key: %w", err)
	}

	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return fmt.Errorf("write auto TLS key: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := writeFileAtomic(certPath, certPEM, 0o644); err != nil {
		return fmt.Errorf("write auto TLS cert: %w", err)
	}
	return nil
}
