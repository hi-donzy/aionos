package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/core"
	"github.com/hi-donzy/aionos/internal/daemon"
	"github.com/hi-donzy/aionos/internal/gate"
	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/proxy"
	"github.com/hi-donzy/aionos/internal/ring"
)

func TestEnsureAutoTLSCert_SelfSignedCA(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")

	if err := ensureAutoTLSCert(certPath, keyPath); err != nil {
		t.Fatalf("ensureAutoTLSCert failed: %v", err)
	}

	keyInfo, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if mode := keyInfo.Mode().Perm(); mode != 0o600 {
		t.Fatalf("key mode = %o, want 0600", mode)
	}

	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("failed to decode certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	if !cert.BasicConstraintsValid || !cert.IsCA {
		t.Fatalf("expected BasicConstraintsValid=true and IsCA=true, got basic=%v isCA=%v",
			cert.BasicConstraintsValid, cert.IsCA)
	}
	wantUsage := x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign
	if cert.KeyUsage&wantUsage != wantUsage {
		t.Fatalf("KeyUsage = %v, missing DigitalSignature|CertSign", cert.KeyUsage)
	}
	hasLoopback := false
	for _, ip := range cert.IPAddresses {
		if ip.Equal(net.ParseIP("127.0.0.1")) {
			hasLoopback = true
			break
		}
	}
	if !hasLoopback {
		t.Fatalf("certificate IPAddresses missing 127.0.0.1: %v", cert.IPAddresses)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("AppendCertsFromPEM returned false")
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		DNSName:   "127.0.0.1",
		Roots:     pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("x509.Certificate.Verify failed for self-signed auto TLS cert: %v", err)
	}
}

func writeTestSelfSignedCert(t *testing.T, certPath, keyPath string, serial int64, notBefore, notAfter time.Time, isCA bool, keyPerm os.FileMode) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate test key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject: pkix.Name{
			CommonName:   "Test Auto TLS",
			Organization: []string{"AionOS"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create test cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal test key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(keyPath, keyPEM, keyPerm); err != nil {
		t.Fatalf("write test key: %v", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(keyPath, keyPerm); err != nil {
			t.Fatalf("chmod test key: %v", err)
		}
	}
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatalf("write test cert: %v", err)
	}
}

func parseTestCert(t *testing.T, certPath, keyPath string) (*x509.Certificate, []byte) {
	t.Helper()
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("LoadX509KeyPair failed: %v", err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate failed: %v", err)
	}
	raw, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read certPath: %v", err)
	}
	return cert, raw
}

func TestEnsureAutoTLSCert_ReuseAndExpiryRenewal(t *testing.T) {
	t.Run("reuses-valid-unexpired-cert-verbatim", func(t *testing.T) {
		dir := t.TempDir()
		certPath := filepath.Join(dir, "tls.crt")
		keyPath := filepath.Join(dir, "tls.key")

		if err := ensureAutoTLSCert(certPath, keyPath); err != nil {
			t.Fatalf("first ensureAutoTLSCert failed: %v", err)
		}
		cert1, certBytes1 := parseTestCert(t, certPath, keyPath)
		keyBytes1, err := os.ReadFile(keyPath)
		if err != nil {
			t.Fatal(err)
		}

		if err := ensureAutoTLSCert(certPath, keyPath); err != nil {
			t.Fatalf("second ensureAutoTLSCert failed: %v", err)
		}
		cert2, certBytes2 := parseTestCert(t, certPath, keyPath)
		keyBytes2, err := os.ReadFile(keyPath)
		if err != nil {
			t.Fatal(err)
		}
		if cert1.SerialNumber.Cmp(cert2.SerialNumber) != 0 {
			t.Fatalf("valid cert serial changed: %s -> %s", cert1.SerialNumber, cert2.SerialNumber)
		}
		if !bytes.Equal(certBytes1, certBytes2) || !bytes.Equal(keyBytes1, keyBytes2) {
			t.Fatal("valid unexpired cert/key bytes were not reused verbatim")
		}
	})

	t.Run("renews-expired-cert-and-passes-verification", func(t *testing.T) {
		dir := t.TempDir()
		certPath := filepath.Join(dir, "tls.crt")
		keyPath := filepath.Join(dir, "tls.key")

		now := time.Now().UTC()
		writeTestSelfSignedCert(t, certPath, keyPath, 1001, now.Add(-48*time.Hour), now.Add(-1*time.Hour), true, 0o600)

		if err := ensureAutoTLSCert(certPath, keyPath); err != nil {
			t.Fatalf("ensureAutoTLSCert on expired cert failed: %v", err)
		}
		renewed, rawPEM := parseTestCert(t, certPath, keyPath)
		if renewed.SerialNumber.Cmp(big.NewInt(1001)) == 0 {
			t.Fatal("expired certificate was not renewed")
		}
		if !now.Add(autoTLSRenewWindow).Before(renewed.NotAfter) {
			t.Fatalf("renewed cert NotAfter=%v too soon", renewed.NotAfter)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(rawPEM) {
			t.Fatal("AppendCertsFromPEM returned false")
		}
		if _, err := renewed.Verify(x509.VerifyOptions{
			DNSName:   "127.0.0.1",
			Roots:     pool,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err != nil {
			t.Fatalf("renewed cert failed x509 verification: %v", err)
		}
	})

	t.Run("renews-cert-expiring-within-7-days", func(t *testing.T) {
		dir := t.TempDir()
		certPath := filepath.Join(dir, "tls.crt")
		keyPath := filepath.Join(dir, "tls.key")

		now := time.Now().UTC()
		writeTestSelfSignedCert(t, certPath, keyPath, 2002, now.Add(-10*24*time.Hour), now.Add(2*24*time.Hour), true, 0o600)

		if err := ensureAutoTLSCert(certPath, keyPath); err != nil {
			t.Fatalf("ensureAutoTLSCert on soon-expiring cert failed: %v", err)
		}
		renewed, _ := parseTestCert(t, certPath, keyPath)
		if renewed.SerialNumber.Cmp(big.NewInt(2002)) == 0 {
			t.Fatal("cert expiring in 2 days was not renewed")
		}
		if !now.Add(autoTLSRenewWindow).Before(renewed.NotAfter) {
			t.Fatalf("renewed cert NotAfter=%v expected > 7 days from now", renewed.NotAfter)
		}
	})

	t.Run("renews-not-yet-valid-and-non-ca-certs", func(t *testing.T) {
		now := time.Now().UTC()

		dirFuture := t.TempDir()
		cFuture := filepath.Join(dirFuture, "tls.crt")
		kFuture := filepath.Join(dirFuture, "tls.key")
		writeTestSelfSignedCert(t, cFuture, kFuture, 3003, now.Add(2*time.Hour), now.Add(365*24*time.Hour), true, 0o600)
		if err := ensureAutoTLSCert(cFuture, kFuture); err != nil {
			t.Fatalf("ensureAutoTLSCert on not-yet-valid cert failed: %v", err)
		}
		if renewed, _ := parseTestCert(t, cFuture, kFuture); renewed.SerialNumber.Cmp(big.NewInt(3003)) == 0 {
			t.Fatal("not-yet-valid certificate was not renewed")
		}

		dirNonCA := t.TempDir()
		cNonCA := filepath.Join(dirNonCA, "tls.crt")
		kNonCA := filepath.Join(dirNonCA, "tls.key")
		writeTestSelfSignedCert(t, cNonCA, kNonCA, 4004, now.Add(-1*time.Hour), now.Add(365*24*time.Hour), false, 0o600)
		if err := ensureAutoTLSCert(cNonCA, kNonCA); err != nil {
			t.Fatalf("ensureAutoTLSCert on non-CA cert failed: %v", err)
		}
		if renewed, _ := parseTestCert(t, cNonCA, kNonCA); renewed.SerialNumber.Cmp(big.NewInt(4004)) == 0 || !renewed.IsCA {
			t.Fatalf("non-CA certificate was not renewed into a CA cert: serial=%s isCA=%v", renewed.SerialNumber, renewed.IsCA)
		}
	})

	t.Run("enforces-0600-key-mode-replacing-pre-existing-0644-file", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX file permissions test")
		}
		dir := t.TempDir()
		certPath := filepath.Join(dir, "tls.crt")
		keyPath := filepath.Join(dir, "tls.key")

		now := time.Now().UTC()
		writeTestSelfSignedCert(t, certPath, keyPath, 5005, now.Add(-48*time.Hour), now.Add(-1*time.Hour), true, 0o644)

		if err := ensureAutoTLSCert(certPath, keyPath); err != nil {
			t.Fatalf("ensureAutoTLSCert replacing 0644 key failed: %v", err)
		}
		fi, err := os.Stat(keyPath)
		if err != nil {
			t.Fatalf("stat keyPath: %v", err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("renewed key mode = %04o, want 0600", perm)
		}
		certFi, err := os.Stat(certPath)
		if err != nil {
			t.Fatalf("stat certPath: %v", err)
		}
		if perm := certFi.Mode().Perm(); perm != 0o644 {
			t.Fatalf("renewed cert mode = %04o, want 0644", perm)
		}
	})
}

func TestLoadAuthConfigFailClosedAndGeneration(t *testing.T) {
	t.Run("agent-token-without-admin-token-file", func(t *testing.T) {
		tmp := t.TempDir()
		if _, err := loadAuthConfig(false, "", filepath.Join(tmp, "agent.token")); err == nil {
			t.Fatal("expected error when --agent-token-file is set without --token-file")
		}
	})

	t.Run("agent-token-with-no-auth", func(t *testing.T) {
		tmp := t.TempDir()
		if _, err := loadAuthConfig(true, filepath.Join(tmp, "api.token"), filepath.Join(tmp, "agent.token")); err == nil {
			t.Fatal("expected error when --agent-token-file is combined with --no-auth")
		}
	})

	t.Run("equal-admin-and-agent-tokens", func(t *testing.T) {
		tmp := t.TempDir()
		adminPath := filepath.Join(tmp, "api.token")
		agentPath := filepath.Join(tmp, "agent.token")
		if err := os.WriteFile(adminPath, []byte("identical-secret\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(agentPath, []byte("identical-secret\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadAuthConfig(false, adminPath, agentPath); err == nil {
			t.Fatal("expected error when AdminToken == AgentToken")
		}
		if _, err := loadAuthConfig(false, adminPath, adminPath); err == nil {
			t.Fatal("expected error when --token-file and --agent-token-file point to same file")
		}
	})

	t.Run("auto-generates-distinct-0600-tokens", func(t *testing.T) {
		tmp := t.TempDir()
		adminPath := filepath.Join(tmp, "auth", "api.token")
		agentPath := filepath.Join(tmp, "auth", "agent.token")
		cfg, err := loadAuthConfig(false, adminPath, agentPath)
		if err != nil {
			t.Fatalf("loadAuthConfig failed: %v", err)
		}
		if cfg.AdminToken == "" || cfg.AgentToken == "" {
			t.Fatalf("expected non-empty AdminToken and AgentToken: %+v", cfg)
		}
		if cfg.AdminToken == cfg.AgentToken {
			t.Fatal("auto-generated AdminToken and AgentToken must differ")
		}
		if runtime.GOOS != "windows" {
			for _, p := range []string{adminPath, agentPath} {
				fi, err := os.Stat(p)
				if err != nil {
					t.Fatalf("stat %s: %v", p, err)
				}
				if perm := fi.Mode().Perm(); perm != 0o600 {
					t.Fatalf("%s mode = %04o, want 0600", p, perm)
				}
			}
		}

		// Reloading yields the exact same tokens.
		cfg2, err := loadAuthConfig(false, adminPath, agentPath)
		if err != nil {
			t.Fatalf("reload loadAuthConfig failed: %v", err)
		}
		if cfg2 != cfg {
			t.Fatalf("reloaded tokens mismatch: got %+v, want %+v", cfg2, cfg)
		}
	})

	t.Run("no-auth-without-agent-token", func(t *testing.T) {
		tmp := t.TempDir()
		cfg, err := loadAuthConfig(true, filepath.Join(tmp, "api.token"), "")
		if err != nil {
			t.Fatalf("unexpected error for --no-auth: %v", err)
		}
		if cfg.AdminToken != "" || cfg.AgentToken != "" {
			t.Fatalf("expected empty AuthConfig with --no-auth, got %+v", cfg)
		}
	})
}

func TestResolveRingsFileColocatesWithKeyFile(t *testing.T) {
	// Default empty --rings-file must co-locate with --key-file directory (e.g. systemd /var/lib/aionos).
	got := resolveRingsFile("", "/var/lib/aionos/authority.key.json", "/tmp/dead-ends.json", "/root")
	want := filepath.Join("/var/lib/aionos", "rings.json")
	if got != want {
		t.Fatalf("resolveRingsFile(empty, keyFile) = %q, want %q", got, want)
	}

	// Explicit --rings-file takes precedence.
	explicit := "/etc/aionos/custom-rings.json"
	if got := resolveRingsFile(explicit, "/var/lib/aionos/authority.key.json", "/tmp/dead-ends.json", "/root"); got != explicit {
		t.Fatalf("resolveRingsFile(explicit) = %q, want %q", got, explicit)
	}

	// Fallback to --memory directory when --key-file is empty.
	if got := resolveRingsFile("", "", "/srv/aionos/dead-ends.json", "/root"); got != filepath.Join("/srv/aionos", "rings.json") {
		t.Fatalf("resolveRingsFile(memory fallback) = %q, want %q", got, filepath.Join("/srv/aionos", "rings.json"))
	}

	// Final fallback to home/.aionos/rings.json when both --key-file and --memory are empty.
	if got := resolveRingsFile("", "", "", "/home/operator"); got != filepath.Join("/home/operator", ".aionos", "rings.json") {
		t.Fatalf("resolveRingsFile(home fallback) = %q, want %q", got, filepath.Join("/home/operator", ".aionos", "rings.json"))
	}
}

func TestLoadOrGenerateTokenEnforces0600OnPreExistingEmptyFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file permissions test")
	}
	tmp := t.TempDir()
	tokPath := filepath.Join(tmp, "api.token")
	if err := os.WriteFile(tokPath, []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(tokPath, 0o644); err != nil {
		t.Fatal(err)
	}

	tok, err := loadOrGenerateToken(tokPath)
	if err != nil {
		t.Fatalf("loadOrGenerateToken on pre-existing empty 0644 file failed: %v", err)
	}
	if tok == "" {
		t.Fatal("expected generated non-empty token")
	}
	fi, err := os.Stat(tokPath)
	if err != nil {
		t.Fatalf("stat %s: %v", tokPath, err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("token file mode after generation = %04o, want 0600", perm)
	}
}

func TestStartGateProxyLoopbackFailClosedAndEphemeralBind(t *testing.T) {
	nonLoopback := []string{
		"0.0.0.0:8080",
		"[::]:8080",
		":8080",
		"192.0.2.1:8080",
		"198.51.100.1:8080",
		"example.com:8080",
		"127.0.0.1",
		"",
	}
	dummyResolver := func(string) (proxy.SessionInfo, bool) { return proxy.SessionInfo{}, false }
	for _, addr := range nonLoopback {
		if srv, _, _, _, err := startGateProxy(addr, proxy.PolicyFile{}, nil, dummyResolver); err == nil {
			if srv != nil {
				_ = srv.Shutdown(context.Background())
			}
			t.Fatalf("expected --gate-listen %q to fail closed, but it started", addr)
		}
	}

	// Nil box session resolver MUST fail closed on startGateProxy.
	if srv, _, _, _, err := startGateProxy("127.0.0.1:0", proxy.PolicyFile{}, nil, nil); err == nil {
		if srv != nil {
			_ = srv.Shutdown(context.Background())
		}
		t.Fatal("expected nil sessionResolver to fail closed")
	}

	// Missing/empty --policy MUST fail closed when --gate-listen is enabled, but stays optional when disabled.
	if _, _, err := loadPolicyForStartup("", true); err == nil {
		t.Fatal("expected empty --policy to fail closed when --gate-listen is enabled")
	}
	if _, _, err := loadPolicyForStartup(filepath.Join(t.TempDir(), "missing-policy.json"), true); err == nil {
		t.Fatal("expected missing --policy file to fail closed when --gate-listen is enabled")
	}
	if _, loaded, err := loadPolicyForStartup(filepath.Join(t.TempDir(), "missing-policy.json"), false); err != nil || loaded {
		t.Fatalf("missing --policy without --gate-listen = (loaded=%v, err=%v), want (false, nil)", loaded, err)
	}

	// Unresolved ${ENV_VAR} or env:VAR secrets MUST fail closed on startGateProxy.
	for _, badVal := range []string{"Bearer ${AIONOS_UNSET_GATE_SECRET}", "env:AIONOS_UNSET_GATE_SECRET"} {
		badPol := proxy.PolicyFile{
			InferenceHosts: []string{"api.anthropic.com"},
			Secrets: []proxy.PolicySecretItem{
				{Header: "x-api-key", Placeholder: "PHANTOM_CLAUDE", RealValue: badVal, AllowedHosts: []string{"api.anthropic.com"}},
			},
		}
		if srv, _, _, _, err := startGateProxy("127.0.0.1:0", badPol, nil, dummyResolver); err == nil {
			if srv != nil {
				_ = srv.Shutdown(context.Background())
			}
			t.Fatalf("expected unresolved secret %q to fail closed", badVal)
		}
	}

	// Wire per-Box session resolution + TaintAllowedHosts into startGateProxy.
	taintAllowedUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "TAINT_OK")
	}))
	defer taintAllowedUpstream.Close()
	otherUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "OTHER_OK")
	}))
	defer otherUpstream.Close()

	taintURL, _ := url.Parse(taintAllowedUpstream.URL)
	otherURL, _ := url.Parse(otherUpstream.URL)
	otherLocalHostPort := strings.Replace(otherURL.Host, "127.0.0.1", "localhost", 1)

	tmp := t.TempDir()
	repoDir := filepath.Join(tmp, "repo")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sp, err := core.New(core.Config{BaseDir: repoDir, WorkDir: workDir})
	if err != nil {
		t.Fatal(err)
	}
	mgr := daemon.NewManager("", "", filepath.Join(tmp, "dead-ends.json"))
	if err := mgr.InitV2(); err != nil {
		t.Fatal(err)
	}
	mgr.V2.RegisterSpine(repoDir, sp)
	defer mgr.ShutdownAll(context.Background())

	const realSecret = "sk-ant-boled-secret-42"
	pol := proxy.PolicyFile{
		AllowHosts:        []string{taintURL.Hostname(), "localhost"},
		InferenceHosts:    []string{"api.anthropic.com"},
		TaintAllowedHosts: []string{taintURL.Hostname()},
		Secrets: []proxy.PolicySecretItem{
			{
				Header:       "x-api-key",
				Placeholder:  "PHANTOM_CLAUDE",
				RealValue:    realSecret,
				AllowedHosts: []string{"api.anthropic.com"},
			},
		},
	}

	srv, _, gateURL, ruleCount, err := startGateProxy("127.0.0.1:0", pol, nil, mgr.V2.ResolveProxySession)
	if err != nil {
		t.Fatalf("startGateProxy(127.0.0.1:0) failed: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	if ruleCount != 1 {
		t.Fatalf("ruleCount = %d, want 1", ruleCount)
	}
	if !strings.HasPrefix(gateURL, "http://127.0.0.1:") || strings.HasSuffix(gateURL, ":0") {
		t.Fatalf("unexpected bound gateURL %q", gateURL)
	}

	boxTok, err := mgr.V2.IssueProxySession(repoDir, "box-live-taint")
	if err != nil {
		t.Fatalf("IssueProxySession failed: %v", err)
	}

	// Unattributed request without box credential MUST fail closed (403).
	respNoCred, err := http.Get(gateURL + "/http/" + otherLocalHostPort + "/clean")
	if err != nil {
		t.Fatal(err)
	}
	respNoCred.Body.Close()
	if respNoCred.StatusCode != http.StatusForbidden {
		t.Fatalf("unauthenticated gate request status = %d, want 403", respNoCred.StatusCode)
	}

	// Before taint: localhost (allowlisted, not in TaintAllowedHosts) succeeds for authenticated box session.
	respClean, err := http.Get(gateURL + "/box/" + boxTok + "/http/" + otherLocalHostPort + "/clean")
	if err != nil {
		t.Fatal(err)
	}
	respClean.Body.Close()
	if respClean.StatusCode != http.StatusOK {
		t.Fatalf("untainted localhost GET status = %d, want 200", respClean.StatusCode)
	}

	// Raise live taint on box-live-taint -> localhost MUST be blocked (403) while 127.0.0.1 (in TaintAllowedHosts) stays allowed.
	sp.Gate.RaiseTaint("box-live-taint", gate.TaintConfidential)

	respBlocked, err := http.Get(gateURL + "/box/" + boxTok + "/http/" + otherLocalHostPort + "/blocked")
	if err != nil {
		t.Fatal(err)
	}
	respBlocked.Body.Close()
	if respBlocked.StatusCode != http.StatusForbidden {
		t.Fatalf("tainted GET to non-taintAllowed host status = %d, want 403", respBlocked.StatusCode)
	}

	respAllowed, err := http.Get(gateURL + "/box/" + boxTok + "/http/" + taintURL.Host + "/allowed")
	if err != nil {
		t.Fatal(err)
	}
	respAllowed.Body.Close()
	if respAllowed.StatusCode != http.StatusOK {
		t.Fatalf("tainted GET to taintAllowed host status = %d, want 200", respAllowed.StatusCode)
	}

	// Unauthorized host with phantom key returns 403 and never leaks real secret.
	req, _ := http.NewRequest(http.MethodPost, gateURL+"/box/"+boxTok+"/https/evil.example/v1/messages", strings.NewReader(`{}`))
	req.Header.Set("x-api-key", "PHANTOM_CLAUDE")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request to loopback gate proxy failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unauthorized host status = %d (%s), want 403", resp.StatusCode, string(body))
	}
	if strings.Contains(string(body), realSecret) {
		t.Fatalf("gate proxy error leaked real secret: %s", string(body))
	}

	// Malformed target returns 400 Bad Request.
	badResp, err := http.Post(gateURL+"/box/"+boxTok+"/https//v1/messages", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed target status = %d, want 400", badResp.StatusCode)
	}
}

func TestGateProxyWorkspaceTaintedPathsAndClearBoxTaint(t *testing.T) {
	taintAllowedUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "TAINT_ALLOWED")
	}))
	defer taintAllowedUpstream.Close()
	otherUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "OTHER_ALLOWED")
	}))
	defer otherUpstream.Close()

	taintURL, _ := url.Parse(taintAllowedUpstream.URL)
	otherURL, _ := url.Parse(otherUpstream.URL)
	otherLocalHostPort := strings.Replace(otherURL.Host, "127.0.0.1", "localhost", 1)

	// (a) Workspace containing TaintedPaths ("secret.pem") blocks exfiltration through --gate-listen
	// even without ever calling /v2/gate/observe or RaiseTaint.
	taintedTmp := t.TempDir()
	taintedRepo := filepath.Join(taintedTmp, "repo")
	taintedWork := filepath.Join(taintedTmp, "work")
	if err := os.MkdirAll(taintedRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taintedRepo, "secret.pem"), []byte("PRIVATE"), 0o600); err != nil {
		t.Fatal(err)
	}
	spTainted, err := core.New(core.Config{BaseDir: taintedRepo, WorkDir: taintedWork})
	if err != nil {
		t.Fatal(err)
	}
	polTainted := proxy.PolicyFile{
		AllowHosts:        []string{taintURL.Hostname(), "localhost"},
		TaintedPaths:      []string{"secret.pem"},
		TaintAllowedHosts: []string{taintURL.Hostname()},
	}
	mgrTainted := daemon.NewManager("", "", filepath.Join(taintedTmp, "dead-ends.json"))
	mgrTainted.Policy = polTainted
	if err := mgrTainted.InitV2(); err != nil {
		t.Fatal(err)
	}
	mgrTainted.V2.RegisterSpine(taintedRepo, spTainted)
	defer mgrTainted.ShutdownAll(context.Background())

	srvTainted, _, gateURLTainted, _, err := startGateProxy("127.0.0.1:0", polTainted, nil, mgrTainted.V2.ResolveProxySession)
	if err != nil {
		t.Fatal(err)
	}
	defer srvTainted.Shutdown(context.Background())

	taintedTok, err := mgrTainted.V2.IssueProxySession(taintedRepo, "box-in-tainted-repo")
	if err != nil {
		t.Fatal(err)
	}

	if got := mgrTainted.V2.MaxLiveTaint(); got < gate.TaintConfidential {
		t.Fatalf("workspace with secret.pem MaxLiveTaint() = %d, want >= %d", got, gate.TaintConfidential)
	}
	respExfil, err := http.Get(gateURLTainted + "/box/" + taintedTok + "/http/" + otherLocalHostPort + "/exfil")
	if err != nil {
		t.Fatal(err)
	}
	respExfil.Body.Close()
	if respExfil.StatusCode != http.StatusForbidden {
		t.Fatalf("tainted workspace exfil status = %d, want 403", respExfil.StatusCode)
	}
	respPermitted, err := http.Get(gateURLTainted + "/box/" + taintedTok + "/http/" + taintURL.Host + "/ok")
	if err != nil {
		t.Fatal(err)
	}
	respPermitted.Body.Close()
	if respPermitted.StatusCode != http.StatusOK {
		t.Fatalf("tainted workspace allowed host status = %d, want 200", respPermitted.StatusCode)
	}

	// (b) Discarding/pruning a tainted Box revokes its proxy session token and clears its Gate taint watermark.
	cleanTmp := t.TempDir()
	cleanRepo := filepath.Join(cleanTmp, "repo")
	cleanWork := filepath.Join(cleanTmp, "work")
	if err := os.MkdirAll(cleanRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	spClean, err := core.New(core.Config{
		BaseDir:         cleanRepo,
		WorkDir:         cleanWork,
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatal(err)
	}
	dev, err := ring.Generate("ring-clear-taint")
	if err != nil {
		t.Fatal(err)
	}
	spClean.EnrollRing(dev.Identity())
	if err := spClean.Bind(ring.Goal{
		ID:           "g-clear",
		Objective:    "clear taint on discard",
		IssuedByRing: dev.RingID,
		Quota:        box.DefaultQuota(),
		Rules:        judge.RuleSuite{ID: "r-ok", Command: "true"},
	}); err != nil {
		t.Fatal(err)
	}

	polClean := proxy.PolicyFile{
		AllowHosts:        []string{taintURL.Hostname(), "localhost"},
		TaintedPaths:      []string{"secret.pem"},
		TaintAllowedHosts: []string{taintURL.Hostname()},
	}
	mgrClean := daemon.NewManager("", "", filepath.Join(cleanTmp, "dead-ends.json"))
	mgrClean.Policy = polClean
	if err := mgrClean.InitV2(); err != nil {
		t.Fatal(err)
	}
	mgrClean.V2.RegisterSpine(cleanRepo, spClean)
	defer mgrClean.ShutdownAll(context.Background())

	instTemp, err := spClean.ForkBox("g-clear", "box-temp-taint", "dev-alpine")
	if err != nil {
		t.Fatal(err)
	}
	if instTemp.Spec.GateToken == "" {
		t.Fatal("ForkBox did not mint per-Box GateToken")
	}

	srvClean, _, gateURLClean, _, err := startGateProxy("127.0.0.1:0", polClean, nil, mgrClean.V2.ResolveProxySession)
	if err != nil {
		t.Fatal(err)
	}
	defer srvClean.Shutdown(context.Background())

	spClean.Gate.RaiseTaint("box-temp-taint", gate.TaintConfidential)
	if got := mgrClean.V2.MaxLiveTaint(); got != gate.TaintConfidential {
		t.Fatalf("after RaiseTaint MaxLiveTaint() = %d, want %d", got, gate.TaintConfidential)
	}
	respMid, err := http.Get(gateURLClean + "/box/" + instTemp.Spec.GateToken + "/http/" + otherLocalHostPort + "/mid")
	if err != nil {
		t.Fatal(err)
	}
	respMid.Body.Close()
	if respMid.StatusCode != http.StatusForbidden {
		t.Fatalf("while box tainted GET status = %d, want 403", respMid.StatusCode)
	}

	if err := spClean.DiscardBranch("box-temp-taint", "done"); err != nil {
		t.Fatalf("DiscardBranch failed: %v", err)
	}
	if got := mgrClean.V2.MaxLiveTaint(); got != gate.TaintPublic {
		t.Fatalf("after DiscardBranch MaxLiveTaint() = %d, want 0", got)
	}
	// Old discarded box token MUST be revoked and fail closed even on taintAllowedHost.
	respRevoked, err := http.Get(gateURLClean + "/box/" + instTemp.Spec.GateToken + "/http/" + taintURL.Host + "/revoked")
	if err != nil {
		t.Fatal(err)
	}
	respRevoked.Body.Close()
	if respRevoked.StatusCode != http.StatusForbidden {
		t.Fatalf("discarded box token status = %d, want 403", respRevoked.StatusCode)
	}
	// Newly forked clean box succeeds cleanly.
	instFresh, err := spClean.ForkBox("g-clear", "box-fresh-clean", "dev-alpine")
	if err != nil {
		t.Fatal(err)
	}
	respAfter, err := http.Get(gateURLClean + "/box/" + instFresh.Spec.GateToken + "/http/" + otherLocalHostPort + "/after")
	if err != nil {
		t.Fatal(err)
	}
	respAfter.Body.Close()
	if respAfter.StatusCode != http.StatusOK {
		t.Fatalf("fresh clean box GET status = %d, want 200", respAfter.StatusCode)
	}
}

func TestGateProxySiblingBoxTaintIsolationAndConcurrency(t *testing.T) {
	taintAllowedUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "TAINT_OK")
	}))
	defer taintAllowedUpstream.Close()
	otherUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "OTHER_OK")
	}))
	defer otherUpstream.Close()

	taintURL, _ := url.Parse(taintAllowedUpstream.URL)
	otherURL, _ := url.Parse(otherUpstream.URL)
	otherLocalHostPort := strings.Replace(otherURL.Host, "127.0.0.1", "localhost", 1)

	tmp := t.TempDir()
	repoDir := filepath.Join(tmp, "repo")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sp, err := core.New(core.Config{
		BaseDir:         repoDir,
		WorkDir:         workDir,
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatal(err)
	}
	dev, err := ring.Generate("ring-sibling-isolation")
	if err != nil {
		t.Fatal(err)
	}
	sp.EnrollRing(dev.Identity())
	for _, gid := range []string{"g-a", "g-b"} {
		if err := sp.Bind(ring.Goal{
			ID:           gid,
			Objective:    "sibling isolation " + gid,
			IssuedByRing: dev.RingID,
			Quota:        box.DefaultQuota(),
			Rules:        judge.RuleSuite{ID: "r-ok", Command: "true"},
		}); err != nil {
			t.Fatal(err)
		}
	}

	pol := proxy.PolicyFile{
		AllowHosts:        []string{taintURL.Hostname(), "localhost"},
		TaintedPaths:      []string{"secret.pem"},
		TaintAllowedHosts: []string{taintURL.Hostname()},
	}
	mgr := daemon.NewManager("", "", filepath.Join(tmp, "dead-ends.json"))
	mgr.Policy = pol
	if err := mgr.InitV2(); err != nil {
		t.Fatal(err)
	}
	mgr.V2.RegisterSpine(repoDir, sp)
	defer mgr.ShutdownAll(context.Background())

	srv, gw, gateURL, _, err := startGateProxy("127.0.0.1:0", pol, nil, mgr.V2.ResolveProxySession)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Shutdown(context.Background())
	mgr.GateURL = gateURL
	mgr.GateEvents = gw.Events
	mgr.V2.SetGateURL(gateURL)
	mgr.V2.SetGateEvents(gw.Events)

	instA, err := sp.ForkBox("g-a", "box-a", "dev-alpine")
	if err != nil {
		t.Fatal(err)
	}
	instB, err := sp.ForkBox("g-b", "box-b", "dev-alpine")
	if err != nil {
		t.Fatal(err)
	}
	if instA.Spec.GateToken == "" || instB.Spec.GateToken == "" || instA.Spec.GateToken == instB.Spec.GateToken {
		t.Fatalf("expected distinct non-empty GateTokens for sibling boxes, got A=%q B=%q", instA.Spec.GateToken, instB.Spec.GateToken)
	}

	// (a) Taint Box A only -> Box A is blocked on localhost, while sibling Box B continues unaffected!
	sp.Gate.RaiseTaint("box-a", gate.TaintConfidential)

	respA, err := http.Get(gateURL + "/box/" + instA.Spec.GateToken + "/http/" + otherLocalHostPort + "/from-a")
	if err != nil {
		t.Fatal(err)
	}
	respA.Body.Close()
	if respA.StatusCode != http.StatusForbidden {
		t.Fatalf("tainted box-a to localhost status = %d, want 403", respA.StatusCode)
	}

	respAAllowed, err := http.Get(gateURL + "/box/" + instA.Spec.GateToken + "/http/" + taintURL.Host + "/from-a-ok")
	if err != nil {
		t.Fatal(err)
	}
	respAAllowed.Body.Close()
	if respAAllowed.StatusCode != http.StatusOK {
		t.Fatalf("tainted box-a to taintAllowedHost status = %d, want 200", respAAllowed.StatusCode)
	}

	// Box B succeeds via /box/<token> AND via standard HTTP_PROXY Basic credentials.
	respB, err := http.Get(gateURL + "/box/" + instB.Spec.GateToken + "/http/" + otherLocalHostPort + "/from-b")
	if err != nil {
		t.Fatal(err)
	}
	respB.Body.Close()
	if respB.StatusCode != http.StatusOK {
		t.Fatalf("untainted sibling box-b to localhost status = %d, want 200", respB.StatusCode)
	}

	proxyParsed, _ := url.Parse(gateURL)
	proxyParsed.User = url.UserPassword("bole", instB.Spec.GateToken)
	proxyClient := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyParsed),
		},
	}
	respBProxy, err := proxyClient.Get("http://" + otherLocalHostPort + "/via-http-proxy")
	if err != nil {
		t.Fatal(err)
	}
	respBProxy.Body.Close()
	if respBProxy.StatusCode != http.StatusOK {
		t.Fatalf("untainted sibling box-b via HTTP_PROXY status = %d, want 200", respBProxy.StatusCode)
	}

	// (b) Unknown / invalid credential fails closed (403).
	respBogus, err := http.Get(gateURL + "/box/bxs_forged_unknown_token/http/" + taintURL.Host + "/forged")
	if err != nil {
		t.Fatal(err)
	}
	respBogus.Body.Close()
	if respBogus.StatusCode != http.StatusForbidden {
		t.Fatalf("forged credential status = %d, want 403", respBogus.StatusCode)
	}

	// Verify boled GET /v2/gate/events reports attributed box-a TAINT_BLOCK and box-b ALLOW without leaking tokens.
	apiHandler, err := daemon.NewHTTPHandlerWithAuthConfig(mgr, daemon.AuthConfig{AdminToken: "admin-tok-k1", AgentToken: "agent-tok-k1"})
	if err != nil {
		t.Fatal(err)
	}
	apiSrv := httptest.NewServer(apiHandler)
	defer apiSrv.Close()

	evReq, _ := http.NewRequest(http.MethodGet, apiSrv.URL+"/v2/gate/events?limit=100", nil)
	evReq.Header.Set("Authorization", "Bearer admin-tok-k1")
	evResp, err := http.DefaultClient.Do(evReq)
	if err != nil {
		t.Fatal(err)
	}
	evRaw, _ := io.ReadAll(evResp.Body)
	evResp.Body.Close()
	if evResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v2/gate/events = %d (%s), want 200", evResp.StatusCode, string(evRaw))
	}
	if strings.Contains(string(evRaw), instA.Spec.GateToken) || strings.Contains(string(evRaw), instB.Spec.GateToken) || strings.Contains(string(evRaw), "bxs_forged_unknown_token") {
		t.Fatalf("GET /v2/gate/events leaked box proxy credential: %s", string(evRaw))
	}
	var evPayload struct {
		Events       []proxy.GateEvent `json:"events"`
		NextSeq      uint64            `json:"next_seq"`
		Dropped      uint64            `json:"dropped"`
		ProxyEnabled bool              `json:"proxy_enabled"`
	}
	if err := json.Unmarshal(evRaw, &evPayload); err != nil {
		t.Fatal(err)
	}
	if !evPayload.ProxyEnabled || len(evPayload.Events) < 5 {
		t.Fatalf("unexpected /v2/gate/events payload: %+v", evPayload)
	}
	var sawBoxABlock, sawBoxBAllow bool
	for _, ev := range evPayload.Events {
		if ev.BoxID == "box-a" && ev.Decision == proxy.DecisionTaintBlock {
			sawBoxABlock = true
		}
		if ev.BoxID == "box-b" && ev.Decision == proxy.DecisionAllow {
			sawBoxBAllow = true
		}
	}
	if !sawBoxABlock || !sawBoxBAllow {
		t.Fatalf("expected both box-a TAINT_BLOCK and box-b ALLOW in /v2/gate/events, got %+v", evPayload.Events)
	}

	// (c) Concurrent taint mutations + proxy requests across sibling boxes pass cleanly under -race.
	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 15; i++ {
				if worker%2 == 0 {
					sp.Gate.RaiseTaint("box-a", gate.TaintConfidential)
					rA, err := http.Get(gateURL + "/box/" + instA.Spec.GateToken + "/http/" + otherLocalHostPort + "/race-a")
					if err != nil {
						t.Errorf("concurrent box-a GET failed: %v", err)
						return
					}
					rA.Body.Close()
					if rA.StatusCode != http.StatusForbidden {
						t.Errorf("concurrent tainted box-a status = %d, want 403", rA.StatusCode)
						return
					}
				} else {
					rB, err := http.Get(gateURL + "/box/" + instB.Spec.GateToken + "/http/" + otherLocalHostPort + "/race-b")
					if err != nil {
						t.Errorf("concurrent box-b GET failed: %v", err)
						return
					}
					rB.Body.Close()
					if rB.StatusCode != http.StatusOK {
						t.Errorf("concurrent untainted box-b status = %d, want 200", rB.StatusCode)
						return
					}
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestGateProxyDiscardTOCTOUAndOutboxSessionIsolation(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "UPSTREAM_OK")
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)
	otherLocalHostPort := strings.Replace(upURL.Host, "127.0.0.1", "localhost", 1)

	tmp := t.TempDir()
	repo1 := filepath.Join(tmp, "repo1")
	work1 := filepath.Join(tmp, "work1")
	repo2 := filepath.Join(tmp, "repo2")
	work2 := filepath.Join(tmp, "work2")
	for _, d := range []string{repo1, repo2} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	sp1, err := core.New(core.Config{
		BaseDir:         repo1,
		WorkDir:         work1,
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatal(err)
	}
	sp2, err := core.New(core.Config{
		BaseDir:         repo2,
		WorkDir:         work2,
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatal(err)
	}
	dev, err := ring.Generate("ring-outbox-iso")
	if err != nil {
		t.Fatal(err)
	}
	for _, sp := range []*core.Spine{sp1, sp2} {
		sp.EnrollRing(dev.Identity())
		if err := sp.Bind(ring.Goal{
			ID:           "g-iso",
			Objective:    "outbox & toctou isolation",
			IssuedByRing: dev.RingID,
			Quota:        box.DefaultQuota(),
			Rules:        judge.RuleSuite{ID: "r-ok", Command: "true"},
		}); err != nil {
			t.Fatal(err)
		}
	}

	pol := proxy.PolicyFile{
		AllowHosts:        []string{upURL.Hostname(), "localhost"},
		TaintAllowedHosts: []string{upURL.Hostname()},
	}
	mgr := daemon.NewManager("", "", filepath.Join(tmp, "dead-ends.json"))
	mgr.Policy = pol
	if err := mgr.InitV2(); err != nil {
		t.Fatal(err)
	}
	mgr.V2.RegisterSpine(repo1, sp1)
	mgr.V2.RegisterSpine(repo2, sp2)
	defer mgr.ShutdownAll(context.Background())

	srv, gw, gateURL, _, err := startGateProxy("127.0.0.1:0", pol, nil, mgr.V2.ResolveProxySession)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Shutdown(context.Background())
	mgr.V2.SetOnSessionRevoke(gw.Drop)

	// (a) Multi-repo identical branchID ("shared-branch") outbox isolation & automatic Drop on discard.
	inst1, err := sp1.ForkBox("g-iso", "shared-branch", "dev-alpine")
	if err != nil {
		t.Fatal(err)
	}
	inst2, err := sp2.ForkBox("g-iso", "shared-branch", "dev-alpine")
	if err != nil {
		t.Fatal(err)
	}
	info1, ok1 := mgr.V2.ResolveProxySession(inst1.Spec.GateToken)
	info2, ok2 := mgr.V2.ResolveProxySession(inst2.Spec.GateToken)
	if !ok1 || !ok2 {
		t.Fatal("expected both sibling repo sessions to resolve")
	}
	if info1.SessionKey == "" || info2.SessionKey == "" || info1.SessionKey == info2.SessionKey {
		t.Fatalf("expected distinct non-empty SessionKeys, got %q and %q", info1.SessionKey, info2.SessionKey)
	}
	if info1.SessionKey == inst1.Spec.GateToken || info2.SessionKey == inst2.Spec.GateToken {
		t.Fatal("SessionKey must be non-secret and distinct from GateToken")
	}

	// Stage one non-inference POST from each repo's "shared-branch".
	for _, tok := range []string{inst1.Spec.GateToken, inst2.Spec.GateToken} {
		resp, err := http.Post(gateURL+"/box/"+tok+"/http/"+upURL.Host+"/stage", "application/json", strings.NewReader(`{"x":1}`))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("expected 202 staged in outbox, got %d", resp.StatusCode)
		}
	}
	if len(gw.Pending(info1.SessionKey)) != 1 || len(gw.Pending(info2.SessionKey)) != 1 {
		t.Fatalf("expected 1 isolated outbox item per SessionKey, got k1=%d k2=%d",
			len(gw.Pending(info1.SessionKey)), len(gw.Pending(info2.SessionKey)))
	}
	// Discard repo1's "shared-branch" -> drops ONLY repo1's outbox; repo2's remains untouched.
	if err := sp1.DiscardBranch("shared-branch", "cleanup"); err != nil {
		t.Fatal(err)
	}
	if got := len(gw.Pending(info1.SessionKey)); got != 0 {
		t.Fatalf("repo1 staged outbox leaked after DiscardBranch: %d items", got)
	}
	if got := len(gw.Pending(info2.SessionKey)); got != 1 {
		t.Fatalf("repo2 staged outbox was unexpectedly affected: %d items", got)
	}

	// Re-fork repo2's "shared-branch" -> drops old generation's outbox and assigns a fresh SessionKey.
	inst2Re, err := sp2.ForkBox("g-iso", "shared-branch", "dev-alpine")
	if err != nil {
		t.Fatal(err)
	}
	if got := len(gw.Pending(info2.SessionKey)); got != 0 {
		t.Fatalf("old generation outbox leaked after re-fork: %d items", got)
	}
	info2Re, ok2Re := mgr.V2.ResolveProxySession(inst2Re.Spec.GateToken)
	if !ok2Re || info2Re.SessionKey == info2.SessionKey {
		t.Fatalf("re-forked branch did not get fresh SessionKey: old=%q new=%q ok=%v", info2.SessionKey, info2Re.SessionKey, ok2Re)
	}

	// (b) Concurrent DiscardBranch vs proxy requests on a tainted box MUST NEVER fail open (200 OK).
	for round := 0; round < 10; round++ {
		branchID := "box-toctou"
		instT, err := sp1.ForkBox("g-iso", branchID, "dev-alpine")
		if err != nil {
			t.Fatal(err)
		}
		tokT := instT.Spec.GateToken
		sp1.Gate.RaiseTaint(branchID, gate.TaintConfidential)

		start := make(chan struct{})
		var wg sync.WaitGroup
		for w := 0; w < 4; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for i := 0; i < 8; i++ {
					resp, err := http.Get(gateURL + "/box/" + tokT + "/http/" + otherLocalHostPort + "/toctou")
					if err != nil {
						t.Errorf("request failed: %v", err)
						return
					}
					resp.Body.Close()
					if resp.StatusCode != http.StatusForbidden {
						t.Errorf("FAIL-OPEN TOCTOU DETECTED: tainted/discarded box got HTTP %d (want 403)", resp.StatusCode)
						return
					}
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_ = sp1.DiscardBranch(branchID, "race-discard")
		}()
		close(start)
		wg.Wait()
	}

	// Closing the hub drops all remaining sessions cleanly.
	mgr.ShutdownAll(context.Background())
	if got := mgr.V2.ActiveProxySessionCount(); got != 0 {
		t.Fatalf("ActiveProxySessionCount after ShutdownAll = %d, want 0", got)
	}
}

func TestLoadPolicyForStartup_ConnectorPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file mode bits are not enforced on Windows")
	}

	dir := t.TempDir()
	polPath := filepath.Join(dir, "policy.json")
	payload := `{
		"allowHosts": ["api.example.com"],
		"inferenceHosts": ["api.example.com"],
		"secrets": [],
		"connectors": {
			"git": {
				"allowed_remotes": ["https://github.com/org/repo.git"],
				"token": "env:BOLED_TEST_GIT_TOKEN"
			}
		}
	}`
	if err := os.WriteFile(polPath, []byte(payload), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadPolicyForStartup(polPath, false); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("expected 0600 permission error for 0644 connector policy, got %v", err)
	}

	if err := os.Chmod(polPath, 0o600); err != nil {
		t.Fatal(err)
	}
	pf, loaded, err := loadPolicyForStartup(polPath, false)
	if err != nil || !loaded {
		t.Fatalf("loadPolicyForStartup(0600) = (loaded=%v, err=%v), want (true, nil)", loaded, err)
	}
	t.Setenv("BOLED_TEST_GIT_TOKEN", "ghp_boled_test_secret")
	conns, err := pf.ResolveConnectors()
	if err != nil {
		t.Fatalf("ResolveConnectors failed: %v", err)
	}
	if conns == nil || conns.Git == nil || conns.Git.Token != "ghp_boled_test_secret" {
		t.Fatalf("unexpected resolved git connector: %+v", conns)
	}
}
