package main

import (
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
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
