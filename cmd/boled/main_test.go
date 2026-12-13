package main

import (
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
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
