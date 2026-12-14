package remote

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// newAutoTLSServer starts an HTTPS server backed by the exact ECDSA P-256
// self-signed CA certificate layout emitted by boled --tls-auto.
func newAutoTLSServer(t *testing.T, minVersion, maxVersion uint16) (*httptest.Server, string) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA P-256 key: %v", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		t.Fatalf("generate cert serial: %v", err)
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "AionOS Bole Local Authority",
			Organization: []string{"AionOS"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create self-signed cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal EC key: %v", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	certPath := filepath.Join(t.TempDir(), "tls.crt")
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatalf("write cert PEM: %v", err)
	}

	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("load X509 keypair: %v", err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	srv.TLS = &tls.Config{
		MinVersion:   minVersion,
		MaxVersion:   maxVersion,
		Certificates: []tls.Certificate{tlsCert},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	return srv, certPath
}

func TestClient_PinnedAutoTLSCertTrustedViaEnv(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	srv, certPath := newAutoTLSServer(t, tls.VersionTLS13, tls.VersionTLS13)
	t.Setenv("BOLE_CA_CERT", certPath)

	client := NewClient(srv.URL)
	body, err := client.DoJSON(context.Background(), http.MethodGet, "/v2/architecture", nil)
	if err != nil {
		t.Fatalf("DoJSON over pinned TLS 1.3 failed: %v", err)
	}
	if strings.TrimSpace(string(body)) != `{"status":"ok"}` {
		t.Fatalf("unexpected response body: %q", string(body))
	}

	httpClient, err := NewHTTPClient("", 10*time.Second)
	if err != nil {
		t.Fatalf("NewHTTPClient failed: %v", err)
	}
	resp, err := httpClient.Get(srv.URL + "/v2/architecture")
	if err != nil {
		t.Fatalf("GET over pinned TLS 1.3 failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 connection, got %+v", resp.TLS)
	}
}

func TestClient_UntrustedSelfSignedServerFailsClosed(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	_, trustedCertPath := newAutoTLSServer(t, tls.VersionTLS13, tls.VersionTLS13)
	otherSrv, _ := newAutoTLSServer(t, tls.VersionTLS13, tls.VersionTLS13)

	t.Run("pinned_different_ca", func(t *testing.T) {
		t.Setenv("BOLE_CA_CERT", trustedCertPath)
		client := NewClient(otherSrv.URL)
		_, err := client.DoJSON(context.Background(), http.MethodGet, "/v2/architecture", nil)
		if err == nil {
			t.Fatal("expected x509 verification error against untrusted server, got nil")
		}
		var unknownAuth x509.UnknownAuthorityError
		if !errors.As(err, &unknownAuth) {
			t.Fatalf("expected x509.UnknownAuthorityError, got %T: %v", err, err)
		}
	})

	t.Run("no_ca_configured", func(t *testing.T) {
		t.Setenv("BOLE_CA_CERT", "")
		client := NewClient(otherSrv.URL)
		_, err := client.DoJSON(context.Background(), http.MethodGet, "/v2/architecture", nil)
		if err == nil {
			t.Fatal("expected x509 verification error without pinned CA, got nil")
		}
		var unknownAuth x509.UnknownAuthorityError
		if !errors.As(err, &unknownAuth) {
			t.Fatalf("expected x509.UnknownAuthorityError, got %T: %v", err, err)
		}
	})
}

func TestClient_ExplicitBOLECACertMissingOrInvalidFailsClosed(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	srv, _ := newAutoTLSServer(t, tls.VersionTLS13, tls.VersionTLS13)

	t.Run("missing_file", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "does-not-exist.crt")
		t.Setenv("BOLE_CA_CERT", missing)

		if _, err := NewHTTPClient("", 5*time.Second); err == nil {
			t.Fatal("NewHTTPClient succeeded for missing BOLE_CA_CERT; expected error")
		}
		client := NewClient(srv.URL)
		if _, err := client.DoJSON(context.Background(), http.MethodGet, "/v2/architecture", nil); err == nil {
			t.Fatal("DoJSON succeeded for missing BOLE_CA_CERT; expected fail-closed error")
		}
	})

	t.Run("invalid_pem", func(t *testing.T) {
		badPath := filepath.Join(t.TempDir(), "bad.crt")
		if err := os.WriteFile(badPath, []byte("not a pem certificate\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Setenv("BOLE_CA_CERT", badPath)

		if _, err := NewHTTPClient("", 5*time.Second); err == nil {
			t.Fatal("NewHTTPClient succeeded for invalid PEM BOLE_CA_CERT; expected error")
		}
		client := NewClient(srv.URL)
		if _, err := client.DoJSON(context.Background(), http.MethodGet, "/v2/architecture", nil); err == nil {
			t.Fatal("DoJSON succeeded for invalid PEM BOLE_CA_CERT; expected fail-closed error")
		}
		if err := client.WithCACert(badPath); err == nil {
			t.Fatal("WithCACert succeeded for invalid PEM; expected error")
		}
	})
}

func TestClient_DefaultHomeTLSCertBestEffort(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("BOLE_CA_CERT", "")

	srv, certPath := newAutoTLSServer(t, tls.VersionTLS13, tls.VersionTLS13)
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	defaultDir := filepath.Join(tmpHome, ".aionos")
	if err := os.MkdirAll(defaultDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(defaultDir, "tls.crt"), certPEM, 0o644); err != nil {
		t.Fatal(err)
	}

	client := NewClient(srv.URL)
	body, err := client.DoJSON(context.Background(), http.MethodGet, "/v2/architecture", nil)
	if err != nil {
		t.Fatalf("DoJSON via default ~/.aionos/tls.crt failed: %v", err)
	}
	if strings.TrimSpace(string(body)) != `{"status":"ok"}` {
		t.Fatalf("unexpected response body: %q", string(body))
	}
}

func TestClient_EnforcesTLS13MinVersion(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	srv, certPath := newAutoTLSServer(t, tls.VersionTLS12, tls.VersionTLS12)
	t.Setenv("BOLE_CA_CERT", certPath)

	client := NewClient(srv.URL)
	if _, err := client.DoJSON(context.Background(), http.MethodGet, "/v2/architecture", nil); err == nil {
		t.Fatal("expected TLS 1.2 server to be rejected by MinVersion TLS 1.3 client")
	}
}

func TestClient_ExplicitCAPinsExclusivePool(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("BOLE_CA_CERT", "")

	srv1, ca1Path := newAutoTLSServer(t, tls.VersionTLS13, tls.VersionTLS13)
	srv2, _ := newAutoTLSServer(t, tls.VersionTLS13, tls.VersionTLS13)

	// Verify explicit CA pool does not include system roots (only CA-1).
	httpClient, err := NewHTTPClient(ca1Path, 5*time.Second)
	if err != nil {
		t.Fatalf("NewHTTPClient(ca1Path): %v", err)
	}
	tr, ok := httpClient.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil || tr.TLSClientConfig.RootCAs == nil {
		t.Fatalf("expected *http.Transport with non-nil TLSClientConfig.RootCAs")
	}
	//nolint:staticcheck // SA1019: Subjects() checks that no system roots were merged into the exclusive pool.
	if subjects := tr.TLSClientConfig.RootCAs.Subjects(); len(subjects) != 1 {
		t.Fatalf("expected exclusive CA pool with 1 subject, got %d", len(subjects))
	}

	// Client pinned to CA-1 via WithCACert accepts srv1 and rejects srv2 (signed by CA-2).
	c1 := NewClient(srv1.URL)
	if err := c1.WithCACert(ca1Path); err != nil {
		t.Fatalf("WithCACert(ca1Path): %v", err)
	}
	if _, err := c1.DoJSON(context.Background(), http.MethodGet, "/v2/architecture", nil); err != nil {
		t.Fatalf("expected CA-1 server to succeed with CA-1 pin, got %v", err)
	}

	c2 := NewClient(srv2.URL)
	if err := c2.WithCACert(ca1Path); err != nil {
		t.Fatalf("WithCACert(ca1Path): %v", err)
	}
	_, err = c2.DoJSON(context.Background(), http.MethodGet, "/v2/architecture", nil)
	if err == nil {
		t.Fatal("expected CA-2 server to be rejected when client pins CA-1")
	}
	var unknownAuth x509.UnknownAuthorityError
	if !errors.As(err, &unknownAuth) {
		t.Fatalf("expected x509.UnknownAuthorityError, got %T: %v", err, err)
	}
}
