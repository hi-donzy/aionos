package remote

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Client speaks to a local or remote boled HTTP server (works identically on Windows, macOS, Linux).
type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

type errRoundTripper struct {
	err error
}

func (e errRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, e.err
}

// NewHTTPClient returns an http.Client enforcing TLS 1.3.
//
// When caCertPath or BOLE_CA_CERT is set, it constructs an exclusive root pool
// containing only the configured PEM CA certificate (failing closed if unreadable
// or invalid PEM). Otherwise it trusts system roots plus best-effort ~/.aionos/tls.crt.
func NewHTTPClient(caCertPath string, timeout time.Duration) (*http.Client, error) {
	explicit := strings.TrimSpace(caCertPath)
	if explicit == "" {
		explicit = strings.TrimSpace(os.Getenv("BOLE_CA_CERT"))
	}

	var pool *x509.CertPool
	if explicit != "" {
		pemBytes, err := os.ReadFile(explicit)
		if err != nil {
			return nil, fmt.Errorf("read CA certificate %s: %w", explicit, err)
		}
		pool = x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("parse CA certificate PEM %s: no valid certificates found", explicit)
		}
	} else {
		var err error
		pool, err = x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			defaultPath := filepath.Join(home, ".aionos", "tls.crt")
			if pemBytes, err := os.ReadFile(defaultPath); err == nil {
				pool.AppendCertsFromPEM(pemBytes)
			}
		}
	}

	var transport *http.Transport
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = dt.Clone()
	} else {
		transport = &http.Transport{}
	}
	transport.TLSClientConfig = &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    pool,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
	}, nil
}

// NewClient constructs a remote boled client (e.g. "https://127.0.0.1:49983").
// Automatically picks up BOLE_TOKEN and pinned TLS CA trust (BOLE_CA_CERT or ~/.aionos/tls.crt).
// If BOLE_CA_CERT is explicitly set to an unreadable or invalid file, requests fail closed.
func NewClient(baseURL string) *Client {
	const defaultTimeout = 180 * time.Second
	httpClient, err := NewHTTPClient("", defaultTimeout)
	if err != nil {
		httpClient = &http.Client{
			Timeout:   defaultTimeout,
			Transport: errRoundTripper{err: err},
		}
	}
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Token:   strings.TrimSpace(os.Getenv("BOLE_TOKEN")),
		HTTP:    httpClient,
	}
}

// WithCACert replaces the client's HTTP transport to exclusively pin the specified
// PEM CA certificate over TLS 1.3. Fails closed if path cannot be read or parsed.
func (c *Client) WithCACert(path string) error {
	timeout := 180 * time.Second
	if c.HTTP != nil && c.HTTP.Timeout > 0 {
		timeout = c.HTTP.Timeout
	}
	httpClient, err := NewHTTPClient(path, timeout)
	if err != nil {
		return err
	}
	c.HTTP = httpClient
	return nil
}

// DoJSON sends a JSON HTTP request to boled and returns the raw JSON response body.
func (c *Client) DoJSON(ctx context.Context, method, path string, body any) ([]byte, error) {
	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bodyReader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	} else {
		req.Header.Set("X-API-Key", "bole-cli")
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("boled %s %s -> HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return data, nil
}
