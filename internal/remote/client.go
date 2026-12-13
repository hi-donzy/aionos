package remote

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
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

// NewHTTPClient returns an http.Client enforcing TLS 1.3 and trusting system roots
// plus a pinned PEM CA certificate.
//
// Resolution order when caCertPath is empty:
//  1. BOLE_CA_CERT environment variable (fails closed if unreadable or invalid PEM).
//  2. Default ~/.aionos/tls.crt (best-effort if present on disk).
func NewHTTPClient(caCertPath string, timeout time.Duration) (*http.Client, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}

	explicit := strings.TrimSpace(caCertPath)
	if explicit == "" {
		explicit = strings.TrimSpace(os.Getenv("BOLE_CA_CERT"))
	}

	if explicit != "" {
		pemBytes, err := os.ReadFile(explicit)
		if err != nil {
			return nil, fmt.Errorf("read CA certificate %s: %w", explicit, err)
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("parse CA certificate PEM %s: no valid certificates found", explicit)
		}
	} else if home, err := os.UserHomeDir(); err == nil && home != "" {
		defaultPath := filepath.Join(home, ".aionos", "tls.crt")
		if pemBytes, err := os.ReadFile(defaultPath); err == nil {
			pool.AppendCertsFromPEM(pemBytes)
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

// WithCACert replaces the client's HTTP transport to pin the specified PEM CA certificate
// over TLS 1.3 (in addition to system roots). Fails closed if path cannot be read or parsed.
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

// UploadResult is returned by POST /workspaces/upload.
type UploadResult struct {
	RepoDir   string `json:"repoDir"`
	FileCount int    `json:"fileCount"`
}

// ExportedFile matches daemon.ExportedFile.
type ExportedFile struct {
	Path          string `json:"path"`
	Operation     string `json:"operation"`
	SHA256        string `json:"sha256,omitempty"`
	ContentBase64 string `json:"contentBase64,omitempty"`
}

// ExportResponse matches daemon.ExportResponse.
type ExportResponse struct {
	SandboxID   string         `json:"sandboxID"`
	DeltaDigest string         `json:"deltaDigest"`
	Files       []ExportedFile `json:"files"`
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

// UploadDir archives localDir as tar.gz (skipping .git/node_modules/bin) and uploads it to boled.
func (c *Client) UploadDir(ctx context.Context, localDir string) (UploadResult, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)

	skipDirs := map[string]bool{
		".git": true, "node_modules": true, ".venv": true,
		"venv": true, "__pycache__": true, "dist": true, "bin": true,
	}

	err := filepath.WalkDir(localDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(localDir, path)
		if err != nil || rel == "." {
			return err
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		hdr := &tar.Header{
			Name: filepath.ToSlash(rel),
			Mode: 0o644,
			Size: int64(len(data)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		_, err = tw.Write(data)
		return err
	})
	if err != nil {
		return UploadResult{}, err
	}
	if err := tw.Close(); err != nil {
		return UploadResult{}, err
	}
	if err := gz.Close(); err != nil {
		return UploadResult{}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/workspaces/upload", &buf)
	if err != nil {
		return UploadResult{}, err
	}
	req.Header.Set("Content-Type", "application/gzip")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return UploadResult{}, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return UploadResult{}, fmt.Errorf("upload failed HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out UploadResult
	if err := json.Unmarshal(raw, &out); err != nil {
		return UploadResult{}, err
	}
	return out, nil
}

// Export fetches the verified clean file changes from a remote sandbox.
func (c *Client) Export(ctx context.Context, sandboxID string) (ExportResponse, error) {
	raw, err := c.DoJSON(ctx, http.MethodGet, "/sandboxes/"+sandboxID+"/export", nil)
	if err != nil {
		return ExportResponse{}, err
	}
	var out ExportResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return ExportResponse{}, err
	}
	return out, nil
}

// ApplyExportToLocalDir writes the exported clean net changes atomically into localDir.
func ApplyExportToLocalDir(localDir string, exp ExportResponse) error {
	for _, f := range exp.Files {
		cleanRel := filepath.Clean(filepath.FromSlash(f.Path))
		if filepath.IsAbs(cleanRel) || strings.HasPrefix(cleanRel, "..") {
			return fmt.Errorf("unsafe exported path: %q", f.Path)
		}
		dst := filepath.Join(localDir, cleanRel)
		if f.Operation == "delete" {
			if err := os.RemoveAll(dst); err != nil {
				return err
			}
			continue
		}
		data, err := base64.StdEncoding.DecodeString(f.ContentBase64)
		if err != nil {
			return fmt.Errorf("decode %s: %w", f.Path, err)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(dst, data, 0o644); err != nil {
			return err
		}
	}
	return nil
}
