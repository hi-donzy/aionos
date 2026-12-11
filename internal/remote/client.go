package remote

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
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

// Client speaks to a local or remote agentvmd HTTP server (works identically on Windows, macOS, Linux).
type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

// NewClient constructs a remote boled client (e.g. "http://127.0.0.1:49983").
// Automatically picks up AGENTVM_TOKEN from environment if Token is not set explicitly.
func NewClient(baseURL string) *Client {
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Token:   strings.TrimSpace(os.Getenv("AGENTVM_TOKEN")),
		HTTP:    &http.Client{Timeout: 180 * time.Second},
	}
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

// DoJSON sends a JSON HTTP request to agentvmd and returns the raw JSON response body.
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
		req.Header.Set("X-API-Key", "agentvm-cli")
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
		return nil, fmt.Errorf("agentvmd %s %s -> HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return data, nil
}

// UploadDir archives localDir as tar.gz (skipping .git/node_modules/bin) and uploads it to agentvmd.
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
