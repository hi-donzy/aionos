package daemon

import (
	"archive/tar"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ExportedFile carries a single clean net mutation for pulling changes back to a remote workstation.
type ExportedFile struct {
	Path          string `json:"path"`
	Operation     string `json:"operation"` // "add" | "modify" | "delete"
	SHA256        string `json:"sha256,omitempty"`
	ContentBase64 string `json:"contentBase64,omitempty"`
}

// ExportResponse returns the exact clean file changes and digest for remote local application.
type ExportResponse struct {
	SandboxID   string         `json:"sandboxID"`
	DeltaDigest string         `json:"deltaDigest"`
	Files       []ExportedFile `json:"files"`
}

// UploadWorkspace safely extracts a tar.gz stream from a remote CLI (e.g. Windows) into a host directory.
func (m *Manager) UploadWorkspace(r io.Reader) (string, int, error) {
	dir := filepath.Join(os.TempDir(), "agentvmd-ws-"+randomHex(6))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", 0, err
	}

	gz, err := gzip.NewReader(r)
	if err != nil {
		_ = os.RemoveAll(dir)
		return "", 0, fmt.Errorf("invalid gzip stream: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	count := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			_ = os.RemoveAll(dir)
			return "", 0, fmt.Errorf("read tar entry: %w", err)
		}

		cleanName := filepath.Clean(filepath.FromSlash(hdr.Name))
		if cleanName == "." || cleanName == "" {
			continue
		}
		if filepath.IsAbs(cleanName) || strings.HasPrefix(cleanName, "..") {
			_ = os.RemoveAll(dir)
			return "", 0, fmt.Errorf("rejected unsafe tar path: %q", hdr.Name)
		}
		dst := filepath.Join(dir, cleanName)

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(dst, 0o755); err != nil {
				_ = os.RemoveAll(dir)
				return "", 0, err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				_ = os.RemoveAll(dir)
				return "", 0, err
			}
			f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(hdr.Mode)&0o755|0o600)
			if err != nil {
				_ = os.RemoveAll(dir)
				return "", 0, err
			}
			// Guard individual file size (50MB cap for remote workspace upload)
			if _, err := io.Copy(f, io.LimitReader(tr, 50<<20)); err != nil {
				f.Close()
				_ = os.RemoveAll(dir)
				return "", 0, err
			}
			f.Close()
			count++
		}
	}
	return dir, count, nil
}

// ExportCleanDelta packages the sandbox's projected clean file changes for remote pull-back.
func (m *Manager) ExportCleanDelta(id string) (ExportResponse, error) {
	m.mu.Lock()
	sess, ok := m.sessions[id]
	if !ok {
		m.mu.Unlock()
		return ExportResponse{}, ErrSandboxNotFound
	}
	delta := sess.lastDelta
	contract := sess.lastContract
	upperDir := filepath.Join(sess.workspace.SessionDir, "upper")
	m.mu.Unlock()

	if delta == nil || contract == nil {
		return ExportResponse{}, ErrNotVerified
	}
	if !contract.ReadyToApply() {
		return ExportResponse{}, fmt.Errorf("export blocked: sandbox has not passed clean-room verification with residual == 0")
	}

	out := make([]ExportedFile, 0, len(delta.Files))
	for _, f := range delta.Files {
		item := ExportedFile{
			Path:      f.Path,
			Operation: f.Operation,
			SHA256:    f.SHA256,
		}
		if f.Operation != "delete" {
			data, err := os.ReadFile(filepath.Join(upperDir, filepath.FromSlash(f.Path)))
			if err != nil {
				return ExportResponse{}, fmt.Errorf("read exported file %s: %w", f.Path, err)
			}
			item.ContentBase64 = base64.StdEncoding.EncodeToString(data)
		}
		out = append(out, item)
	}
	return ExportResponse{
		SandboxID:   id,
		DeltaDigest: delta.Digest,
		Files:       out,
	}, nil
}
