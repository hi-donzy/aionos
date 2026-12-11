package snapshot

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hi-donzy/aionos/internal/kernel"
)

// OverlayWorkspace manages a copy-on-write OverlayFS sandbox over a read-only host repo.
type OverlayWorkspace struct {
	SessionID  string
	RepoDir    string // Read-only lowerdir (host ground truth)
	SessionDir string // Holds upper/, work/, merged/
}

// Mount creates upper/work/merged directories and mounts RepoDir read-only beneath upper/.
func (w *OverlayWorkspace) Mount() (string, error) {
	for _, sub := range []string{"upper", "work", "merged"} {
		if err := os.MkdirAll(filepath.Join(w.SessionDir, sub), 0o755); err != nil {
			return "", fmt.Errorf("create overlay dir %s: %w", sub, err)
		}
	}
	opts := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s",
		w.RepoDir,
		filepath.Join(w.SessionDir, "upper"),
		filepath.Join(w.SessionDir, "work"),
	)
	merged := filepath.Join(w.SessionDir, "merged")
	cmd := exec.Command("mount", "-t", "overlay", "overlay", "-o", opts, merged)
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("mount overlayfs: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return merged, nil
}

// UnmountAndDiscard unmounts merged/ and deletes the ephemeral session directory without touching RepoDir.
func (w *OverlayWorkspace) UnmountAndDiscard() error {
	merged := filepath.Join(w.SessionDir, "merged")
	_ = exec.Command("umount", merged).Run()
	return os.RemoveAll(w.SessionDir)
}

// ComputeDirStateID returns a deterministic SHA-256 hash over all regular files in dir (excluding .git).
func ComputeDirStateID(dir string) (kernel.StateID, error) {
	var paths []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == dir {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		if relSlash == ".git" || strings.HasPrefix(relSlash, ".git/") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.IsDir() {
			paths = append(paths, rel)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Strings(paths)

	h := sha256.New()
	for _, rel := range paths {
		sum, err := fileSHA256(filepath.Join(dir, rel))
		if err != nil {
			return "", err
		}
		fmt.Fprintf(h, "%s:%s\n", filepath.ToSlash(rel), sum)
	}
	return kernel.StateID(hex.EncodeToString(h.Sum(nil))[:16]), nil
}

// ExtractCleanChanges scans upper/ and strips ignored temp/cache prefixes to build a deterministic file list.
func (w *OverlayWorkspace) ExtractCleanChanges(ignorePrefixes []string) ([]kernel.FileChange, error) {
	upperDir := filepath.Join(w.SessionDir, "upper")
	var changes []kernel.FileChange

	err := filepath.WalkDir(upperDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == upperDir {
			return nil
		}
		rel, err := filepath.Rel(upperDir, path)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		for _, prefix := range ignorePrefixes {
			p := strings.TrimPrefix(filepath.ToSlash(prefix), "/")
			if relSlash == p || strings.HasPrefix(relSlash, p+"/") {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
		}

		info, err := d.Info()
		if err != nil {
			return err
		}
		// OverlayFS marks deleted files as 0/0 char devices (ModeCharDevice).
		if info.Mode()&os.ModeCharDevice != 0 {
			changes = append(changes, kernel.FileChange{Path: relSlash, Operation: "delete"})
			return nil
		}
		if d.IsDir() {
			return nil
		}

		digest, err := fileSHA256(path)
		if err != nil {
			return err
		}
		op := "add"
		if _, statErr := os.Stat(filepath.Join(w.RepoDir, rel)); statErr == nil {
			op = "modify"
		}
		changes = append(changes, kernel.FileChange{
			Path:      relSlash,
			Operation: op,
			SHA256:    digest,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].Path < changes[j].Path })
	return changes, nil
}

// ReconstructClean builds a fresh clean directory from RepoDir and applies only the projected FileChanges.
func (w *OverlayWorkspace) ReconstructClean(files []kernel.FileChange) (string, func() error, error) {
	cleanDir, err := os.MkdirTemp("", "agentvm-clean-*")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() error { return os.RemoveAll(cleanDir) }

	if err := copyDirTree(w.RepoDir, cleanDir); err != nil {
		_ = cleanup()
		return "", nil, fmt.Errorf("copy base repo to clean dir: %w", err)
	}
	if err := w.applyChangesToDir(cleanDir, files); err != nil {
		_ = cleanup()
		return "", nil, fmt.Errorf("apply clean delta to clean dir: %w", err)
	}
	return cleanDir, cleanup, nil
}

// ApplyToRepo atomically applies verified FileChanges from upper/ onto RepoDir.
func (w *OverlayWorkspace) ApplyToRepo(files []kernel.FileChange) (kernel.StateID, error) {
	if err := w.applyChangesToDir(w.RepoDir, files); err != nil {
		return "", err
	}
	return ComputeDirStateID(w.RepoDir)
}

func (w *OverlayWorkspace) applyChangesToDir(targetRoot string, files []kernel.FileChange) error {
	upperDir := filepath.Join(w.SessionDir, "upper")
	for _, f := range files {
		cleanRel := filepath.Clean(filepath.FromSlash(f.Path))
		if strings.HasPrefix(cleanRel, "..") || filepath.IsAbs(cleanRel) {
			return fmt.Errorf("unsafe relative path in delta: %q", f.Path)
		}
		dst := filepath.Join(targetRoot, cleanRel)

		if f.Operation == "delete" {
			if err := os.RemoveAll(dst); err != nil {
				return fmt.Errorf("delete %s: %w", f.Path, err)
			}
			continue
		}

		src := filepath.Join(upperDir, cleanRel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		if err := copyFileAtomic(src, dst); err != nil {
			return fmt.Errorf("write %s: %w", f.Path, err)
		}
	}
	return nil
}

func copyDirTree(srcRoot, dstRoot string) error {
	return filepath.WalkDir(srcRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcRoot, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		dst := filepath.Join(dstRoot, rel)
		if d.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		return copyFileAtomic(path, dst)
	})
}

func copyFileAtomic(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	info, err := in.Stat()
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp(filepath.Dir(dst), ".agentvm-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(info.Mode().Perm()); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, dst)
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
