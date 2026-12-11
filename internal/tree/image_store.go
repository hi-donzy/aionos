package tree

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

var ErrImageNotFound = errors.New("tree: sealed image not found")

// ImageRegistry persists content-addressed, read-only software template layers (Tree.Image).
// Examples: base dev-rootfs, Pi coding agent layer, Codex layer — built without user secrets
// and mounted read-only across concurrent Box instances.
type ImageRegistry struct {
	mu     sync.Mutex
	path   string
	images map[string]Image
}

// OpenImageRegistry loads or initializes a persistent ImageRegistry JSON file at path.
func OpenImageRegistry(path string) (*ImageRegistry, error) {
	reg := &ImageRegistry{
		path:   path,
		images: make(map[string]Image),
	}
	if path == "" {
		return reg, nil
	}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return reg, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read image registry %s: %w", path, err)
	}
	var list []Image
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("parse image registry %s: %w", path, err)
	}
	for _, img := range list {
		reg.images[img.Name] = img
	}
	return reg, nil
}

// SealFile hashes an existing read-only rootfs/squashfs file on disk, verifies it exists,
// and records it as an immutable Tree.Image entry.
func (r *ImageRegistry) SealFile(name, layerPath string, packages []string) (Image, error) {
	if name == "" {
		return Image{}, errors.New("image name required")
	}
	absPath, err := filepath.Abs(layerPath)
	if err != nil {
		return Image{}, err
	}
	sum, err := hashFileSHA256(absPath)
	if err != nil {
		return Image{}, fmt.Errorf("hash image %s: %w", absPath, err)
	}
	img := Image{
		Name:      name,
		LayerPath: absPath,
		SHA256:    sum,
		Packages:  append([]string(nil), packages...),
		SealedAt:  time.Now().UTC(),
	}

	r.mu.Lock()
	r.images[name] = img
	err = r.saveLocked()
	r.mu.Unlock()
	if err != nil {
		return Image{}, err
	}
	return img, nil
}

// Get returns a sealed Image by name.
func (r *ImageRegistry) Get(name string) (Image, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	img, ok := r.images[name]
	if !ok {
		return Image{}, fmt.Errorf("%w: %s", ErrImageNotFound, name)
	}
	return img, nil
}

// ResolvePath returns the verified file path for imageName, or empty string if unknown.
func (r *ImageRegistry) ResolvePath(name string) string {
	img, err := r.Get(name)
	if err != nil {
		return ""
	}
	return img.LayerPath
}

// List returns all sealed Images sorted by name.
func (r *ImageRegistry) List() []Image {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Image, 0, len(r.images))
	for _, img := range r.images {
		out = append(out, img)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (r *ImageRegistry) saveLocked() error {
	if r.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(r.path), 0o700); err != nil {
		return err
	}
	list := make([]Image, 0, len(r.images))
	for _, img := range r.images {
		list = append(list, img)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp := r.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, r.path)
}

func hashFileSHA256(path string) (string, error) {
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
