package proxy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// PolicyFile is the host-side zero-trust egress, secret, and taint-disclosure policy.
// Real values support ${ENV_VAR} expansion so raw keys do not need to be stored in plaintext JSON.
type PolicyFile struct {
	AllowHosts        []string           `json:"allowHosts"`
	InferenceHosts    []string           `json:"inferenceHosts"`
	TaintedPaths      []string           `json:"taintedPaths,omitempty"`      // Workspace files/prefixes that taint a sandbox
	TaintAllowedHosts []string           `json:"taintAllowedHosts,omitempty"` // Only these hosts may receive traffic from a tainted sandbox
	Secrets           []PolicySecretItem `json:"secrets"`
}

// PolicySecretItem defines one phantom placeholder -> real secret mapping scoped to specific hosts.
type PolicySecretItem struct {
	Header       string   `json:"header"`
	Placeholder  string   `json:"placeholder"`
	RealValue    string   `json:"realValue"`
	AllowedHosts []string `json:"allowedHosts"`
}

// LoadPolicyFile reads and expands a host policy JSON file.
func LoadPolicyFile(path string) (PolicyFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return PolicyFile{}, err
	}
	var pf PolicyFile
	if err := json.Unmarshal(data, &pf); err != nil {
		return PolicyFile{}, fmt.Errorf("parse policy file %s: %w", path, err)
	}
	return pf, nil
}

// ToRules converts PolicyFile secret entries into runtime SecretRules with ${ENV} expansion.
func (p PolicyFile) ToRules() []SecretRule {
	rules := make([]SecretRule, 0, len(p.Secrets))
	for _, s := range p.Secrets {
		realVal := os.ExpandEnv(s.RealValue)
		if strings.TrimSpace(s.Header) == "" || strings.TrimSpace(s.Placeholder) == "" || realVal == "" {
			continue
		}
		allowed := make(map[string]bool, len(s.AllowedHosts))
		for _, h := range s.AllowedHosts {
			if hn := strings.ToLower(strings.TrimSpace(h)); hn != "" {
				allowed[hn] = true
			}
		}
		if len(allowed) == 0 {
			continue
		}
		rules = append(rules, SecretRule{
			HeaderName:   s.Header,
			Placeholder:  s.Placeholder,
			RealValue:    realVal,
			AllowedHosts: allowed,
		})
	}
	return rules
}

// MatchWorkspaceTaintedPaths checks whether workspaceRoot contains any configured TaintedPaths.
// Paths are matched canonically relative to workspaceRoot with symlinks resolved fail-closed:
// any symlink escaping workspaceRoot or unreadable/broken target returns an error.
func (p PolicyFile) MatchWorkspaceTaintedPaths(workspaceRoot string) ([]string, error) {
	if len(p.TaintedPaths) == 0 {
		return nil, nil
	}
	root := strings.TrimSpace(workspaceRoot)
	if root == "" {
		return nil, fmt.Errorf("workspace root is empty while %d tainted paths are configured", len(p.TaintedPaths))
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve workspace root %q: %w", workspaceRoot, err)
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, fmt.Errorf("canonicalize workspace root %q: %w", workspaceRoot, err)
	}

	var matched []string
	for _, raw := range p.TaintedPaths {
		tp := strings.TrimSpace(raw)
		if tp == "" {
			continue
		}
		if filepath.IsAbs(tp) {
			rel, err := filepath.Rel(realRoot, filepath.Clean(tp))
			if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return nil, fmt.Errorf("configured tainted path %q escapes workspace root", raw)
			}
			tp = rel
		}
		joined := filepath.Clean(filepath.Join(realRoot, tp))
		rel, err := filepath.Rel(realRoot, joined)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return nil, fmt.Errorf("configured tainted path %q escapes workspace root", raw)
		}
		if _, err := os.Lstat(joined); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("stat tainted path %q: %w", raw, err)
		}
		resolved, err := filepath.EvalSymlinks(joined)
		if err != nil {
			return nil, fmt.Errorf("resolve tainted path %q: %w", raw, err)
		}
		relResolved, err := filepath.Rel(realRoot, resolved)
		if err != nil || relResolved == ".." || strings.HasPrefix(relResolved, ".."+string(filepath.Separator)) {
			return nil, fmt.Errorf("tainted path %q symlink escapes workspace root", raw)
		}
		matched = append(matched, filepath.ToSlash(relResolved))
	}
	return matched, nil
}
