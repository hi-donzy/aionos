package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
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

// LoadPolicyFile strictly reads and validates a host policy JSON file.
// Unknown fields, null/empty payloads, and trailing JSON tokens fail closed.
func LoadPolicyFile(path string) (PolicyFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return PolicyFile{}, err
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return PolicyFile{}, fmt.Errorf("parse policy file %s: empty or null JSON object", path)
	}
	var pf PolicyFile
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&pf); err != nil {
		return PolicyFile{}, fmt.Errorf("parse policy file %s: %w", path, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return PolicyFile{}, fmt.Errorf("parse policy file %s: unexpected trailing JSON data", path)
	}
	return pf, nil
}

// ResolveRules converts PolicyFile secret entries into runtime SecretRules, failing closed
// on missing required fields, empty host allowlists, or unresolved ${ENV_VAR} / env:ENV_VAR references.
func (p PolicyFile) ResolveRules() ([]SecretRule, error) {
	rules := make([]SecretRule, 0, len(p.Secrets))
	for i, s := range p.Secrets {
		rule, err := resolveSecretItem(i, s)
		if err != nil {
			return nil, err
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

// ToRules converts PolicyFile secret entries into runtime SecretRules with strict env resolution,
// skipping incomplete or unresolved entries without injecting empty placeholders.
func (p PolicyFile) ToRules() []SecretRule {
	rules := make([]SecretRule, 0, len(p.Secrets))
	for i, s := range p.Secrets {
		rule, err := resolveSecretItem(i, s)
		if err != nil {
			continue
		}
		rules = append(rules, rule)
	}
	return rules
}

func resolveSecretItem(idx int, s PolicySecretItem) (SecretRule, error) {
	header := strings.TrimSpace(s.Header)
	placeholder := strings.TrimSpace(s.Placeholder)
	if header == "" {
		return SecretRule{}, fmt.Errorf("policy secret[%d]: header is required", idx)
	}
	if placeholder == "" {
		return SecretRule{}, fmt.Errorf("policy secret[%d] (%s): placeholder is required", idx, header)
	}
	allowed := make(map[string]bool, len(s.AllowedHosts))
	for _, h := range s.AllowedHosts {
		if hn := strings.ToLower(strings.TrimSpace(h)); hn != "" {
			allowed[hn] = true
		}
	}
	if len(allowed) == 0 {
		return SecretRule{}, fmt.Errorf("policy secret[%d] (%s): allowedHosts must be non-empty", idx, header)
	}
	realVal, err := resolveSecretValue(s.RealValue)
	if err != nil {
		return SecretRule{}, fmt.Errorf("policy secret[%d] (%s): %w", idx, header, err)
	}
	return SecretRule{
		HeaderName:   header,
		Placeholder:  placeholder,
		RealValue:    realVal,
		AllowedHosts: allowed,
	}, nil
}

func resolveSecretValue(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", fmt.Errorf("realValue is empty")
	}
	if strings.HasPrefix(raw, "env:") {
		varName := strings.TrimSpace(strings.TrimPrefix(raw, "env:"))
		if varName == "" {
			return "", fmt.Errorf("empty env: variable reference")
		}
		val, ok := os.LookupEnv(varName)
		if !ok || strings.TrimSpace(val) == "" {
			return "", fmt.Errorf("environment variable %q is unset or empty", varName)
		}
		return val, nil
	}

	var out strings.Builder
	out.Grow(len(raw))
	for i := 0; i < len(raw); {
		if raw[i] == '$' && i+1 < len(raw) && raw[i+1] == '{' {
			end := strings.IndexByte(raw[i+2:], '}')
			if end < 0 {
				return "", fmt.Errorf("unterminated ${...} environment reference")
			}
			varName := strings.TrimSpace(raw[i+2 : i+2+end])
			if varName == "" {
				return "", fmt.Errorf("empty ${} environment reference")
			}
			val, ok := os.LookupEnv(varName)
			if !ok || strings.TrimSpace(val) == "" {
				return "", fmt.Errorf("unresolved environment variable %q", varName)
			}
			out.WriteString(val)
			i += 2 + end + 1
			continue
		}
		out.WriteByte(raw[i])
		i++
	}
	resolved := out.String()
	if strings.TrimSpace(resolved) == "" {
		return "", fmt.Errorf("resolved realValue is empty")
	}
	return resolved, nil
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
