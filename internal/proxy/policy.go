package proxy

import (
	"encoding/json"
	"fmt"
	"os"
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
