package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/hi-donzy/aionos/internal/gate"
)

// PolicyFile is the host-side zero-trust egress, secret, and taint-disclosure policy.
// Real values support ${ENV_VAR} expansion so raw keys do not need to be stored in plaintext JSON.
type PolicyFile struct {
	AllowHosts        []string           `json:"allowHosts"`
	InferenceHosts    []string           `json:"inferenceHosts"`
	TaintedPaths      []string           `json:"taintedPaths,omitempty"`      // Workspace files/prefixes that taint a sandbox
	TaintAllowedHosts []string           `json:"taintAllowedHosts,omitempty"` // Only these hosts may receive traffic from a tainted sandbox
	Secrets           []PolicySecretItem `json:"secrets"`
	Connectors        *PolicyConnectors  `json:"connectors,omitempty"`
}

// PolicyConnectors defines declarative host-vault connector configurations loaded from policy.json.
type PolicyConnectors struct {
	Git     *PolicyGitConnector     `json:"git,omitempty"`
	SSH     *PolicySSHConnector     `json:"ssh,omitempty"`
	Email   *PolicyEmailConnector   `json:"email,omitempty"`
	GitHub  *PolicyGitHubConnector  `json:"github,omitempty"`
	Webhook *PolicyWebhookConnector `json:"webhook,omitempty"`
}

// PolicyGitHubConnector defines declarative host-side GitHub credentials and allowlists.
type PolicyGitHubConnector struct {
	APIBaseURL     string   `json:"api_base_url,omitempty"`
	AllowedRepos   []string `json:"allowed_repos"`
	Token          string   `json:"token,omitempty"`
	DefaultTaint   int      `json:"default_taint,omitempty"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty"`
}

// PolicyWebhookConnector defines declarative host-side webhook credentials and allowlists.
type PolicyWebhookConnector struct {
	AllowedURLPrefixes []string `json:"allowed_url_prefixes"`
	AllowedMethods     []string `json:"allowed_methods,omitempty"`
	Secret             string   `json:"secret,omitempty"`
	AuthHeader         string   `json:"auth_header,omitempty"`
	AuthToken          string   `json:"auth_token,omitempty"`
	DefaultTaint       int      `json:"default_taint,omitempty"`
	TimeoutSeconds     int      `json:"timeout_seconds,omitempty"`
}

// PolicyGitConnector defines declarative host-side Git credentials and allowlists.
type PolicyGitConnector struct {
	AllowedRemotes  []string `json:"allowed_remotes"`
	AllowedBranches []string `json:"allowed_branches,omitempty"`
	Token           string   `json:"token,omitempty"`
	SSHIdentityFile string   `json:"ssh_identity_file,omitempty"`
	AuthorName      string   `json:"author_name,omitempty"`
	AuthorEmail     string   `json:"author_email,omitempty"`
	PublicRepo      bool     `json:"public_repo,omitempty"`
	DefaultTaint    int      `json:"default_taint,omitempty"`
}

// PolicySSHConnector defines declarative host-side SSH credentials and allowlists.
type PolicySSHConnector struct {
	IdentityFile     string   `json:"identity_file,omitempty"`
	DefaultUser      string   `json:"default_user,omitempty"`
	AllowedHosts     []string `json:"allowed_hosts"`
	ReadOnlyPrefixes []string `json:"read_only_prefixes,omitempty"`
	TimeoutSeconds   int      `json:"timeout_seconds,omitempty"`
}

// PolicyEmailConnector defines declarative host-side SMTP credentials and allowlists.
type PolicyEmailConnector struct {
	SMTPHost          string   `json:"smtp_host"`
	SMTPPort          int      `json:"smtp_port"`
	Username          string   `json:"username"`
	Password          string   `json:"password"`
	From              string   `json:"from"`
	UseTLS            bool     `json:"use_tls"`
	AllowedRecipients []string `json:"allowed_recipients"`
	MailboxDir        string   `json:"mailbox_dir,omitempty"`
	SensitiveKeywords []string `json:"sensitive_keywords,omitempty"`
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

// ResolveEnvValue resolves ${ENV_VAR} and env:ENV_VAR references in an optional string.
// Returns "", nil when raw is empty/whitespace; fails closed on unresolved references without echoing secrets.
func ResolveEnvValue(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", nil
	}
	return resolveSecretValue(raw)
}

// ResolveConnectors validates and resolves all declarative connector configs into a deep copy,
// failing closed on missing required fields, invalid bounds, or unresolved env references.
func (p PolicyFile) ResolveConnectors() (*PolicyConnectors, error) {
	if p.Connectors == nil {
		return nil, nil
	}
	out := &PolicyConnectors{}
	if p.Connectors.Git != nil {
		g := p.Connectors.Git
		remotes := trimNonEmptyStrings(g.AllowedRemotes)
		if len(remotes) == 0 {
			return nil, fmt.Errorf("policy connectors.git: allowed_remotes must be non-empty")
		}
		if g.DefaultTaint < 0 {
			return nil, fmt.Errorf("policy connectors.git: default_taint must be >= 0")
		}
		token, err := ResolveEnvValue(g.Token)
		if err != nil {
			return nil, fmt.Errorf("policy connectors.git.token: %w", err)
		}
		sshID, err := ResolveEnvValue(g.SSHIdentityFile)
		if err != nil {
			return nil, fmt.Errorf("policy connectors.git.ssh_identity_file: %w", err)
		}
		out.Git = &PolicyGitConnector{
			AllowedRemotes:  remotes,
			AllowedBranches: trimNonEmptyStrings(g.AllowedBranches),
			Token:           token,
			SSHIdentityFile: sshID,
			AuthorName:      strings.TrimSpace(g.AuthorName),
			AuthorEmail:     strings.TrimSpace(g.AuthorEmail),
			PublicRepo:      g.PublicRepo,
			DefaultTaint:    g.DefaultTaint,
		}
	}
	if p.Connectors.SSH != nil {
		s := p.Connectors.SSH
		hosts := trimNonEmptyStrings(s.AllowedHosts)
		if len(hosts) == 0 {
			return nil, fmt.Errorf("policy connectors.ssh: allowed_hosts must be non-empty")
		}
		if s.TimeoutSeconds < 0 {
			return nil, fmt.Errorf("policy connectors.ssh: timeout_seconds must be >= 0")
		}
		idFile, err := ResolveEnvValue(s.IdentityFile)
		if err != nil {
			return nil, fmt.Errorf("policy connectors.ssh.identity_file: %w", err)
		}
		out.SSH = &PolicySSHConnector{
			IdentityFile:     idFile,
			DefaultUser:      strings.TrimSpace(s.DefaultUser),
			AllowedHosts:     hosts,
			ReadOnlyPrefixes: trimNonEmptyStrings(s.ReadOnlyPrefixes),
			TimeoutSeconds:   s.TimeoutSeconds,
		}
	}
	if p.Connectors.Email != nil {
		e := p.Connectors.Email
		smtpHost := strings.TrimSpace(e.SMTPHost)
		if smtpHost == "" {
			return nil, fmt.Errorf("policy connectors.email: smtp_host is required")
		}
		if e.SMTPPort <= 0 || e.SMTPPort > 65535 {
			return nil, fmt.Errorf("policy connectors.email: smtp_port must be in 1..65535")
		}
		from := strings.TrimSpace(e.From)
		if from == "" {
			return nil, fmt.Errorf("policy connectors.email: from is required")
		}
		recipients := trimNonEmptyStrings(e.AllowedRecipients)
		if len(recipients) == 0 {
			return nil, fmt.Errorf("policy connectors.email: allowed_recipients must be non-empty")
		}
		password, err := ResolveEnvValue(e.Password)
		if err != nil {
			return nil, fmt.Errorf("policy connectors.email.password: %w", err)
		}
		out.Email = &PolicyEmailConnector{
			SMTPHost:          smtpHost,
			SMTPPort:          e.SMTPPort,
			Username:          strings.TrimSpace(e.Username),
			Password:          password,
			From:              from,
			UseTLS:            e.UseTLS,
			AllowedRecipients: recipients,
			MailboxDir:        strings.TrimSpace(e.MailboxDir),
			SensitiveKeywords: trimNonEmptyStrings(e.SensitiveKeywords),
		}
	}
	if p.Connectors.GitHub != nil {
		g := p.Connectors.GitHub
		token, err := ResolveEnvValue(g.Token)
		if err != nil {
			return nil, fmt.Errorf("policy connectors.github.token: %w", err)
		}
		cfg := gate.GitHubConfig{
			APIBaseURL:     strings.TrimSpace(g.APIBaseURL),
			AllowedRepos:   trimNonEmptyStrings(g.AllowedRepos),
			Token:          token,
			DefaultTaint:   g.DefaultTaint,
			TimeoutSeconds: g.TimeoutSeconds,
		}
		if err := gate.ValidateGitHubConfig(cfg); err != nil {
			return nil, fmt.Errorf("policy connectors.github: %w", err)
		}
		out.GitHub = &PolicyGitHubConnector{
			APIBaseURL:     cfg.APIBaseURL,
			AllowedRepos:   cfg.AllowedRepos,
			Token:          cfg.Token,
			DefaultTaint:   cfg.DefaultTaint,
			TimeoutSeconds: cfg.TimeoutSeconds,
		}
	}
	if p.Connectors.Webhook != nil {
		w := p.Connectors.Webhook
		secret, err := ResolveEnvValue(w.Secret)
		if err != nil {
			return nil, fmt.Errorf("policy connectors.webhook.secret: %w", err)
		}
		authToken, err := ResolveEnvValue(w.AuthToken)
		if err != nil {
			return nil, fmt.Errorf("policy connectors.webhook.auth_token: %w", err)
		}
		cfg := gate.WebhookConfig{
			AllowedURLPrefixes: trimNonEmptyStrings(w.AllowedURLPrefixes),
			AllowedMethods:     trimNonEmptyStrings(w.AllowedMethods),
			Secret:             secret,
			AuthHeader:         strings.TrimSpace(w.AuthHeader),
			AuthToken:          authToken,
			DefaultTaint:       w.DefaultTaint,
			TimeoutSeconds:     w.TimeoutSeconds,
		}
		if err := gate.ValidateWebhookConfig(cfg); err != nil {
			return nil, fmt.Errorf("policy connectors.webhook: %w", err)
		}
		out.Webhook = &PolicyWebhookConnector{
			AllowedURLPrefixes: cfg.AllowedURLPrefixes,
			AllowedMethods:     cfg.AllowedMethods,
			Secret:             cfg.Secret,
			AuthHeader:         cfg.AuthHeader,
			AuthToken:          cfg.AuthToken,
			DefaultTaint:       cfg.DefaultTaint,
			TimeoutSeconds:     cfg.TimeoutSeconds,
		}
	}
	return out, nil
}

func trimNonEmptyStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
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
