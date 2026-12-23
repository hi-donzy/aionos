package gate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const defaultGitHubAPIBaseURL = "https://api.github.com"

var (
	ErrGitHubRepoDenied   = errors.New("gate/github: repository not in allowed_repos")
	ErrGitHubTargetDenied = errors.New("gate/github: invalid target or operation")
)

// GitHubConfig holds host-side GitHub API settings and host-only credentials.
// Token supports ${ENV_VAR} expansion and NEVER enters any Box.
type GitHubConfig struct {
	APIBaseURL     string        `json:"api_base_url,omitempty"`  // default "https://api.github.com"
	AllowedRepos   []string      `json:"allowed_repos"`           // required non-empty "owner/repo" list
	Token          string        `json:"token,omitempty"`         // host-only PAT (never enters Box)
	DefaultTaint   int           `json:"default_taint,omitempty"` // default TaintExternal (2)
	Timeout        time.Duration `json:"-"`                       // default 15s
	TimeoutSeconds int           `json:"timeout_seconds,omitempty"`
	HTTPClient     *http.Client  `json:"-"` // Go test injection only
}

// GitHubCommentPayload is the structured JSON body for a GitHub issue/PR comment draft.
type GitHubCommentPayload struct {
	Repo string `json:"repo,omitempty"`
	Body string `json:"body"`
}

// GitHubStatusPayload is the structured JSON body for a GitHub commit status draft.
type GitHubStatusPayload struct {
	Repo        string `json:"repo,omitempty"`
	State       string `json:"state"`
	Context     string `json:"context,omitempty"`
	Description string `json:"description,omitempty"`
	TargetURL   string `json:"target_url,omitempty"`
}

// GitHubConnector implements Connector for zero-key host-vault GitHub Observe and Point-A Send.
type GitHubConnector struct {
	cfg            GitHubConfig
	baseURL        string
	taint          int
	timeout        time.Duration
	client         *http.Client
	allowedRepos   map[string]bool
	allowedTargets []string
	mu             sync.Mutex
	receipts       map[string]string
}

// ValidateGitHubConfig validates a GitHub connector configuration at the policy/API boundary.
func ValidateGitHubConfig(cfg GitHubConfig) error {
	if strings.TrimSpace(cfg.APIBaseURL) != "" {
		if _, err := parseStrictBaseURL(strings.TrimSpace(cfg.APIBaseURL)); err != nil {
			return fmt.Errorf("github api_base_url: %w", err)
		}
	}
	if len(cfg.AllowedRepos) == 0 {
		return errors.New("github allowed_repos must be non-empty")
	}
	for _, raw := range cfg.AllowedRepos {
		repo := strings.TrimSpace(raw)
		if _, _, ok := parseGitHubRepo(repo); !ok {
			return fmt.Errorf("github allowed_repos contains invalid repository %q", repo)
		}
	}
	if cfg.DefaultTaint < 0 {
		return errors.New("github default_taint must be >= 0")
	}
	if cfg.Timeout < 0 {
		return errors.New("github timeout must be >= 0")
	}
	if cfg.TimeoutSeconds < 0 {
		return errors.New("github timeout_seconds must be >= 0")
	}
	if hasControlChars(cfg.Token) {
		return errors.New("github token contains forbidden control characters")
	}
	return nil
}

// NewGitHubConnector creates a zero-key-in-Box GitHub connector with safe defaults.
func NewGitHubConnector(cfg GitHubConfig) *GitHubConnector {
	base := strings.TrimSpace(cfg.APIBaseURL)
	if base == "" {
		base = defaultGitHubAPIBaseURL
	}
	allowed := make(map[string]bool, len(cfg.AllowedRepos))
	targets := make([]string, 0, len(cfg.AllowedRepos))
	for _, raw := range cfg.AllowedRepos {
		repo := strings.TrimSpace(raw)
		owner, name, ok := parseGitHubRepo(repo)
		if !ok {
			continue
		}
		allowed[strings.ToLower(owner+"/"+name)] = true
		targets = append(targets, owner+"/"+name)
	}
	timeout := effectiveConnectorTimeout(cfg.Timeout, cfg.TimeoutSeconds)
	return &GitHubConnector{
		cfg:            cfg,
		baseURL:        base,
		taint:          effectiveConnectorTaint(cfg.DefaultTaint),
		timeout:        timeout,
		client:         httpClientFor(cfg.HTTPClient, timeout),
		allowedRepos:   allowed,
		allowedTargets: targets,
		receipts:       make(map[string]string),
	}
}

func (g *GitHubConnector) Name() string { return "github" }

// Summary returns a redacted read-only view of the GitHub connector configuration.
func (g *GitHubConnector) Summary() ConnectorSummary {
	return ConnectorSummary{
		Name:           g.Name(),
		AllowedTargets: append([]string(nil), g.allowedTargets...),
		HasCredentials: strings.TrimSpace(g.cfg.Token) != "",
		DefaultTaint:   g.taint,
		APIBaseURL:     g.baseURL,
	}
}

func (g *GitHubConnector) validatedBaseURL() (string, error) {
	if _, err := parseStrictBaseURL(g.baseURL); err != nil {
		return "", fmt.Errorf("github api_base_url: %w", err)
	}
	return g.baseURL, nil
}

func (g *GitHubConnector) repoAllowed(owner, repo string) bool {
	return g.allowedRepos[strings.ToLower(owner+"/"+repo)]
}

// ValidateDraft enforces connector-specific policy (operation, target, strict payload,
// payload/target consistency, and allowed_repos membership) before Point-A.
func (g *GitHubConnector) ValidateDraft(d Draft) error {
	op := strings.ToLower(strings.TrimSpace(d.Operation))
	target := strings.TrimSpace(d.Target)
	switch op {
	case "comment":
		owner, repo, _, ok := parseGitHubRepoIssueTarget(target)
		if !ok {
			return fmt.Errorf("%w: github comment target must be owner/repo#number", ErrGitHubTargetDenied)
		}
		if !g.repoAllowed(owner, repo) {
			return fmt.Errorf("%w: %s/%s", ErrGitHubRepoDenied, owner, repo)
		}
		var p GitHubCommentPayload
		if err := decodeStrictJSON(d.Payload, &p); err != nil {
			return fmt.Errorf("github comment: invalid payload: %w", err)
		}
		if strings.TrimSpace(p.Body) == "" {
			return errors.New("github comment: body is required")
		}
		repoName := owner + "/" + repo
		if p.Repo != "" && !strings.EqualFold(p.Repo, repoName) {
			return fmt.Errorf("%w: github target %q != payload repo %q", ErrTargetMismatch, repoName, p.Repo)
		}
		return nil
	case "status":
		owner, repo, _, ok := parseGitHubStatusTarget(target)
		if !ok {
			return fmt.Errorf("%w: github status target must be owner/repo@<40-or-64-hex-sha>", ErrGitHubTargetDenied)
		}
		if !g.repoAllowed(owner, repo) {
			return fmt.Errorf("%w: %s/%s", ErrGitHubRepoDenied, owner, repo)
		}
		var p GitHubStatusPayload
		if err := decodeStrictJSON(d.Payload, &p); err != nil {
			return fmt.Errorf("github status: invalid payload: %w", err)
		}
		repoName := owner + "/" + repo
		if p.Repo != "" && !strings.EqualFold(p.Repo, repoName) {
			return fmt.Errorf("%w: github target %q != payload repo %q", ErrTargetMismatch, repoName, p.Repo)
		}
		switch p.State {
		case "success", "failure", "pending", "error":
		default:
			return fmt.Errorf("%w: invalid github status state %q", ErrGitHubTargetDenied, p.State)
		}
		if targetURL := strings.TrimSpace(p.TargetURL); targetURL != "" {
			if _, err := parseStrictTargetURL(targetURL); err != nil {
				return fmt.Errorf("%w: github status target_url: %v", ErrGitHubTargetDenied, err)
			}
		}
		return nil
	default:
		return fmt.Errorf("%w: unsupported github operation %q", ErrGitHubTargetDenied, op)
	}
}

// Observe reads a PR diff, PR metadata, or issue metadata through the host-held GitHub API.
func (g *GitHubConnector) Observe(target string) ([]byte, string, int, error) {
	target = strings.TrimSpace(target)
	var kind string
	var accept string
	var repoPart string
	switch {
	case strings.HasPrefix(target, "pr-diff:"):
		kind = "pr-diff"
		repoPart = strings.TrimPrefix(target, "pr-diff:")
		accept = "application/vnd.github.v3.diff"
	case strings.HasPrefix(target, "pr:"):
		kind = "pr"
		repoPart = strings.TrimPrefix(target, "pr:")
		accept = "application/vnd.github+json"
	case strings.HasPrefix(target, "issue:"):
		kind = "issue"
		repoPart = strings.TrimPrefix(target, "issue:")
		accept = "application/vnd.github+json"
	default:
		return nil, "", g.taint, fmt.Errorf("%w: target must be pr-diff:, pr:, or issue:", ErrGitHubTargetDenied)
	}
	owner, repo, number, ok := parseGitHubRepoIssueTarget(repoPart)
	if !ok {
		return nil, "", g.taint, fmt.Errorf("%w: malformed %s target", ErrGitHubTargetDenied, kind)
	}
	if !g.repoAllowed(owner, repo) {
		return nil, "", g.taint, fmt.Errorf("%w: %s/%s", ErrGitHubRepoDenied, owner, repo)
	}
	base, err := g.validatedBaseURL()
	if err != nil {
		return nil, "", g.taint, err
	}
	var apiPath string
	if kind == "issue" {
		apiPath = fmt.Sprintf("/repos/%s/%s/issues/%d", owner, repo, number)
	} else {
		apiPath = fmt.Sprintf("/repos/%s/%s/pulls/%d", owner, repo, number)
	}
	reqURL := strings.TrimRight(base, "/") + apiPath

	ctx, cancel := context.WithTimeout(context.Background(), g.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, "", g.taint, fmt.Errorf("%w: invalid request URL", ErrUnsafeTargetURL)
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "aionos-gate")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if g.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+g.cfg.Token)
	}
	resp, err := g.client.Do(req)
	if err != nil {
		return nil, "", g.taint, fmt.Errorf("github observe: %w", sanitizedTransportErr(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", g.taint, fmt.Errorf("github observe: HTTP %d from %s", resp.StatusCode, reqURL)
	}
	data, err := readBoundedBody(resp.Body, maxConnectorResponseBytes)
	if err != nil {
		return nil, "", g.taint, fmt.Errorf("github observe: %w", err)
	}
	sum := sha256.Sum256(data)
	return data, hex.EncodeToString(sum[:]), g.taint, nil
}

// Send performs a Point-A GitHub comment or commit status write using host-only credentials.
func (g *GitHubConnector) Send(d Draft) (string, error) {
	op := strings.ToLower(strings.TrimSpace(d.Operation))
	target := strings.TrimSpace(d.Target)
	base, err := g.validatedBaseURL()
	if err != nil {
		return "", err
	}
	if err := g.ValidateDraft(d); err != nil {
		return "", err
	}
	switch op {
	case "comment":
		return g.sendComment(d, target, base)
	case "status":
		return g.sendStatus(d, target, base)
	default:
		return "", fmt.Errorf("%w: unsupported github operation %q", ErrGitHubTargetDenied, op)
	}
}

func (g *GitHubConnector) sendComment(d Draft, target, base string) (string, error) {
	owner, repo, number, ok := parseGitHubRepoIssueTarget(target)
	if !ok {
		return "", fmt.Errorf("%w: github comment target must be owner/repo#number", ErrGitHubTargetDenied)
	}
	if !g.repoAllowed(owner, repo) {
		return "", fmt.Errorf("%w: %s/%s", ErrGitHubRepoDenied, owner, repo)
	}
	var p GitHubCommentPayload
	if err := decodeStrictJSON(d.Payload, &p); err != nil {
		return "", fmt.Errorf("github comment: invalid payload: %w", err)
	}
	if strings.TrimSpace(p.Body) == "" {
		return "", errors.New("github comment: body is required")
	}
	repoName := owner + "/" + repo
	if p.Repo != "" && !strings.EqualFold(p.Repo, repoName) {
		return "", fmt.Errorf("%w: github target %q != payload repo %q", ErrTargetMismatch, repoName, p.Repo)
	}
	reqBody, err := json.Marshal(map[string]string{"body": p.Body})
	if err != nil {
		return "", err
	}
	reqURL := strings.TrimRight(base, "/") + fmt.Sprintf("/repos/%s/%s/issues/%d/comments", owner, repo, number)
	status, respBody, err := g.postJSON(reqURL, reqBody)
	if err != nil {
		return "", err
	}
	rcpt := fmt.Sprintf("github:comment:%s#%d:http=%d", repoName, number, status)
	if id := extractGitHubID(respBody); id != "" {
		rcpt += ":id=" + id
	}
	g.storeReceipt(d.ID, rcpt)
	return rcpt, nil
}

func (g *GitHubConnector) sendStatus(d Draft, target, base string) (string, error) {
	owner, repo, sha, ok := parseGitHubStatusTarget(target)
	if !ok {
		return "", fmt.Errorf("%w: github status target must be owner/repo@<40-or-64-hex-sha>", ErrGitHubTargetDenied)
	}
	if !g.repoAllowed(owner, repo) {
		return "", fmt.Errorf("%w: %s/%s", ErrGitHubRepoDenied, owner, repo)
	}
	var p GitHubStatusPayload
	if err := decodeStrictJSON(d.Payload, &p); err != nil {
		return "", fmt.Errorf("github status: invalid payload: %w", err)
	}
	repoName := owner + "/" + repo
	if p.Repo != "" && !strings.EqualFold(p.Repo, repoName) {
		return "", fmt.Errorf("%w: github target %q != payload repo %q", ErrTargetMismatch, repoName, p.Repo)
	}
	switch p.State {
	case "success", "failure", "pending", "error":
	default:
		return "", fmt.Errorf("%w: invalid github status state %q", ErrGitHubTargetDenied, p.State)
	}
	targetURL := strings.TrimSpace(p.TargetURL)
	if targetURL != "" {
		if _, err := parseStrictTargetURL(targetURL); err != nil {
			return "", fmt.Errorf("%w: github status target_url: %v", ErrGitHubTargetDenied, err)
		}
	}
	payload := map[string]string{"state": p.State}
	if p.Context != "" {
		payload["context"] = p.Context
	}
	if p.Description != "" {
		payload["description"] = p.Description
	}
	if targetURL != "" {
		payload["target_url"] = targetURL
	}
	reqBody, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	reqURL := strings.TrimRight(base, "/") + fmt.Sprintf("/repos/%s/%s/statuses/%s", owner, repo, sha)
	status, respBody, err := g.postJSON(reqURL, reqBody)
	if err != nil {
		return "", err
	}
	rcpt := fmt.Sprintf("github:status:%s@%s:http=%d", repoName, sha, status)
	if id := extractGitHubID(respBody); id != "" {
		rcpt += ":id=" + id
	}
	g.storeReceipt(d.ID, rcpt)
	return rcpt, nil
}

func (g *GitHubConnector) postJSON(reqURL string, body []byte) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), g.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(body))
	if err != nil {
		return 0, nil, fmt.Errorf("%w: invalid request URL", ErrUnsafeTargetURL)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "aionos-gate")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if g.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+g.cfg.Token)
	}
	resp, err := g.client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("github send: %w", sanitizedTransportErr(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxConnectorResponseBytes))
		return resp.StatusCode, nil, fmt.Errorf("github send: HTTP %d from %s", resp.StatusCode, reqURL)
	}
	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxConnectorResponseBytes))
	if readErr != nil {
		// A 2xx status proves the external Point-A write already occurred. The response
		// body is optional (used only to extract an id), so never turn a body read error
		// into a failed send that would lock the action UNKNOWN.
		return resp.StatusCode, nil, nil
	}
	return resp.StatusCode, respBody, nil
}

func (g *GitHubConnector) storeReceipt(actionID, receipt string) {
	g.mu.Lock()
	g.receipts[actionID] = receipt
	g.mu.Unlock()
}

// QueryReceipt returns the stored Point-A receipt for actionID, or UNKNOWN.
func (g *GitHubConnector) QueryReceipt(actionID string) (string, string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if rcpt, ok := g.receipts[actionID]; ok {
		return "ACKED", rcpt, nil
	}
	return "UNKNOWN", "", nil
}

// Preview renders a redacted human summary for the Sovereign Ring Brief.
func (g *GitHubConnector) Preview(d Draft) string {
	op := strings.ToLower(strings.TrimSpace(d.Operation))
	target := strings.TrimSpace(d.Target)
	switch op {
	case "comment":
		var p GitHubCommentPayload
		if err := json.Unmarshal(d.Payload, &p); err != nil {
			return fmt.Sprintf("GitHub comment on %s (raw sha256=%s)", target, shortHex(d.PayloadSHA256))
		}
		return fmt.Sprintf("GitHub comment on %s: %s", target, p.Body)
	case "status":
		var p GitHubStatusPayload
		if err := json.Unmarshal(d.Payload, &p); err != nil {
			return fmt.Sprintf("GitHub status on %s (raw sha256=%s)", target, shortHex(d.PayloadSHA256))
		}
		if owner, repo, sha, ok := parseGitHubStatusTarget(target); ok {
			return fmt.Sprintf("GitHub status on %s/%s@%s: state=%s context=%s", owner, repo, shortHex(sha), p.State, p.Context)
		}
		return fmt.Sprintf("GitHub status on %s: state=%s context=%s", target, p.State, p.Context)
	default:
		return fmt.Sprintf("GitHub %s on %s (sha256=%s)", op, target, shortHex(d.PayloadSHA256))
	}
}

func extractGitHubID(body []byte) string {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return ""
	}
	var parsed struct {
		ID json.RawMessage `json:"id"`
	}
	if err := json.Unmarshal(trimmed, &parsed); err != nil {
		return ""
	}
	raw := strings.TrimSpace(string(parsed.ID))
	if raw == "" || raw == "null" {
		return ""
	}
	if strings.HasPrefix(raw, `"`) {
		var s string
		if json.Unmarshal(parsed.ID, &s) != nil || len(s) > 64 || hasControlChars(s) {
			return ""
		}
		return s
	}
	if len(raw) > 20 {
		return ""
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return ""
		}
	}
	return raw
}

func parseGitHubRepo(raw string) (owner, repo string, ok bool) {
	if raw == "" || strings.Count(raw, "/") != 1 {
		return "", "", false
	}
	owner, repo, _ = strings.Cut(raw, "/")
	if !validGitHubRepoSegment(owner) || !validGitHubRepoSegment(repo) {
		return "", "", false
	}
	return owner, repo, true
}

func validGitHubRepoSegment(seg string) bool {
	if seg == "" || seg == "." || seg == ".." {
		return false
	}
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func parseGitHubRepoIssueTarget(target string) (owner, repo string, number int64, ok bool) {
	repoPart, numPart, found := strings.Cut(target, "#")
	if !found {
		return "", "", 0, false
	}
	owner, repo, ok = parseGitHubRepo(repoPart)
	if !ok {
		return "", "", 0, false
	}
	n, ok := parsePositiveDecimal(numPart)
	if !ok {
		return "", "", 0, false
	}
	return owner, repo, n, true
}

func parseGitHubStatusTarget(target string) (owner, repo, sha string, ok bool) {
	repoPart, sha, found := strings.Cut(target, "@")
	if !found {
		return "", "", "", false
	}
	owner, repo, ok = parseGitHubRepo(repoPart)
	if !ok {
		return "", "", "", false
	}
	if !isGitHubCommitSHA(sha) {
		return "", "", "", false
	}
	return owner, repo, sha, true
}

func parsePositiveDecimal(s string) (int64, bool) {
	if s == "" {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}

func isGitHubCommitSHA(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			continue
		}
		return false
	}
	return true
}
