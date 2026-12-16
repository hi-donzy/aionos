package gate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var (
	ErrGitRemoteDenied    = errors.New("gate/git: remote URL not allowlisted")
	ErrGitBranchDenied    = errors.New("gate/git: target branch not allowlisted or invalid")
	ErrGitForcePushDenied = errors.New("gate/git: force push is forbidden across Point-A")
	ErrGitReadOnlyDenied  = errors.New("gate/git: observe operation is not an allowlisted read-only git command")
	ErrGitArgInjection    = errors.New("gate/git: unsafe option or refspec argument rejected")
)

// GitConfig holds host-side Git credentials and allowlists inside Gate Vault (Zone 2).
// Real HTTPS tokens and SSH private keys NEVER enter Box.
type GitConfig struct {
	AllowedRemotes  []string `json:"allowed_remotes"`           // Allowed remote URL prefixes or local bare repo paths
	AllowedBranches []string `json:"allowed_branches,omitempty"` // Optional allowlist of target branch names
	Token           string   `json:"token,omitempty"`           // Optional HTTPS Bearer/PAT token (host-only)
	SSHIdentityFile string   `json:"ssh_identity_file,omitempty"`
	AuthorName      string   `json:"author_name,omitempty"`
	AuthorEmail     string   `json:"author_email,omitempty"`
	PublicRepo      bool     `json:"public_repo,omitempty"` // Explicit opt-in for public open-source repos (TaintPublic=0)
	DefaultTaint    int      `json:"default_taint,omitempty"`
}

// GitPayload is the symbolic payload staged as a Draft prior to Point-A.
type GitPayload struct {
	RepoDir       string `json:"repo_dir"`
	Remote        string `json:"remote"`
	Branch        string `json:"branch"`
	CommitMessage string `json:"commit_message,omitempty"`
	Force         bool   `json:"force,omitempty"`
}

// GitConnector implements Connector for zero-credential Git Observe (fetch/status/log/diff) and Point-A Push.
type GitConnector struct {
	cfg      GitConfig
	mu       sync.Mutex
	receipts map[string]string // actionID -> receipt
}

func NewGitConnector(cfg GitConfig) *GitConnector {
	if !cfg.PublicRepo && cfg.DefaultTaint == 0 {
		cfg.DefaultTaint = TaintInternal
	}
	if cfg.AuthorName == "" {
		cfg.AuthorName = "AionOS Bole Kernel"
	}
	if cfg.AuthorEmail == "" {
		cfg.AuthorEmail = "bole@aionos.local"
	}
	return &GitConnector{
		cfg:      cfg,
		receipts: make(map[string]string),
	}
}

func (g *GitConnector) Name() string { return "git" }

// Summary returns a redacted read-only view of the Git connector configuration.
func (g *GitConnector) Summary() ConnectorSummary {
	return ConnectorSummary{
		Name:            g.Name(),
		AllowedTargets:  append([]string(nil), g.cfg.AllowedRemotes...),
		AllowedBranches: append([]string(nil), g.cfg.AllowedBranches...),
		HasCredentials:  strings.TrimSpace(g.cfg.Token) != "" || strings.TrimSpace(g.cfg.SSHIdentityFile) != "",
		AuthorName:      g.cfg.AuthorName,
		PublicRepo:      g.cfg.PublicRepo,
		DefaultTaint:    g.cfg.DefaultTaint,
	}
}

// Observe executes strictly allowlisted read-only git inspection ("repoDir|op" or "repoDir|op|arg").
// Allowed ops: status, log, diff, ls-remote, fetch. Never invokes a shell; rejects flag injection.
func (g *GitConnector) Observe(target string) ([]byte, string, int, error) {
	parts := strings.Split(target, "|")
	if len(parts) < 2 || len(parts) > 3 {
		return nil, "", 0, fmt.Errorf("%w: target must be 'repoDir|op[|arg]'", ErrGitReadOnlyDenied)
	}
	repoDir := strings.TrimSpace(parts[0])
	op := strings.TrimSpace(parts[1])
	arg := ""
	if len(parts) == 3 {
		arg = strings.TrimSpace(parts[2])
	}
	if repoDir == "" {
		return nil, "", 0, fmt.Errorf("%w: empty repoDir", ErrGitReadOnlyDenied)
	}
	if strings.HasPrefix(arg, "-") || strings.ContainsAny(arg, ";|&$`\n\r") {
		return nil, "", 0, fmt.Errorf("%w: %q", ErrGitArgInjection, arg)
	}

	var args []string
	switch op {
	case "status":
		args = []string{"status", "--short", "--branch"}
	case "log":
		args = []string{"log", "-n", "10", "--oneline"}
	case "diff":
		args = []string{"diff", "--stat"}
	case "ls-remote":
		if arg == "" || !g.remoteAllowed(arg) {
			return nil, "", 0, fmt.Errorf("%w: %q", ErrGitRemoteDenied, arg)
		}
		args = []string{"ls-remote", "--heads", "--", arg}
	case "fetch":
		if arg == "" || !g.remoteAllowed(arg) {
			return nil, "", 0, fmt.Errorf("%w: %q", ErrGitRemoteDenied, arg)
		}
		args = []string{"fetch", "--no-tags", "--", arg}
	default:
		return nil, "", 0, fmt.Errorf("%w: %q", ErrGitReadOnlyDenied, op)
	}

	out, err := g.runGit(repoDir, args...)
	if err != nil {
		return nil, "", 0, err
	}
	sum := sha256.Sum256(out)
	return out, hex.EncodeToString(sum[:]), g.cfg.DefaultTaint, nil
}

// Preview renders a decision-injective 5-second summary bound into D_π(P) on Ring (Axiom 5).
func (g *GitConnector) Preview(d Draft) string {
	var p GitPayload
	if err := json.Unmarshal(d.Payload, &p); err != nil {
		return fmt.Sprintf("GIT PUSH -> %s (raw %d bytes)", d.Target, len(d.Payload))
	}
	return fmt.Sprintf("GIT PUSH %s -> %s (force=%t msg=%q)", p.Branch, p.Remote, p.Force, p.CommitMessage)
}

// Send executes the sealed Git commit + push across Point-A using host-only credentials.
func (g *GitConnector) Send(d Draft) (string, error) {
	var p GitPayload
	if err := json.Unmarshal(d.Payload, &p); err != nil {
		return "", fmt.Errorf("invalid git payload: %w", err)
	}
	if p.Force {
		return "", ErrGitForcePushDenied
	}
	if !g.remoteAllowed(p.Remote) {
		return "", fmt.Errorf("%w: %q", ErrGitRemoteDenied, p.Remote)
	}
	if !isSafeBranchName(p.Branch) || !g.branchAllowed(p.Branch) {
		return "", fmt.Errorf("%w: %q", ErrGitBranchDenied, p.Branch)
	}
	if p.RepoDir == "" {
		return "", errors.New("gate/git: repo_dir required")
	}

	if strings.TrimSpace(p.CommitMessage) != "" {
		if _, err := g.runGit(p.RepoDir, "add", "-A"); err != nil {
			return "", fmt.Errorf("git add: %w", err)
		}
		// Commit only if there are staged changes.
		if _, diffErr := g.runGit(p.RepoDir, "diff", "--cached", "--quiet"); diffErr != nil {
			if _, err := g.runGit(p.RepoDir,
				"-c", "user.name="+g.cfg.AuthorName,
				"-c", "user.email="+g.cfg.AuthorEmail,
				"commit", "-m", p.CommitMessage); err != nil {
				return "", fmt.Errorf("git commit: %w", err)
			}
		}
	}

	shaRaw, err := g.runGit(p.RepoDir, "rev-parse", "HEAD")
	if err != nil {
		return "", fmt.Errorf("git rev-parse HEAD: %w", err)
	}
	commitSHA := strings.TrimSpace(string(shaRaw))

	refspec := "HEAD:refs/heads/" + p.Branch
	pushArgs := []string{"push", "--", p.Remote, refspec}
	if filepath.IsAbs(p.Remote) {
		absRemote := filepath.Clean(p.Remote)
		pushArgs = []string{"push", "--receive-pack=git -c safe.directory=" + absRemote + " receive-pack", "--", p.Remote, refspec}
	}
	if _, err := g.runGit(p.RepoDir, pushArgs...); err != nil {
		return "", fmt.Errorf("git push: %w", err)
	}

	rcpt := fmt.Sprintf("git-pushed:%s:%s:%s", p.Remote, p.Branch, commitSHA)
	g.mu.Lock()
	g.receipts[d.ID] = rcpt
	g.mu.Unlock()
	return rcpt, nil
}

func (g *GitConnector) QueryReceipt(actionID string) (string, string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if rcpt, ok := g.receipts[actionID]; ok {
		return "ACKED", rcpt, nil
	}
	return "UNKNOWN", "", nil
}

func (g *GitConnector) runGit(repoDir string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	absRepo, _ := filepath.Abs(repoDir)
	fullArgs := make([]string, 0, len(args)+6)
	if absRepo != "" {
		fullArgs = append(fullArgs, "-c", "safe.directory="+absRepo)
	}
	if g.cfg.Token != "" {
		// Inject HTTPS auth purely in transient command-line config (never persisted into .git/config).
		auth := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + g.cfg.Token))
		fullArgs = append(fullArgs, "-c", "http.extraHeader=Authorization: Basic "+auth)
	}
	fullArgs = append(fullArgs, args...)

	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	cmd.Dir = repoDir
	env := append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	if g.cfg.SSHIdentityFile != "" {
		env = append(env, fmt.Sprintf("GIT_SSH_COMMAND=ssh -i %s -o BatchMode=yes -o StrictHostKeyChecking=accept-new", g.cfg.SSHIdentityFile))
	}
	cmd.Env = env

	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git %s failed: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(out.String()))
	}
	return out.Bytes(), nil
}

func (g *GitConnector) remoteAllowed(remote string) bool {
	remote = strings.TrimSpace(remote)
	if remote == "" || strings.HasPrefix(remote, "-") {
		return false
	}
	cleanRemote := filepath.ToSlash(filepath.Clean(remote))
	for _, allow := range g.cfg.AllowedRemotes {
		allow = strings.TrimSpace(allow)
		if allow == "" {
			continue
		}
		if strings.HasPrefix(remote, allow) || cleanRemote == filepath.ToSlash(filepath.Clean(allow)) {
			return true
		}
	}
	return false
}

func (g *GitConnector) branchAllowed(branch string) bool {
	if len(g.cfg.AllowedBranches) == 0 {
		return true
	}
	for _, b := range g.cfg.AllowedBranches {
		if strings.TrimSpace(b) == branch {
			return true
		}
	}
	return false
}

func isSafeBranchName(branch string) bool {
	if branch == "" || strings.HasPrefix(branch, "-") || strings.HasPrefix(branch, "+") ||
		strings.Contains(branch, "..") || strings.Contains(branch, ":") ||
		strings.ContainsAny(branch, " \t\n\r~^?*\\;@") {
		return false
	}
	return true
}
