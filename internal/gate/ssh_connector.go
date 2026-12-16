package gate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

var (
	ErrSSHHostDenied     = errors.New("ssh connector: host not in allowlist")
	ErrSSHReadOnlyDenied = errors.New("ssh connector: command rejected for read-only Observe (must stage Draft for Ring Seal)")
	ErrSSHShellInjection = errors.New("ssh connector: shell metacharacters forbidden in read-only Observe")
)

// SSHConfig holds host-side SSH credentials & allowlists. Private key NEVER enters any Box.
type SSHConfig struct {
	IdentityFile     string        `json:"identity_file,omitempty"`
	DefaultUser      string        `json:"default_user,omitempty"`
	AllowedHosts     []string      `json:"allowed_hosts"`
	ReadOnlyPrefixes []string      `json:"read_only_prefixes,omitempty"`
	Timeout          time.Duration `json:"timeout,omitempty"`
}

// SSHPayload defines the structured command carried in Draft.Payload for the "ssh" connector.
type SSHPayload struct {
	Host    string `json:"host"`
	User    string `json:"user,omitempty"`
	Command string `json:"command"`
}

// SSHExecFunc abstracts host SSH command execution for production OpenSSH and deterministic tests.
type SSHExecFunc func(ctx context.Context, host, user, identityFile, command string) ([]byte, error)

// SSHConnector implements gate.Connector with host-held private keys and strict read-only vs sealed-write separation.
type SSHConnector struct {
	cfg      SSHConfig
	execFunc SSHExecFunc
}

// NewSSHConnector creates a zero-key-in-Box SSH connector.
func NewSSHConnector(cfg SSHConfig, customExec SSHExecFunc) *SSHConnector {
	if len(cfg.ReadOnlyPrefixes) == 0 {
		cfg.ReadOnlyPrefixes = []string{"uname", "uptime", "df", "free", "ps", "ls", "whoami", "hostname", "cat /var/log/"}
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 15 * time.Second
	}
	if customExec == nil {
		customExec = defaultOpenSSHExec
	}
	return &SSHConnector{cfg: cfg, execFunc: customExec}
}

func (s *SSHConnector) Name() string { return "ssh" }

// Summary returns a redacted read-only view of the SSH connector configuration.
func (s *SSHConnector) Summary() ConnectorSummary {
	return ConnectorSummary{
		Name:             s.Name(),
		AllowedTargets:   append([]string(nil), s.cfg.AllowedHosts...),
		ReadOnlyPrefixes: append([]string(nil), s.cfg.ReadOnlyPrefixes...),
		HasCredentials:   strings.TrimSpace(s.cfg.IdentityFile) != "",
		DefaultUser:      s.cfg.DefaultUser,
	}
}

// Observe executes ONLY allowlisted read-only inspection commands on allowlisted hosts ("host|cmd").
// Any shell metacharacter (; | & $ ` > < \n) is strictly rejected to prevent command smuggling.
func (s *SSHConnector) Observe(target string) ([]byte, string, int, error) {
	host, cmd, ok := strings.Cut(target, "|")
	if !ok {
		return nil, "", TaintInternal, errors.New("ssh observe target must be '<host>|<readonly_cmd>'")
	}
	host = strings.TrimSpace(host)
	cmd = strings.TrimSpace(cmd)
	if !s.hostAllowed(host) {
		return nil, "", TaintInternal, fmt.Errorf("%w: %s", ErrSSHHostDenied, host)
	}
	if err := s.validateReadOnly(cmd); err != nil {
		return nil, "", TaintInternal, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.Timeout)
	defer cancel()
	out, err := s.execFunc(ctx, host, s.cfg.DefaultUser, s.cfg.IdentityFile, cmd)
	if err != nil {
		return nil, "", TaintInternal, err
	}
	sum := sha256.Sum256(out)
	return out, hex.EncodeToString(sum[:]), TaintInternal, nil
}

// Preview renders exact host and command for the 5-second Sovereign Ring Brief.
func (s *SSHConnector) Preview(d Draft) string {
	var p SSHPayload
	if err := json.Unmarshal(d.Payload, &p); err != nil {
		return fmt.Sprintf("ssh -> %s (sha256=%s)", d.Target, shortHex(d.PayloadSHA256))
	}
	host := strings.TrimSpace(d.Target)
	if host == "" {
		host = strings.TrimSpace(p.Host)
	}
	return fmt.Sprintf("ssh host=%s cmd=%q slot=%s", host, p.Command, d.SlotKey)
}

// Send executes a sovereign-sealed mutating remote SSH command strictly AFTER Gate crosses Point-A.
func (s *SSHConnector) Send(d Draft) (string, error) {
	target := strings.TrimSpace(d.Target)
	if target == "" {
		return "", fmt.Errorf("%w: ssh draft target is empty", ErrTargetMismatch)
	}
	var p SSHPayload
	if err := json.Unmarshal(d.Payload, &p); err != nil {
		p = SSHPayload{Host: target, Command: string(d.Payload)}
	} else if pHost := strings.TrimSpace(p.Host); pHost != "" && !strings.EqualFold(pHost, target) {
		return "", fmt.Errorf("%w: ssh target %q != payload host %q", ErrTargetMismatch, target, pHost)
	}
	p.Host = target
	if !s.hostAllowed(p.Host) {
		return "", fmt.Errorf("%w: %s", ErrSSHHostDenied, p.Host)
	}
	user := p.User
	if user == "" {
		user = s.cfg.DefaultUser
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.Timeout)
	defer cancel()
	out, err := s.execFunc(ctx, p.Host, user, s.cfg.IdentityFile, p.Command)
	if err != nil {
		return "", fmt.Errorf("ssh exec on %s: %w (%s)", p.Host, err, strings.TrimSpace(string(out)))
	}
	sum := sha256.Sum256(out)
	return fmt.Sprintf("ssh-ok:%s:out_sha256=%s", p.Host, hex.EncodeToString(sum[:])[:12]), nil
}

func (s *SSHConnector) QueryReceipt(_ string) (string, string, error) {
	return "UNKNOWN", "", nil
}

func (s *SSHConnector) hostAllowed(host string) bool {
	norm := strings.ToLower(strings.TrimSpace(host))
	for _, h := range s.cfg.AllowedHosts {
		if strings.ToLower(strings.TrimSpace(h)) == norm {
			return true
		}
	}
	return false
}

func (s *SSHConnector) validateReadOnly(cmd string) error {
	if cmd == "" {
		return ErrSSHReadOnlyDenied
	}
	// Block every shell chaining/redirection/subshell metacharacter in Observe().
	for _, bad := range []string{";", "|", "&", "$", "`", ">", "<", "\n", "\r", "(", ")"} {
		if strings.Contains(cmd, bad) {
			return fmt.Errorf("%w: forbidden token %q", ErrSSHShellInjection, bad)
		}
	}
	for _, pref := range s.cfg.ReadOnlyPrefixes {
		if cmd == pref || strings.HasPrefix(cmd, pref+" ") || (strings.HasSuffix(pref, "/") && strings.HasPrefix(cmd, pref)) {
			return nil
		}
	}
	return fmt.Errorf("%w: %q", ErrSSHReadOnlyDenied, cmd)
}

func defaultOpenSSHExec(ctx context.Context, host, user, identityFile, command string) ([]byte, error) {
	args := []string{"-o", "BatchMode=yes", "-o", "ConnectTimeout=5"}
	if identityFile != "" {
		args = append(args, "-i", identityFile)
	}
	dest := host
	if user != "" && !strings.Contains(host, "@") {
		dest = user + "@" + host
	}
	args = append(args, dest, command)
	cmd := exec.CommandContext(ctx, "ssh", args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.Bytes(), err
}
