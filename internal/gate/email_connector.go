package gate

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"os"
	"path/filepath"
	"strings"
)

var (
	ErrRecipientDenied = errors.New("email connector: recipient not in host allowlist")
	ErrSMTPNotConfig   = errors.New("email connector: SMTP server not configured")
)

// EmailConfig holds host-side SMTP credentials and disclosure rules.
// Password supports ${ENV_VAR} expansion and NEVER enters any Box.
type EmailConfig struct {
	SMTPHost          string   `json:"smtp_host"`
	SMTPPort          int      `json:"smtp_port"`
	Username          string   `json:"username"`
	Password          string   `json:"password"`
	From              string   `json:"from"`
	UseTLS            bool     `json:"use_tls"`
	AllowedRecipients []string `json:"allowed_recipients"`
	MailboxDir        string   `json:"mailbox_dir,omitempty"` // Host inbox directory for Observe()
	SensitiveKeywords []string `json:"sensitive_keywords,omitempty"`
}

// EmailPayload is the structured JSON body carried in Draft.Payload for the "email" connector.
type EmailPayload struct {
	To              string `json:"to"`
	Subject         string `json:"subject"`
	Body            string `json:"body"`
	AttachmentSHA   string `json:"attachment_sha256,omitempty"`
	AttachmentLabel string `json:"attachment_label,omitempty"`
}

// EmailConnector implements gate.Connector for zero-password host-mediated email read/send.
type EmailConnector struct {
	cfg EmailConfig
}

// NewEmailConnector builds an EmailConnector with safe default sensitive keywords for taint classification.
func NewEmailConnector(cfg EmailConfig) *EmailConnector {
	if len(cfg.SensitiveKeywords) == 0 {
		cfg.SensitiveKeywords = []string{"报价", "机密", "CONFIDENTIAL", "SECRET", "SALARY", "PASSWORD"}
	}
	if cfg.SMTPPort <= 0 {
		cfg.SMTPPort = 587
	}
	if cfg.From == "" {
		cfg.From = cfg.Username
	}
	return &EmailConnector{cfg: cfg}
}

func (e *EmailConnector) Name() string { return "email" }

// Summary returns a redacted read-only view of the Email connector configuration.
func (e *EmailConnector) Summary() ConnectorSummary {
	return ConnectorSummary{
		Name:           e.Name(),
		AllowedTargets: append([]string(nil), e.cfg.AllowedRecipients...),
		HasCredentials: strings.TrimSpace(e.cfg.Password) != "",
		SMTPHost:       e.cfg.SMTPHost,
		SMTPPort:       e.cfg.SMTPPort,
		From:           e.cfg.From,
	}
}

// Observe reads an incoming message from host MailboxDir, hashes provenance, and classifies taint level.
// If any sensitive keyword (e.g. "报价" or "CONFIDENTIAL") matches, it returns TaintConfidential (2).
func (e *EmailConnector) Observe(target string) ([]byte, string, int, error) {
	if e.cfg.MailboxDir == "" {
		return nil, "", TaintPublic, errors.New("email connector: mailbox_dir not configured")
	}
	clean := filepath.Clean(target)
	if strings.HasPrefix(clean, "..") || filepath.IsAbs(clean) {
		return nil, "", TaintPublic, fmt.Errorf("unsafe mailbox target %q", target)
	}
	full := filepath.Join(e.cfg.MailboxDir, clean)
	data, err := os.ReadFile(full)
	if err != nil {
		return nil, "", TaintPublic, fmt.Errorf("read mailbox item %s: %w", target, err)
	}
	sum := sha256.Sum256(data)
	prov := hex.EncodeToString(sum[:])

	taint := TaintInternal
	upper := strings.ToUpper(string(data))
	for _, kw := range e.cfg.SensitiveKeywords {
		if kw != "" && strings.Contains(upper, strings.ToUpper(kw)) {
			taint = TaintConfidential
			break
		}
	}
	return data, prov, taint, nil
}

// Preview renders a decision-injective 5-second summary string exposing exact recipient, subject, and attachment hash.
func (e *EmailConnector) Preview(d Draft) string {
	var p EmailPayload
	if err := json.Unmarshal(d.Payload, &p); err != nil {
		return fmt.Sprintf("email -> %s (raw sha256=%s)", d.Target, shortHex(d.PayloadSHA256))
	}
	rcpt := strings.TrimSpace(d.Target)
	if rcpt == "" {
		rcpt = strings.TrimSpace(p.To)
	}
	attach := ""
	if p.AttachmentSHA != "" {
		attach = fmt.Sprintf(" attach=%s(%s)", p.AttachmentLabel, shortHex(p.AttachmentSHA))
	}
	return fmt.Sprintf("email to=%s subject=%q%s slot=%s", rcpt, p.Subject, attach, d.SlotKey)
}

// Send delivers an RFC 5322 message via host SMTP strictly AFTER Gate crosses Point-A.
func (e *EmailConnector) Send(d Draft) (string, error) {
	if e.cfg.SMTPHost == "" {
		return "", ErrSMTPNotConfig
	}
	target := strings.TrimSpace(d.Target)
	if target == "" {
		return "", fmt.Errorf("%w: email draft target is empty", ErrTargetMismatch)
	}
	var p EmailPayload
	if err := json.Unmarshal(d.Payload, &p); err != nil {
		p = EmailPayload{To: target, Subject: "AIOS Message", Body: string(d.Payload)}
	} else if pTo := strings.TrimSpace(p.To); pTo != "" && !strings.EqualFold(pTo, target) {
		return "", fmt.Errorf("%w: email target %q != payload to %q", ErrTargetMismatch, target, pTo)
	}
	p.To = target
	if !e.recipientAllowed(p.To) {
		return "", fmt.Errorf("%w: %s", ErrRecipientDenied, p.To)
	}

	msgID := fmt.Sprintf("<aios-%s@%s>", d.ID, e.cfg.SMTPHost)
	rawMsg := fmt.Sprintf(
		"From: %s\r\nTo: %s\r\nSubject: %s\r\nMessage-ID: %s\r\nX-AIOS-Action-ID: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s\r\n",
		e.cfg.From, p.To, sanitizeHeader(p.Subject), msgID, d.ID, p.Body,
	)

	addr := net.JoinHostPort(e.cfg.SMTPHost, fmt.Sprintf("%d", e.cfg.SMTPPort))
	if err := e.sendSMTP(addr, p.To, []byte(rawMsg)); err != nil {
		return "", err
	}
	return "smtp-accepted:" + msgID, nil
}

// QueryReceipt reports UNKNOWN unless an upstream mail provider supports explicit Message-ID lookup.
func (e *EmailConnector) QueryReceipt(_ string) (string, string, error) {
	return "UNKNOWN", "", nil
}

func (e *EmailConnector) recipientAllowed(to string) bool {
	if len(e.cfg.AllowedRecipients) == 0 {
		return false // Fail closed when no recipient allowlist is configured.
	}
	norm := strings.ToLower(strings.TrimSpace(to))
	for _, a := range e.cfg.AllowedRecipients {
		cand := strings.ToLower(strings.TrimSpace(a))
		if cand == norm {
			return true
		}
		if strings.HasPrefix(cand, "@") && strings.HasSuffix(norm, cand) {
			return true
		}
	}
	return false
}

func (e *EmailConnector) sendSMTP(addr, to string, msg []byte) error {
	pass := os.ExpandEnv(e.cfg.Password)
	c, err := smtp.Dial(addr)
	if err != nil {
		return fmt.Errorf("smtp dial %s: %w", addr, err)
	}
	defer c.Close()

	if e.cfg.UseTLS {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(&tls.Config{ServerName: e.cfg.SMTPHost}); err != nil {
				return fmt.Errorf("smtp starttls: %w", err)
			}
		}
	}
	if e.cfg.Username != "" && pass != "" {
		auth := smtp.PlainAuth("", e.cfg.Username, pass, e.cfg.SMTPHost)
		if err := c.Auth(auth); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}
	from := e.cfg.From
	if from == "" {
		from = "aios@localhost"
	}
	if err := c.Mail(from); err != nil {
		return fmt.Errorf("smtp MAIL FROM: %w", err)
	}
	if err := c.Rcpt(to); err != nil {
		return fmt.Errorf("smtp RCPT TO: %w", err)
	}
	wc, err := c.Data()
	if err != nil {
		return fmt.Errorf("smtp DATA: %w", err)
	}
	if _, err := wc.Write(msg); err != nil {
		_ = wc.Close()
		return fmt.Errorf("smtp write body: %w", err)
	}
	if err := wc.Close(); err != nil {
		return fmt.Errorf("smtp commit DATA: %w", err)
	}
	return c.Quit()
}

func sanitizeHeader(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func shortHex(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
