package gate

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// WebhookConfig holds host-side outbound webhook settings and host-only credentials.
// Secret and AuthToken support ${ENV_VAR} expansion and NEVER enter any Box.
type WebhookConfig struct {
	AllowedURLPrefixes []string      `json:"allowed_url_prefixes"`      // required non-empty strict https:// prefixes
	AllowedMethods     []string      `json:"allowed_methods,omitempty"` // default ["POST"]; subset of GET, POST, PUT, PATCH
	Secret             string        `json:"secret,omitempty"`          // host-only HMAC-SHA256 secret (never enters Box)
	AuthHeader         string        `json:"auth_header,omitempty"`     // optional header name (e.g. Authorization)
	AuthToken          string        `json:"auth_token,omitempty"`      // host-only header value
	DefaultTaint       int           `json:"default_taint,omitempty"`   // default TaintExternal (2)
	Timeout            time.Duration `json:"-"`                         // default 15s
	TimeoutSeconds     int           `json:"timeout_seconds,omitempty"`
	HTTPClient         *http.Client  `json:"-"` // Go test injection only
}

// WebhookPayload is the structured JSON body carried in Draft.Payload for the "webhook" connector.
type WebhookPayload struct {
	URL         string            `json:"url,omitempty"`
	ContentType string            `json:"content_type,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	Body        json.RawMessage   `json:"body"`
}

type webhookPrefix struct {
	host string
	path string
}

// WebhookConnector implements Connector for zero-key host-vault webhook Observe and Point-A Send.
type WebhookConnector struct {
	cfg            WebhookConfig
	taint          int
	timeout        time.Duration
	client         *http.Client
	prefixes       []webhookPrefix
	allowedTargets []string
	methods        []string
	methodSet      map[string]bool
	authHeader     string
	authToken      string
	mu             sync.Mutex
	receipts       map[string]string
}

// ValidateWebhookConfig validates a webhook connector configuration at the policy/API boundary.
func ValidateWebhookConfig(cfg WebhookConfig) error {
	if len(cfg.AllowedURLPrefixes) == 0 {
		return errors.New("webhook allowed_url_prefixes must be non-empty")
	}
	for _, raw := range cfg.AllowedURLPrefixes {
		prefix := strings.TrimSpace(raw)
		if _, err := parseStrictBaseURL(prefix); err != nil {
			return fmt.Errorf("webhook allowed_url_prefixes: %w", err)
		}
	}
	if _, err := normalizeWebhookMethods(cfg.AllowedMethods); err != nil {
		return err
	}
	authHeader := strings.TrimSpace(cfg.AuthHeader)
	hasToken := strings.TrimSpace(cfg.AuthToken) != ""
	if (authHeader != "") != hasToken {
		return errors.New("webhook auth_header and auth_token must both be set or both empty")
	}
	if authHeader != "" {
		if !isValidHeaderName(authHeader) {
			return errors.New("webhook auth_header is not a valid HTTP header name")
		}
		if isForbiddenAuthHeader(authHeader) {
			return fmt.Errorf("webhook auth_header %q is forbidden", authHeader)
		}
		if hasControlChars(cfg.AuthToken) {
			return errors.New("webhook auth_token contains forbidden control characters")
		}
	}
	if cfg.DefaultTaint < 0 {
		return errors.New("webhook default_taint must be >= 0")
	}
	if cfg.Timeout < 0 {
		return errors.New("webhook timeout must be >= 0")
	}
	if cfg.TimeoutSeconds < 0 {
		return errors.New("webhook timeout_seconds must be >= 0")
	}
	return nil
}

func normalizeWebhookMethods(in []string) ([]string, error) {
	if len(in) == 0 {
		return []string{"POST"}, nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		m := strings.ToUpper(strings.TrimSpace(raw))
		switch m {
		case "GET", "POST", "PUT", "PATCH":
		default:
			return nil, fmt.Errorf("webhook allowed_methods contains unsupported method %q", m)
		}
		if seen[m] {
			return nil, fmt.Errorf("webhook allowed_methods contains duplicate method %q", m)
		}
		seen[m] = true
		out = append(out, m)
	}
	return out, nil
}

func isForbiddenAuthHeader(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "host", "content-length", "transfer-encoding", "connection",
		"x-aionos-signature-256", "x-aionos-action-id", "x-aionos-idempotency-key":
		return true
	}
	return false
}

func isForbiddenWebhookCustomHeader(name, authHeader string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "host", "content-length", "transfer-encoding", "connection",
		"authorization", "cookie", "proxy-authorization", "content-type",
		"x-http-method-override", "x-http-method", "x-method-override",
		"x-original-url", "x-rewrite-url", "forwarded":
		return true
	}
	if strings.HasPrefix(lower, "x-forwarded-") {
		return true
	}
	if strings.HasPrefix(lower, "x-aionos-") {
		return true
	}
	if authHeader != "" && lower == strings.ToLower(authHeader) {
		return true
	}
	return false
}

// validateWebhookPayload enforces strict payload rules shared by draft staging and Point-A send.
func validateWebhookPayload(target string, p WebhookPayload, authHeader string) error {
	trimmedBody := bytes.TrimSpace(p.Body)
	if len(trimmedBody) == 0 || bytes.Equal(trimmedBody, []byte("null")) {
		return errors.New("webhook payload body is required")
	}
	if p.URL != "" && p.URL != target {
		return fmt.Errorf("%w: webhook target %s != payload url %s", ErrTargetMismatch, redactURLString(target), redactURLString(p.URL))
	}
	if hasControlChars(strings.TrimSpace(p.ContentType)) {
		return errors.New("webhook content_type contains forbidden control characters")
	}
	for name, val := range p.Headers {
		if !isValidHeaderName(name) {
			return fmt.Errorf("webhook invalid header name %q", name)
		}
		if isForbiddenWebhookCustomHeader(name, authHeader) {
			return fmt.Errorf("webhook header %q may not be overridden", name)
		}
		if hasControlChars(val) {
			return fmt.Errorf("webhook header %q value contains forbidden control characters", name)
		}
	}
	return nil
}

// NewWebhookConnector creates a zero-key-in-Box webhook connector with safe defaults.
func NewWebhookConnector(cfg WebhookConfig) *WebhookConnector {
	methods, err := normalizeWebhookMethods(cfg.AllowedMethods)
	methodSet := make(map[string]bool, len(methods))
	if err != nil {
		methods = nil // Fail closed on invalid method configuration.
	} else {
		for _, m := range methods {
			methodSet[m] = true
		}
	}

	prefixes := make([]webhookPrefix, 0, len(cfg.AllowedURLPrefixes))
	targets := make([]string, 0, len(cfg.AllowedURLPrefixes))
	for _, raw := range cfg.AllowedURLPrefixes {
		prefix := strings.TrimSpace(raw)
		u, parseErr := parseStrictBaseURL(prefix)
		if parseErr != nil {
			continue
		}
		prefixes = append(prefixes, webhookPrefix{
			host: normalizedHostPort(u),
			path: u.Path,
		})
		targets = append(targets, prefix)
	}

	authHeader := strings.TrimSpace(cfg.AuthHeader)
	authToken := cfg.AuthToken
	if authHeader == "" || strings.TrimSpace(authToken) == "" ||
		!isValidHeaderName(authHeader) || isForbiddenAuthHeader(authHeader) || hasControlChars(authToken) {
		authHeader = ""
		authToken = ""
	}

	timeout := effectiveConnectorTimeout(cfg.Timeout, cfg.TimeoutSeconds)
	return &WebhookConnector{
		cfg:            cfg,
		taint:          effectiveConnectorTaint(cfg.DefaultTaint),
		timeout:        timeout,
		client:         httpClientFor(cfg.HTTPClient, timeout),
		prefixes:       prefixes,
		allowedTargets: targets,
		methods:        methods,
		methodSet:      methodSet,
		authHeader:     authHeader,
		authToken:      authToken,
		receipts:       make(map[string]string),
	}
}

func (w *WebhookConnector) Name() string { return "webhook" }

// Summary returns a redacted read-only view of the webhook connector configuration.
func (w *WebhookConnector) Summary() ConnectorSummary {
	return ConnectorSummary{
		Name:           w.Name(),
		AllowedTargets: append([]string(nil), w.allowedTargets...),
		AllowedMethods: append([]string(nil), w.methods...),
		HasCredentials: w.cfg.Secret != "" || w.cfg.AuthToken != "",
		DefaultTaint:   w.taint,
	}
}

func (w *WebhookConnector) matchTarget(raw string) (*url.URL, error) {
	u, err := parseStrictTargetURL(raw)
	if err != nil {
		return nil, err
	}
	host := normalizedHostPort(u)
	for _, p := range w.prefixes {
		if host == p.host && pathMatchesPrefix(p.path, u.Path) {
			return u, nil
		}
	}
	return nil, fmt.Errorf("%w: %s", ErrWebhookTargetDenied, redactURL(u))
}

func (w *WebhookConnector) applyAuth(req *http.Request) {
	if w.authHeader != "" && w.authToken != "" {
		req.Header.Set(w.authHeader, w.authToken)
	}
}

// ValidateDraft enforces connector-specific policy (allowed methods, URL prefixes,
// strict payload, and host-only auth header protection) before Point-A.
func (w *WebhookConnector) ValidateDraft(d Draft) error {
	rawOp := strings.TrimSpace(d.Operation)
	method := strings.ToUpper(rawOp)
	if strings.EqualFold(rawOp, "send") {
		method = "POST"
	}
	if method != "POST" && method != "PUT" && method != "PATCH" {
		return fmt.Errorf("%w: %q", ErrWebhookMethodDenied, method)
	}
	if !w.methodSet[method] {
		return fmt.Errorf("%w: %q", ErrWebhookMethodDenied, method)
	}
	target := strings.TrimSpace(d.Target)
	if _, err := w.matchTarget(target); err != nil {
		return err
	}
	var p WebhookPayload
	if err := decodeStrictJSON(d.Payload, &p); err != nil {
		return fmt.Errorf("webhook draft: invalid payload: %w", err)
	}
	if err := validateWebhookPayload(target, p, strings.TrimSpace(w.cfg.AuthHeader)); err != nil {
		return err
	}
	return nil
}

// Observe performs a strictly read-only GET against an allowlisted webhook URL.
func (w *WebhookConnector) Observe(target string) ([]byte, string, int, error) {
	target = strings.TrimSpace(target)
	u, err := w.matchTarget(target)
	if err != nil {
		return nil, "", w.taint, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), w.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, "", w.taint, fmt.Errorf("%w: invalid request URL", ErrUnsafeTargetURL)
	}
	req.Header.Set("User-Agent", "aionos-gate")
	w.applyAuth(req)
	resp, err := w.client.Do(req)
	if err != nil {
		return nil, "", w.taint, fmt.Errorf("webhook observe %s: %w", redactURL(u), sanitizedTransportErr(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", w.taint, fmt.Errorf("webhook observe: HTTP %d from %s", resp.StatusCode, redactURL(u))
	}
	data, err := readBoundedBody(resp.Body, maxConnectorResponseBytes)
	if err != nil {
		return nil, "", w.taint, fmt.Errorf("webhook observe: %w", err)
	}
	sum := sha256.Sum256(data)
	return data, hex.EncodeToString(sum[:]), w.taint, nil
}

// Send performs a Point-A webhook write using host-only credentials and HMAC signing.
func (w *WebhookConnector) Send(d Draft) (string, error) {
	rawOp := strings.TrimSpace(d.Operation)
	method := strings.ToUpper(rawOp)
	if strings.EqualFold(rawOp, "send") {
		method = "POST"
	}
	if method != "POST" && method != "PUT" && method != "PATCH" {
		return "", fmt.Errorf("%w: %q", ErrWebhookMethodDenied, method)
	}
	if !w.methodSet[method] {
		return "", fmt.Errorf("%w: %q", ErrWebhookMethodDenied, method)
	}
	if hasControlChars(d.ID) || hasControlChars(d.IdempotencyKey) {
		return "", errors.New("webhook send: action ID and idempotency key must not contain control characters")
	}

	target := strings.TrimSpace(d.Target)
	u, err := w.matchTarget(target)
	if err != nil {
		return "", err
	}

	var p WebhookPayload
	if err := decodeStrictJSON(d.Payload, &p); err != nil {
		return "", fmt.Errorf("webhook send: invalid payload: %w", err)
	}
	if err := validateWebhookPayload(target, p, w.authHeader); err != nil {
		return "", fmt.Errorf("webhook send: %w", err)
	}
	contentType := strings.TrimSpace(p.ContentType)
	if contentType == "" {
		contentType = "application/json"
	}

	bodyBytes := []byte(p.Body)
	ctx, cancel := context.WithTimeout(context.Background(), w.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(bodyBytes))
	if err != nil {
		return "", fmt.Errorf("%w: invalid request URL", ErrUnsafeTargetURL)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", "aionos-gate")
	req.Header.Set("X-AionOS-Action-ID", d.ID)
	if d.IdempotencyKey != "" {
		req.Header.Set("X-AionOS-Idempotency-Key", d.IdempotencyKey)
	}
	if w.cfg.Secret != "" {
		mac := hmac.New(sha256.New, []byte(w.cfg.Secret))
		mac.Write(bodyBytes)
		req.Header.Set("X-AionOS-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	w.applyAuth(req)
	for name, val := range p.Headers {
		req.Header.Set(name, val)
	}

	resp, err := w.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("webhook send %s: %w", redactURL(u), sanitizedTransportErr(err))
	}
	defer resp.Body.Close()
	// A 2xx status proves the external Point-A write occurred; response body is optional
	// and a read error must never fail the send or discard the receipt.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxConnectorResponseBytes))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("webhook send: HTTP %d from %s", resp.StatusCode, redactURL(u))
	}
	rcpt := fmt.Sprintf("webhook:%s:%s:http=%d", method, redactURL(u), resp.StatusCode)
	w.mu.Lock()
	w.receipts[d.ID] = rcpt
	w.mu.Unlock()
	return rcpt, nil
}

// QueryReceipt returns the stored Point-A receipt for actionID, or UNKNOWN.
func (w *WebhookConnector) QueryReceipt(actionID string) (string, string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if rcpt, ok := w.receipts[actionID]; ok {
		return "ACKED", rcpt, nil
	}
	return "UNKNOWN", "", nil
}

// Preview renders a redacted human summary for the Sovereign Ring Brief.
func (w *WebhookConnector) Preview(d Draft) string {
	rawOp := strings.TrimSpace(d.Operation)
	method := strings.ToUpper(rawOp)
	if strings.EqualFold(rawOp, "send") {
		method = "POST"
	}
	n := len(d.Payload)
	var p WebhookPayload
	if err := json.Unmarshal(d.Payload, &p); err == nil {
		if trimmed := bytes.TrimSpace(p.Body); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
			n = len(p.Body)
		}
	}
	return fmt.Sprintf("Webhook %s %s (%d bytes)", method, redactURLString(d.Target), n)
}
