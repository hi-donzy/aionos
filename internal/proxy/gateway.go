package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hi-donzy/aionos/internal/wal"
)

const (
	maxOutboxBodyBytes       int64 = 1 << 20 // 1 MiB cap on buffered Outbox request bodies
	maxOutboxItemsPerSession       = 64      // Maximum queued Outbox items per session
)

var (
	ErrHostNotAllowed         = errors.New("egress blocked: target host is not in allowlist")
	ErrSecretLeakRisk         = errors.New("egress blocked: placeholder secret sent to unauthorized host")
	ErrTaintDisclosureBlocked = errors.New("egress blocked: tainted sandbox cannot disclose data to unauthorized host")
	ErrBodyTooLarge           = errors.New("egress blocked: request body exceeds maximum buffered size")
	ErrOutboxFull             = errors.New("egress blocked: session outbox queue capacity exceeded")
	ErrProxyAuthRequired      = errors.New("egress blocked: valid box proxy session credential required")
)

// SessionInfo describes an authenticated Box proxy session resolved from a request credential.
type SessionInfo struct {
	BoxID      string
	SessionKey string // Non-secret unique session identifier for Gateway.staged isolation (falls back to BoxID)
	// Taint, when non-nil, returns the live taint watermark for this exact Box session.
	// Returning an error fails closed and blocks egress.
	Taint func() (int, error)
}

// SecretRule binds one phantom placeholder token to one real credential and an exact host allowlist.
type SecretRule struct {
	HeaderName   string
	Placeholder  string
	RealValue    string
	AllowedHosts map[string]bool
}

// StagedOutboxItem is a redacted read-only view of an intercepted HTTP write staged in the proxy Outbox.
// Raw request headers, body bytes, and secret values are never exposed.
type StagedOutboxItem struct {
	ID            string    `json:"id"`
	BoxID         string    `json:"box_id"`
	SessionKey    string    `json:"session_key,omitempty"`
	Driver        string    `json:"driver,omitempty"`
	Method        string    `json:"method"`
	TargetHost    string    `json:"target_host"`
	TargetPath    string    `json:"target_path"`
	PayloadSHA256 string    `json:"payload_sha256"`
	CreatedAt     time.Time `json:"created_at"`
}

// bufferedOutboxItem preserves the exact intercepted write request so Flush can replay it on Apply.
type bufferedOutboxItem struct {
	boxID   string
	action  wal.StagedAction
	rawURL  string
	headers http.Header
	body    []byte
}

// Gateway mediates all outbound HTTP traffic leaving a MicroVM over AF_VSOCK.
// Real secrets exist only in host memory, are swapped strictly for allowlisted hosts,
// are never forwarded across HTTP redirects, and non-inference external writes are staged in Outbox.
type Gateway struct {
	mu                sync.Mutex
	rules             []SecretRule
	allowedReads      map[string]bool
	inferenceHosts    map[string]bool
	taintAllowedHosts map[string]bool
	taintedSessions   map[string][]string // sessionID -> matched tainted file paths
	staged            map[string][]bufferedOutboxItem
	client            *http.Client
	Broker            *ApprovalBroker                             // Optional real-time human approval broker for unknown read hosts
	ApprovalScopeKey  string                                      // Optional non-secret scope key isolating ApprovalBroker holds
	TaintWatermark    func(sessionID string) int                  // Optional live Gate taint watermark callback
	SessionResolver   func(credential string) (SessionInfo, bool) // Optional fail-closed per-Box proxy session credential resolver
	Events            *EventRing                                  // Bounded structured egress audit ring buffer
}

// NewGateway creates a zero-trust host egress proxy with auto-redirects disabled for secret safety.
func NewGateway(allowedReadHosts []string, inferenceHosts []string, rules []SecretRule) *Gateway {
	reads := make(map[string]bool, len(allowedReadHosts))
	for _, h := range allowedReadHosts {
		if n := strings.ToLower(strings.TrimSpace(h)); n != "" {
			reads[n] = true
		}
	}
	inf := make(map[string]bool, len(inferenceHosts))
	for _, h := range inferenceHosts {
		if n := strings.ToLower(strings.TrimSpace(h)); n != "" {
			inf[n] = true
			reads[n] = true
		}
	}
	return &Gateway{
		rules:          rules,
		allowedReads:      reads,
		inferenceHosts:    inf,
		taintAllowedHosts: make(map[string]bool),
		taintedSessions:   make(map[string][]string),
		staged:            make(map[string][]bufferedOutboxItem),
		Events:            NewEventRing(DefaultEventRingCapacity),
		client: &http.Client{
			Timeout: 30 * time.Second,
			// Never auto-follow redirects with injected secrets (blocks 302 exfiltration to evil hosts).
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// ConfigureTaint restricts outbound traffic from tainted sessions strictly to taintAllowedHosts.
func (g *Gateway) ConfigureTaint(taintAllowedHosts []string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.taintAllowedHosts = make(map[string]bool, len(taintAllowedHosts))
	for _, h := range taintAllowedHosts {
		if n := strings.ToLower(strings.TrimSpace(h)); n != "" {
			g.taintAllowedHosts[n] = true
		}
	}
}

// MarkTainted records that sessionID had access to sensitive/tainted source files (Case 15).
func (g *Gateway) MarkTainted(sessionID string, sources []string) {
	if len(sources) == 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.taintedSessions[sessionID] = append([]string(nil), sources...)
}

// ConfigureWorkspaceTaint applies policy.TaintAllowedHosts and marks sessionID tainted
// if workspaceRoot contains any configured policy.TaintedPaths.
func (g *Gateway) ConfigureWorkspaceTaint(sessionID, workspaceRoot string, policy PolicyFile) error {
	g.ConfigureTaint(policy.TaintAllowedHosts)
	matched, err := policy.MatchWorkspaceTaintedPaths(workspaceRoot)
	if err != nil {
		return err
	}
	g.MarkTainted(sessionID, matched)
	return nil
}

// ServeUnixSocket listens on a Cloud Hypervisor guest-to-host vsock Unix socket (<vsock>_<port>)
// and returns a stop function to cleanly shut down the HTTP server.
func (g *Gateway) ServeUnixSocket(sessionID string, unixSocketPath string) (func(context.Context) error, error) {
	_ = os.Remove(unixSocketPath)
	ln, err := net.Listen("unix", unixSocketPath)
	if err != nil {
		return nil, fmt.Errorf("listen gateway unix socket %s: %w", unixSocketPath, err)
	}
	_ = os.Chmod(unixSocketPath, 0o666)

	baseCtx, cancelBase := context.WithCancel(context.Background())
	srv := &http.Server{
		Handler:           g.HTTPHandler(sessionID),
		ReadHeaderTimeout: 10 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return baseCtx },
	}
	go func() {
		_ = srv.Serve(ln)
	}()

	stop := func(ctx context.Context) error {
		cancelBase()
		shutCtx := ctx
		var cancelShut context.CancelFunc
		if shutCtx == nil {
			shutCtx = context.Background()
		}
		if _, hasDeadline := shutCtx.Deadline(); !hasDeadline {
			shutCtx, cancelShut = context.WithTimeout(shutCtx, 250*time.Millisecond)
			defer cancelShut()
		}
		err := srv.Shutdown(shutCtx)
		if err != nil {
			_ = srv.Close()
		}
		_ = os.Remove(unixSocketPath)
		return err
	}
	return stop, nil
}

// HTTPHandler handles both standard HTTP proxy requests (http://host/path)
// and TLS-upgraded reverse-proxy paths (/https/<host>/<path>, /http/<host>/<path>).
// When SessionResolver is configured, every request must present a valid per-Box session
// credential via Proxy-Authorization or a /box/<token>/... path prefix (fail closed).
func (g *Gateway) HTTPHandler(sessionID string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		resolver := g.SessionResolver
		g.mu.Unlock()

		effectiveBoxID := sessionID
		outboxKey := sessionID
		var sessionTaint func() (int, error)
		targetReq := r
		if resolver != nil {
			info, strippedReq, err := resolveScopedSession(r, resolver)
			if err != nil {
				g.recordEvent("", r.Method, bestEffortAuditHost(r), 0, DecisionHostDeny, "invalid or missing box proxy credential")
				http.Error(w, g.scrubSecrets(err.Error()), http.StatusForbidden)
				return
			}
			effectiveBoxID = info.BoxID
			outboxKey = info.SessionKey
			if outboxKey == "" {
				outboxKey = info.BoxID
			}
			sessionTaint = info.Taint
			targetReq = strippedReq
		}

		targetURL, err := resolveTargetURL(targetReq)
		if err != nil {
			http.Error(w, "bad target URL: "+err.Error(), http.StatusBadRequest)
			return
		}

		outReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), r.Body)
		if err != nil {
			http.Error(w, "build upstream request: "+err.Error(), http.StatusBadRequest)
			return
		}
		outReq.ContentLength = r.ContentLength
		copyHeaders(outReq.Header, r.Header)

		host := strings.ToLower(targetURL.Hostname())
		resp, err := g.forwardWithTaint(outboxKey, effectiveBoxID, outReq, g.inferenceHosts[host], sessionTaint)
		if err != nil {
			status := http.StatusBadGateway
			switch {
			case errors.Is(err, ErrBodyTooLarge):
				status = http.StatusRequestEntityTooLarge
			case errors.Is(err, ErrOutboxFull):
				status = http.StatusTooManyRequests
			case errors.Is(err, ErrHostNotAllowed),
				errors.Is(err, ErrSecretLeakRisk),
				errors.Is(err, ErrTaintDisclosureBlocked),
				errors.Is(err, ErrApprovalDenied),
				errors.Is(err, ErrApprovalTimeout),
				errors.Is(err, ErrProxyAuthRequired):
				status = http.StatusForbidden
			}
			http.Error(w, g.scrubSecrets(err.Error()), status)
			return
		}
		defer resp.Body.Close()

		copyHeaders(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	})
}

// Forward inspects an outbound VM request. Read and inference requests to allowlisted hosts receive
// dynamic secret injection; non-inference write requests are staged in the session Outbox.
func (g *Gateway) Forward(sessionID string, req *http.Request, isModelInference bool) (*http.Response, error) {
	return g.forwardWithTaint(sessionID, sessionID, req, isModelInference, nil)
}

func (g *Gateway) checkTaint(outboxKey, boxID, method, auditHost, host string, sessionTaint func() (int, error)) (int, error) {
	g.mu.Lock()
	taintSources := g.taintedSessions[boxID]
	if len(taintSources) == 0 && outboxKey != "" && outboxKey != boxID {
		taintSources = g.taintedSessions[outboxKey]
	}
	taintOK := g.taintAllowedHosts[host]
	taintFn := g.TaintWatermark
	g.mu.Unlock()
	liveTaint := 0
	if sessionTaint != nil {
		lvl, err := sessionTaint()
		if err != nil {
			g.recordEvent(boxID, method, auditHost, 0, DecisionHostDeny, "box proxy session revoked")
			return 0, fmt.Errorf("%w: session taint lookup failed", ErrProxyAuthRequired)
		}
		liveTaint = lvl
	} else if taintFn != nil {
		liveTaint = taintFn(boxID)
	}
	effectiveTaint := liveTaint
	if effectiveTaint == 0 && len(taintSources) > 0 {
		effectiveTaint = 2
	}
	if (len(taintSources) > 0 || liveTaint > 0) && !taintOK {
		g.recordEvent(boxID, method, auditHost, effectiveTaint, DecisionTaintBlock, "tainted box blocked from host")
		return effectiveTaint, fmt.Errorf("%w: host=%s tainted_by=%v live_watermark=%d", ErrTaintDisclosureBlocked, host, taintSources, liveTaint)
	}
	return effectiveTaint, nil
}

func (g *Gateway) forwardWithTaint(outboxKey, boxID string, req *http.Request, isModelInference bool, sessionTaint func() (int, error)) (*http.Response, error) {
	if outboxKey == "" {
		outboxKey = boxID
	}
	host := strings.ToLower(req.URL.Hostname())
	auditHost := safeAuditHost(req.URL)

	// Always check secret leak rules BEFORE anything else (even on staged writes).
	outReq := req.Clone(req.Context())
	outReq.RequestURI = ""
	if err := g.validateSecrets(outReq, host); err != nil {
		g.recordEvent(boxID, req.Method, auditHost, 0, DecisionHostDeny, "placeholder secret blocked for host")
		return nil, err
	}

	// Enforce data-flow taint boundary (Case 15 & Axiom 3.2): consult BOTH static session taint
	// AND live Gate taint watermark on every outbound request.
	effectiveTaint, err := g.checkTaint(outboxKey, boxID, req.Method, auditHost, host, sessionTaint)
	if err != nil {
		return nil, err
	}

	// Intercept non-inference non-read-only methods (strict GET/HEAD allowlist) into the bounded session Outbox.
	if !isModelInference && !isReadOnlyMethod(req.Method) {
		if !g.allowedReads[host] {
			g.recordEvent(boxID, req.Method, auditHost, effectiveTaint, DecisionHostDeny, "host not in allowlist")
			return nil, fmt.Errorf("%w: %s", ErrHostNotAllowed, host)
		}
		g.mu.Lock()
		queued := len(g.staged[outboxKey])
		g.mu.Unlock()
		if queued >= maxOutboxItemsPerSession {
			g.recordEvent(boxID, req.Method, auditHost, effectiveTaint, DecisionHostDeny, "outbox queue full")
			return nil, fmt.Errorf("%w: session=%s limit=%d", ErrOutboxFull, outboxKey, maxOutboxItemsPerSession)
		}
		bodyBytes, err := readAndRestoreBodyLimited(req, maxOutboxBodyBytes)
		if err != nil {
			if errors.Is(err, ErrBodyTooLarge) {
				g.recordEvent(boxID, req.Method, auditHost, effectiveTaint, DecisionHostDeny, "request body too large")
			}
			return nil, err
		}
		sum := sha256.Sum256(bodyBytes)
		action := wal.StagedAction{
			ID:         fmt.Sprintf("outbox-%d", time.Now().UnixNano()),
			Method:     req.Method,
			TargetHost: host,
			TargetPath: req.URL.Path,
			PayloadSum: hex.EncodeToString(sum[:]),
			CreatedAt:  time.Now().UTC(),
		}
		g.mu.Lock()
		if len(g.staged[outboxKey]) >= maxOutboxItemsPerSession {
			g.mu.Unlock()
			g.recordEvent(boxID, req.Method, auditHost, effectiveTaint, DecisionHostDeny, "outbox queue full")
			return nil, fmt.Errorf("%w: session=%s limit=%d", ErrOutboxFull, outboxKey, maxOutboxItemsPerSession)
		}
		g.staged[outboxKey] = append(g.staged[outboxKey], bufferedOutboxItem{
			boxID:   boxID,
			action:  action,
			rawURL:  req.URL.String(),
			headers: req.Header.Clone(),
			body:    append([]byte(nil), bodyBytes...),
		})
		g.mu.Unlock()

		g.recordEvent(boxID, req.Method, auditHost, effectiveTaint, DecisionApprovalHold, "write staged in outbox")
		return &http.Response{
			StatusCode: http.StatusAccepted,
			Status:     "202 Staged in Outbox",
			Body:       io.NopCloser(strings.NewReader(`{"status":"staged_in_outbox"}`)),
			Header:     http.Header{"Content-Type": []string{"application/json"}},
		}, nil
	}

	if !g.allowedReads[host] {
		if g.Broker != nil {
			g.recordEvent(boxID, req.Method, auditHost, effectiveTaint, DecisionApprovalHold, "awaiting operator egress approval")
			scopeKey := outboxKey
			if g.ApprovalScopeKey != "" {
				scopeKey = g.ApprovalScopeKey
			}
			allowed, err := g.Broker.RequestWithScope(req.Context(), scopeKey, boxID, req.Method, host, req.URL.Path, "host not in allowlist")
			if err != nil || !allowed {
				denyReason := "operator denied egress"
				if errors.Is(err, ErrApprovalTimeout) {
					denyReason = "egress approval timed out"
				} else if err != nil && !errors.Is(err, ErrApprovalDenied) {
					denyReason = "egress approval canceled"
				}
				g.recordEvent(boxID, req.Method, auditHost, effectiveTaint, DecisionHostDeny, denyReason)
				return nil, fmt.Errorf("%w: %s (%v)", ErrHostNotAllowed, host, err)
			}
			// Re-verify session validity and live taint after the ApprovalBroker hold window
			// before injecting secrets or forwarding upstream.
			refreshedTaint, taintErr := g.checkTaint(outboxKey, boxID, req.Method, auditHost, host, sessionTaint)
			if taintErr != nil {
				return nil, taintErr
			}
			effectiveTaint = refreshedTaint
		} else {
			g.recordEvent(boxID, req.Method, auditHost, effectiveTaint, DecisionHostDeny, "host not in allowlist")
			return nil, fmt.Errorf("%w: %s", ErrHostNotAllowed, host)
		}
	}

	if g.injectSecrets(outReq, host) {
		g.recordEvent(boxID, req.Method, auditHost, effectiveTaint, DecisionPhantomInject, "")
	} else {
		g.recordEvent(boxID, req.Method, auditHost, effectiveTaint, DecisionAllow, "")
	}
	return g.client.Do(outReq)
}

func (g *Gateway) validateSecrets(req *http.Request, host string) error {
	scheme := strings.ToLower(req.URL.Scheme)
	port := req.URL.Port()
	nonLoopback := !isLoopbackProxyHost(host)

	for _, rule := range g.rules {
		for k, vals := range req.Header {
			if !strings.EqualFold(k, rule.HeaderName) {
				continue
			}
			for _, val := range vals {
				if val == "" || !strings.Contains(val, rule.Placeholder) {
					continue
				}
				if !rule.AllowedHosts[host] {
					return fmt.Errorf("%w: header=%s host=%s", ErrSecretLeakRisk, rule.HeaderName, host)
				}
				if nonLoopback && (scheme != "https" || (port != "" && port != "443")) {
					return fmt.Errorf("%w: header=%s host=%s requires https on port 443 (got %s://%s)", ErrSecretLeakRisk, rule.HeaderName, host, scheme, req.URL.Host)
				}
			}
		}
	}
	return nil
}

func (g *Gateway) injectSecrets(req *http.Request, host string) bool {
	injected := false
	for _, rule := range g.rules {
		if !rule.AllowedHosts[host] {
			continue
		}
		for k, vals := range req.Header {
			if !strings.EqualFold(k, rule.HeaderName) {
				continue
			}
			changed := false
			updated := make([]string, len(vals))
			for i, val := range vals {
				if strings.Contains(val, rule.Placeholder) {
					updated[i] = strings.ReplaceAll(val, rule.Placeholder, rule.RealValue)
					changed = true
				} else {
					updated[i] = val
				}
			}
			if changed {
				req.Header[k] = updated
				injected = true
			}
		}
	}
	return injected
}

func (g *Gateway) recordEvent(boxID, method, host string, taintLevel int, decision, reason string) {
	g.mu.Lock()
	ring := g.Events
	g.mu.Unlock()
	if ring == nil {
		return
	}
	ring.Record(GateEvent{
		BoxID:      boxID,
		Method:     safeAuditMethod(method),
		Host:       host,
		TaintLevel: taintLevel,
		Decision:   decision,
		Reason:     g.scrubSecrets(reason),
	})
}

func bestEffortAuditHost(r *http.Request) string {
	if r == nil || r.URL == nil {
		return ""
	}
	if r.URL.IsAbs() && !isLoopbackProxyHost(r.URL.Hostname()) {
		return safeAuditHost(r.URL)
	}
	p := strings.TrimPrefix(r.URL.Path, "/")
	parts := strings.Split(p, "/")
	if len(parts) >= 4 && parts[0] == "box" && (parts[2] == "http" || parts[2] == "https") {
		cand := strings.ToLower(strings.TrimSpace(parts[3]))
		if validateProxyTargetHost(cand) == nil {
			return cand
		}
		return ""
	}
	if len(parts) >= 2 && (parts[0] == "http" || parts[0] == "https") {
		cand := strings.ToLower(strings.TrimSpace(parts[1]))
		if validateProxyTargetHost(cand) == nil {
			return cand
		}
	}
	return ""
}

func (g *Gateway) scrubSecrets(msg string) string {
	for _, rule := range g.rules {
		if rule.RealValue != "" && strings.Contains(msg, rule.RealValue) {
			msg = strings.ReplaceAll(msg, rule.RealValue, "[REDACTED]")
		}
	}
	return msg
}

// Pending returns staged external write actions for a session.
func (g *Gateway) Pending(sessionID string) []wal.StagedAction {
	g.mu.Lock()
	defer g.mu.Unlock()
	src := g.staged[sessionID]
	out := make([]wal.StagedAction, len(src))
	for i, item := range src {
		out[i] = item.action
	}
	return out
}

// PendingOutbox returns redacted views of staged HTTP writes, optionally scoped to sessionKeys
// and/or filtered to boxID, sorted oldest-first by CreatedAt (tie-break by ID).
func (g *Gateway) PendingOutbox(sessionKeys map[string]bool, boxID string) []StagedOutboxItem {
	g.mu.Lock()
	out := make([]StagedOutboxItem, 0)
	for sessKey, items := range g.staged {
		if sessionKeys != nil && !sessionKeys[sessKey] {
			continue
		}
		for _, item := range items {
			itemBoxID := item.boxID
			if itemBoxID == "" {
				itemBoxID = sessKey
			}
			if boxID != "" && itemBoxID != boxID {
				continue
			}
			out = append(out, StagedOutboxItem{
				ID:            item.action.ID,
				BoxID:         itemBoxID,
				SessionKey:    sessKey,
				Method:        item.action.Method,
				TargetHost:    item.action.TargetHost,
				TargetPath:    item.action.TargetPath,
				PayloadSHA256: item.action.PayloadSum,
				CreatedAt:     item.action.CreatedAt,
			})
		}
	}
	g.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

// CancelOutboxAction removes a staged HTTP write by actionID strictly within allowed sessionKeys
// (or any session if sessionKeys == nil). Returns true iff a matching item was removed.
func (g *Gateway) CancelOutboxAction(sessionKeys map[string]bool, actionID string) bool {
	if actionID == "" {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for sessKey, items := range g.staged {
		if sessionKeys != nil && !sessionKeys[sessKey] {
			continue
		}
		for idx, item := range items {
			if item.action.ID == actionID {
				rest := make([]bufferedOutboxItem, 0, len(items)-1)
				rest = append(rest, items[:idx]...)
				rest = append(rest, items[idx+1:]...)
				if len(rest) == 0 {
					delete(g.staged, sessKey)
				} else {
					g.staged[sessKey] = rest
				}
				return true
			}
		}
	}
	return false
}

// FlushOne replays a single staged Outbox action by ID and returns the upstream HTTP status receipt.
// Callers persist WAL Point-A (IN_FLIGHT) before calling FlushOne and record DISPATCHED/FAILED after.
func (g *Gateway) FlushOne(ctx context.Context, sessionID string, actionID string) (int, error) {
	g.mu.Lock()
	items := g.staged[sessionID]
	var (
		found bufferedOutboxItem
		ok    bool
		rest  []bufferedOutboxItem
	)
	for _, it := range items {
		if !ok && it.action.ID == actionID {
			found = it
			ok = true
			continue
		}
		rest = append(rest, it)
	}
	if ok {
		if len(rest) == 0 {
			delete(g.staged, sessionID)
		} else {
			g.staged[sessionID] = rest
		}
	}
	g.mu.Unlock()

	if !ok {
		return 0, fmt.Errorf("outbox action %s missing from host buffer", actionID)
	}
	replayReq, err := http.NewRequestWithContext(ctx, found.action.Method, found.rawURL, bytes.NewReader(found.body))
	if err != nil {
		return 0, fmt.Errorf("build replay request %s: %w", actionID, err)
	}
	copyHeaders(replayReq.Header, found.headers)
	host := strings.ToLower(replayReq.URL.Hostname())
	if err := g.validateSecrets(replayReq, host); err != nil {
		return 0, err
	}
	g.injectSecrets(replayReq, host)
	resp, err := g.client.Do(replayReq)
	if err != nil {
		return 0, fmt.Errorf("outbox replay %s -> %s failed: %w", actionID, host, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode >= 400 {
		return resp.StatusCode, fmt.Errorf("outbox replay %s rejected by upstream: HTTP %d", actionID, resp.StatusCode)
	}
	return resp.StatusCode, nil
}

// Flush replays the authorized staged external write actions to real upstream targets
// with allowlisted secret injection, clearing the queue once dispatched.
func (g *Gateway) Flush(ctx context.Context, sessionID string, authorized []wal.StagedAction) error {
	for _, act := range authorized {
		if _, err := g.FlushOne(ctx, sessionID, act.ID); err != nil {
			return err
		}
	}
	return nil
}

// Drop discards staged Outbox actions when a session rolls back.
func (g *Gateway) Drop(sessionID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.staged, sessionID)
}

func resolveTargetURL(r *http.Request) (*url.URL, error) {
	// Case 1: Reverse-proxy path (/https/<host[:port]>/<path> or /http/<host[:port]>/<path>),
	// even if the client sent an absolute proxy URL pointing at our own loopback gateway.
	isLoopbackReverse := r.URL.IsAbs() && isLoopbackProxyHost(r.URL.Hostname()) &&
		(r.URL.Port() == "8080" || hasReverseProxyPrefix(r.URL.Path))
	if !r.URL.IsAbs() || isLoopbackReverse {
		rawEscaped := r.URL.EscapedPath()
		if rawEscaped == "" {
			rawEscaped = r.URL.Path
		}
		rawTrimmed := strings.TrimPrefix(rawEscaped, "/")
		rawParts := strings.SplitN(rawTrimmed, "/", 3)
		if len(rawParts) < 2 || (rawParts[0] != "https" && rawParts[0] != "http") {
			return nil, fmt.Errorf("expected absolute proxy URL or /https/<host>/<path>, got %q", r.URL.Path)
		}
		rawHost := rawParts[1]
		if strings.Contains(rawHost, "%") {
			return nil, fmt.Errorf("invalid percent-encoded host %q", rawHost)
		}

		trimmed := strings.TrimPrefix(r.URL.Path, "/")
		parts := strings.SplitN(trimmed, "/", 3)
		if len(parts) < 2 || (parts[0] != "https" && parts[0] != "http") {
			return nil, fmt.Errorf("expected absolute proxy URL or /https/<host>/<path>, got %q", r.URL.Path)
		}
		scheme := parts[0]
		host := parts[1]
		if err := validateProxyTargetHost(host); err != nil {
			return nil, err
		}

		rawRest := "/"
		if len(rawParts) == 3 {
			rawRest = "/" + rawParts[2]
		}
		rest := "/"
		if len(parts) == 3 {
			rest = "/" + parts[2]
		}
		if err := validateProxyTargetPath(rawRest, rest); err != nil {
			return nil, err
		}

		raw := fmt.Sprintf("%s://%s%s", scheme, host, rawRest)
		if r.URL.RawQuery != "" {
			raw += "?" + r.URL.RawQuery
		}
		parsed, err := url.Parse(raw)
		if err != nil {
			return nil, err
		}
		if parsed.User != nil || parsed.Host != host || parsed.Hostname() == "" {
			return nil, fmt.Errorf("malformed proxy target host %q", host)
		}
		return parsed, nil
	}

	// Case 2: Standard HTTP proxy request (e.g. GET http://example.com/path)
	if r.URL.Scheme != "http" && r.URL.Scheme != "https" {
		return nil, fmt.Errorf("unsupported proxy scheme %q", r.URL.Scheme)
	}
	if r.URL.User != nil {
		return nil, fmt.Errorf("userinfo not permitted in proxy target URL")
	}
	if err := validateProxyTargetHost(r.URL.Host); err != nil {
		return nil, err
	}
	return r.URL, nil
}

func isLoopbackProxyHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func hasReverseProxyPrefix(p string) bool {
	return p == "/https" || strings.HasPrefix(p, "/https/") ||
		p == "/http" || strings.HasPrefix(p, "/http/")
}

func validateProxyTargetHost(host string) error {
	if host == "" || host == "." || host == ".." {
		return fmt.Errorf("empty or traversal target host %q", host)
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c <= 0x20 || c >= 0x7f {
			return fmt.Errorf("target host contains whitespace or control character")
		}
		switch c {
		case '@', '/', '\\', '?', '#', '%':
			return fmt.Errorf("target host contains disallowed character %q", c)
		}
	}
	hostname := host
	if strings.HasPrefix(host, "[") {
		if strings.HasSuffix(host, "]") {
			hostname = host[1 : len(host)-1]
			if net.ParseIP(hostname) == nil {
				return fmt.Errorf("invalid IPv6 target host %q", host)
			}
			return nil
		}
		h, p, err := net.SplitHostPort(host)
		if err != nil {
			return fmt.Errorf("invalid IPv6 host:port %q", host)
		}
		if err := validateProxyPort(p); err != nil {
			return err
		}
		if net.ParseIP(h) == nil {
			return fmt.Errorf("invalid IPv6 target host %q", host)
		}
		return nil
	}
	if strings.Contains(host, ":") {
		h, p, err := net.SplitHostPort(host)
		if err != nil {
			return fmt.Errorf("invalid host:port %q", host)
		}
		if err := validateProxyPort(p); err != nil {
			return err
		}
		hostname = h
	}
	if hostname == "" {
		return fmt.Errorf("empty target hostname in %q", host)
	}
	if net.ParseIP(hostname) != nil {
		return nil
	}
	if len(hostname) > 253 || strings.HasPrefix(hostname, ".") || strings.HasSuffix(hostname, ".") {
		return fmt.Errorf("invalid target hostname %q", hostname)
	}
	labels := strings.Split(hostname, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("invalid hostname label in %q", hostname)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
				return fmt.Errorf("invalid character in target hostname %q", hostname)
			}
		}
	}
	return nil
}

func validateProxyPort(port string) error {
	if port == "" {
		return fmt.Errorf("empty port in target host")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("invalid port %q", port)
	}
	return nil
}

func validateProxyTargetPath(rawPath, decodedPath string) error {
	for _, p := range []string{rawPath, decodedPath} {
		for i := 0; i < len(p); i++ {
			c := p[i]
			if c < 0x20 || c == 0x7f || c == '\\' {
				return fmt.Errorf("target path contains disallowed character")
			}
		}
		for _, seg := range strings.Split(p, "/") {
			lower := strings.ToLower(seg)
			if seg == ".." || lower == "%2e%2e" || lower == ".%2e" || lower == "%2e." {
				return fmt.Errorf("path traversal segment %q not permitted", seg)
			}
		}
	}
	return nil
}

func resolveScopedSession(r *http.Request, resolver func(string) (SessionInfo, bool)) (SessionInfo, *http.Request, error) {
	headerUser, headerCred, err := extractProxyAuthHeader(r.Header)
	if err != nil {
		return SessionInfo{}, nil, err
	}
	pathCred, targetReq, err := stripBoxSessionPath(r)
	if err != nil {
		return SessionInfo{}, nil, err
	}
	if headerCred == "" && pathCred == "" {
		return SessionInfo{}, nil, fmt.Errorf("%w: missing credential", ErrProxyAuthRequired)
	}
	if headerCred != "" && pathCred != "" && subtle.ConstantTimeCompare([]byte(headerCred), []byte(pathCred)) != 1 {
		return SessionInfo{}, nil, fmt.Errorf("%w: conflicting credentials", ErrProxyAuthRequired)
	}
	cred := headerCred
	if cred == "" {
		cred = pathCred
	}
	if err := validateProxySessionToken(cred); err != nil {
		return SessionInfo{}, nil, err
	}
	info, ok := resolver(cred)
	if !ok || strings.TrimSpace(info.BoxID) == "" {
		return SessionInfo{}, nil, fmt.Errorf("%w: unknown or revoked session", ErrProxyAuthRequired)
	}
	if headerUser != "" && headerUser != "bole" && headerUser != info.BoxID {
		return SessionInfo{}, nil, fmt.Errorf("%w: proxy user mismatch", ErrProxyAuthRequired)
	}
	return info, targetReq, nil
}

func extractProxyAuthHeader(h http.Header) (user, cred string, err error) {
	var vals []string
	for k, vs := range h {
		if strings.EqualFold(k, "Proxy-Authorization") {
			vals = append(vals, vs...)
		}
	}
	if len(vals) == 0 {
		return "", "", nil
	}
	if len(vals) > 1 {
		return "", "", fmt.Errorf("%w: multiple Proxy-Authorization headers", ErrProxyAuthRequired)
	}
	raw := strings.TrimSpace(vals[0])
	scheme, rest, ok := strings.Cut(raw, " ")
	if !ok {
		return "", "", fmt.Errorf("%w: malformed Proxy-Authorization header", ErrProxyAuthRequired)
	}
	rest = strings.TrimSpace(rest)
	switch {
	case strings.EqualFold(scheme, "Basic"):
		decoded, decErr := base64.StdEncoding.DecodeString(rest)
		if decErr != nil {
			return "", "", fmt.Errorf("%w: invalid Basic Proxy-Authorization encoding", ErrProxyAuthRequired)
		}
		u, p, hasColon := strings.Cut(string(decoded), ":")
		if !hasColon || p == "" {
			return "", "", fmt.Errorf("%w: malformed Basic Proxy-Authorization payload", ErrProxyAuthRequired)
		}
		return u, p, nil
	case strings.EqualFold(scheme, "Bearer"):
		if rest == "" {
			return "", "", fmt.Errorf("%w: empty Bearer Proxy-Authorization token", ErrProxyAuthRequired)
		}
		return "", rest, nil
	default:
		return "", "", fmt.Errorf("%w: unsupported Proxy-Authorization scheme", ErrProxyAuthRequired)
	}
}

func stripBoxSessionPath(r *http.Request) (string, *http.Request, error) {
	if r == nil || r.URL == nil {
		return "", r, nil
	}
	rawEscaped := r.URL.EscapedPath()
	if rawEscaped == "" {
		rawEscaped = r.URL.Path
	}
	isBoxPrefix := rawEscaped == "/box" || strings.HasPrefix(rawEscaped, "/box/")
	if !isBoxPrefix {
		return "", r, nil
	}
	if r.URL.IsAbs() {
		if !isLoopbackProxyHost(r.URL.Hostname()) {
			return "", r, nil
		}
		rawParts := strings.SplitN(strings.TrimPrefix(rawEscaped, "/"), "/", 3)
		if len(rawParts) < 3 || !hasReverseProxyPrefix("/"+rawParts[2]) {
			return "", r, nil
		}
	}

	rawParts := strings.SplitN(strings.TrimPrefix(rawEscaped, "/"), "/", 3)
	if len(rawParts) != 3 || rawParts[0] != "box" || rawParts[1] == "" || rawParts[2] == "" {
		return "", nil, fmt.Errorf("%w: malformed /box session path", ErrProxyAuthRequired)
	}
	token := rawParts[1]
	if err := validateProxySessionToken(token); err != nil {
		return "", nil, err
	}

	pathParts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/"), "/", 3)
	if len(pathParts) != 3 || pathParts[0] != "box" || pathParts[1] != token {
		return "", nil, fmt.Errorf("%w: malformed /box session path", ErrProxyAuthRequired)
	}

	clonedURL := *r.URL
	clonedURL.Path = "/" + pathParts[2]
	if r.URL.RawPath != "" {
		rpParts := strings.SplitN(strings.TrimPrefix(r.URL.RawPath, "/"), "/", 3)
		if len(rpParts) != 3 || rpParts[0] != "box" || rpParts[1] != token {
			return "", nil, fmt.Errorf("%w: malformed /box session path", ErrProxyAuthRequired)
		}
		clonedURL.RawPath = "/" + rpParts[2]
	}
	clonedReq := *r
	clonedReq.URL = &clonedURL
	return token, &clonedReq, nil
}

func validateProxySessionToken(token string) error {
	if token == "" || len(token) > 256 {
		return fmt.Errorf("%w: invalid session credential length", ErrProxyAuthRequired)
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		if c <= 0x20 || c >= 0x7f {
			return fmt.Errorf("%w: invalid character in session credential", ErrProxyAuthRequired)
		}
		switch c {
		case '%', '@', '/', '\\', '?', '#':
			return fmt.Errorf("%w: disallowed character in session credential", ErrProxyAuthRequired)
		}
	}
	return nil
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		if strings.EqualFold(k, "Proxy-Connection") ||
			strings.EqualFold(k, "Proxy-Authorization") ||
			strings.EqualFold(k, "Proxy-Authenticate") ||
			strings.EqualFold(k, "Connection") ||
			strings.EqualFold(k, "Host") {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func isReadOnlyMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet, http.MethodHead:
		return true
	default:
		return false
	}
}

func readAndRestoreBodyLimited(req *http.Request, maxBytes int64) ([]byte, error) {
	if req.Body == nil {
		return nil, nil
	}
	b, err := io.ReadAll(io.LimitReader(req.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxBytes {
		return nil, fmt.Errorf("%w: limit=%d bytes", ErrBodyTooLarge, maxBytes)
	}
	req.Body = io.NopCloser(bytes.NewReader(b))
	return b, nil
}
