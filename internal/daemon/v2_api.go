package daemon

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
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/core"
	"github.com/hi-donzy/aionos/internal/gate"
	"github.com/hi-donzy/aionos/internal/hypervisor"
	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/proxy"
	"github.com/hi-donzy/aionos/internal/ring"
	"github.com/hi-donzy/aionos/internal/tree"
)

// ErrHubClosed is returned when SpineHub is accessed after CloseAll has begun.
var ErrHubClosed = errors.New("daemon: spine hub closed")

// ErrRingConflict is returned when an enrollment attempts to bind a different public key
// to an already-enrolled ring_id.
var ErrRingConflict = errors.New("daemon: ring_id already enrolled with a different public key")

// Ephemeral Gate proxy session bounds and validation errors.
const (
	maxEphemeralGateSessions = 64
	defaultGateSessionTTL    = time.Hour
	maxGateSessionTTL        = 24 * time.Hour
	maxGateSessionBodyBytes  = 1 << 16

	maxGateConnectorsBodyBytes = 64 << 10
	maxGateObserveBodyBytes    = 64 << 10
	maxGateStageBodyBytes      = 1 << 20
)

var (
	ErrInvalidGateSession      = errors.New("daemon: invalid gate session request")
	ErrGateSessionConflict     = errors.New("daemon: gate session id already active")
	ErrTooManyGateSessions     = errors.New("daemon: maximum active ephemeral gate sessions reached")
	ErrNotEphemeralGateSession = errors.New("daemon: cannot revoke non-ephemeral box session")
)

// GateSessionReceipt is returned when an ephemeral Gate proxy session is issued for a wrap subprocess.
type GateSessionReceipt struct {
	SessionID      string    `json:"session_id"`
	Token          string    `json:"token"`
	RepoDir        string    `json:"repo_dir"`
	GateURL        string    `json:"gate_url,omitempty"`
	ExpiresAt      time.Time `json:"expires_at"`
	TTLSeconds     int       `json:"ttl_seconds"`
	TaintWatermark int       `json:"taint_watermark"`
}

func writeHubErr(w http.ResponseWriter, defaultStatus int, err error) {
	if errors.Is(err, ErrHubClosed) {
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	writeError(w, defaultStatus, err.Error())
}

// decodeGateSessionBody strictly decodes a size-bounded JSON request body, rejecting
// malformed JSON, unknown fields, and trailing data.
func decodeGateSessionBody(r *http.Request, dst any) error {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxGateSessionBodyBytes+1))
	if err != nil {
		return err
	}
	if len(raw) > maxGateSessionBodyBytes {
		return errors.New("request body too large")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

// decodeStrictBoundedBody caps r.Body at limit bytes and strictly decodes a single JSON
// object, rejecting unknown fields, malformed JSON, and trailing data. It returns an HTTP
// status code and a fixed static message on failure (never echoing field names or values).
func decodeStrictBoundedBody(w http.ResponseWriter, r *http.Request, limit int64, dst any) (int, string) {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return http.StatusRequestEntityTooLarge, "request body too large"
		}
		return http.StatusBadRequest, "invalid JSON request body"
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return http.StatusRequestEntityTooLarge, "request body too large"
		}
		return http.StatusBadRequest, "invalid JSON request body"
	}
	return 0, ""
}

func verifyBranchHTTPStatus(err error) int {
	switch {
	case errors.Is(err, core.ErrUnknownBox):
		return http.StatusNotFound
	case errors.Is(err, core.ErrBaseMoved),
		errors.Is(err, tree.ErrRevisionConflict),
		errors.Is(err, tree.ErrBaseDriftConflict):
		return http.StatusConflict
	case errors.Is(err, judge.ErrInvalidPinnedRule):
		return http.StatusBadRequest
	case errors.Is(err, tree.ErrUnsafeDiffPath),
		errors.Is(err, judge.ErrInconclusiveRule),
		errors.Is(err, judge.ErrNoIsolatedJudgeRunner):
		return http.StatusUnprocessableEntity
	default:
		return http.StatusInternalServerError
	}
}

type proxyOutboxProvider interface {
	PendingProxyOutbox(boxID string) []proxy.StagedOutboxItem
	CancelProxyOutbox(actionID string) bool
}

type boxProxySession struct {
	token      string
	sessionKey string
	boxID      string
	repoDir    string
	spine      *core.Spine
	workDir    string
	ephemeral  bool
	expiresAt  time.Time // zero value = non-expiring kernel Box session
}

// SpineHub bridges the 7-Module Spine (Ring, Core, Gate, Box, Judge, Tree, Log) into boled.
type SpineHub struct {
	mu                sync.Mutex
	closed            bool
	defaultDir        string
	workRoot          string
	ringsFile         string
	gateURL           string
	gateEvents        *proxy.EventRing
	gateGW            *proxy.Gateway
	hvDriver          hypervisor.Driver
	kernelPath        string
	rootfsPath        string
	kvmPath           string
	vmmBin            string
	policy            proxy.PolicyFile
	defaultConnectors *proxy.PolicyConnectors
	approvals         *proxy.ApprovalBroker
	Images            *tree.ImageRegistry
	spines            map[string]*core.Spine // repoDir -> *core.Spine
	schedulers        map[string]*core.Scheduler
	pairedRings       map[string]ring.PublicIdentity
	boxSessions       map[string]boxProxySession // opaque proxy session token -> bound Box session
	nextSessionSeq    uint64
	pendingEphemeral  int
	onSessionRevoke   func(sessionKey string)
	nowFunc           func() time.Time // optional clock override for deterministic tests
	// Optional test hook invoked after TryAttachBoxGateToken succeeds, outside all locks.
	afterEphemeralAttach func(sessionID, token string)
}

func (h *SpineHub) now() time.Time {
	if h.nowFunc != nil {
		return h.nowFunc()
	}
	return time.Now()
}

// NewSpineHub creates a lazy-initialized multi-workspace v2 Spine registry wired to both Container and KVM MicroVM drivers.
func NewSpineHub(workRoot string, hv hypervisor.Driver, kernelPath, rootfsPath string, pol proxy.PolicyFile, approvals *proxy.ApprovalBroker) *SpineHub {
	if workRoot == "" {
		workRoot = filepath.Join(os.TempDir(), "boled-spines")
	}
	defaultRepo := filepath.Join(workRoot, "default-base")
	_ = os.MkdirAll(defaultRepo, 0o755)
	imgReg, _ := tree.OpenImageRegistry(filepath.Join(workRoot, "images.json"))
	if imgReg != nil && rootfsPath != "" {
		if _, err := os.Stat(rootfsPath); err == nil {
			if _, getErr := imgReg.Get("dev-alpine"); getErr != nil {
				_, _ = imgReg.SealFile("dev-alpine", rootfsPath, []string{"git", "nodejs", "python3", "mini-agent"})
			}
		}
	}
	return &SpineHub{
		defaultDir:  defaultRepo,
		workRoot:    workRoot,
		hvDriver:    hv,
		kernelPath:  kernelPath,
		rootfsPath:  rootfsPath,
		policy:      pol,
		approvals:   approvals,
		Images:      imgReg,
		spines:      make(map[string]*core.Spine),
		schedulers:  make(map[string]*core.Scheduler),
		pairedRings: make(map[string]ring.PublicIdentity),
		boxSessions: make(map[string]boxProxySession),
	}
}

func (h *SpineHub) schedulerFor(repoDir string) (*core.Scheduler, error) {
	sp, err := h.spineFor(repoDir)
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, ErrHubClosed
	}
	if repoDir == "" {
		repoDir = h.defaultDir
	}
	canonDir, _ := canonicalSpineKey(repoDir)
	if h.spines[canonDir] != sp {
		return nil, ErrHubClosed
	}
	if sc, ok := h.schedulers[canonDir]; ok {
		return sc, nil
	}
	sc := core.NewScheduler(sp, filepath.Join(h.workRoot, "snaps"), 30*time.Second)
	sc.Start(5 * time.Second)
	h.schedulers[canonDir] = sc
	return sc, nil
}

func (h *SpineHub) hasMicroVM() bool {
	if h.kernelPath == "" || h.rootfsPath == "" {
		return false
	}
	kvmPath := h.kvmPath
	if kvmPath == "" {
		kvmPath = "/dev/kvm"
	}
	if _, err := os.Stat(kvmPath); err != nil {
		return false
	}
	vmmBin := h.vmmBin
	if vmmBin == "" {
		vmmBin = "cloud-hypervisor"
	}
	if _, err := exec.LookPath(vmmBin); err != nil {
		return false
	}
	_, kErr := os.Stat(h.kernelPath)
	_, rErr := os.Stat(h.rootfsPath)
	return kErr == nil && rErr == nil
}

func (h *SpineHub) containerRootFS() string {
	var candidates []string
	if envRoot := strings.TrimSpace(os.Getenv("BOLE_CONTAINER_ROOTFS")); envRoot != "" {
		candidates = append(candidates, envRoot)
	}
	if h.rootfsPath != "" {
		candidates = append(candidates, filepath.Join(filepath.Dir(h.rootfsPath), "container-rootfs"))
	}
	candidates = append(candidates, "/usr/share/aionos/container-rootfs")
	for _, cand := range candidates {
		if _, err := os.Stat(filepath.Join(cand, "bin", "sh")); err == nil {
			return cand
		}
	}
	return ""
}

func resolvePathWithSymlinkAncestors(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = filepath.Clean(p)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved
	}
	// Walk up to the deepest existing ancestor so a nonexistent repo under a symlinked parent
	// hashes identically before and after Tree creates the directory.
	cur := abs
	var tail []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := make([]string, 0, len(tail)+1)
			parts = append(parts, resolved)
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Join(parts...)
		}
	}
}

func canonicalSpineKey(repoDir string) (string, string) {
	canon := resolvePathWithSymlinkAncestors(repoDir)
	sum := sha256.Sum256([]byte(canon))
	return canon, hex.EncodeToString(sum[:8])
}

// SetGateURL configures the host loopback Gate phantom-key proxy URL propagated into Spines and Box specs.
func (h *SpineHub) SetGateURL(gateURL string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.gateURL = strings.TrimSpace(gateURL)
}

// GateURL returns the configured host loopback Gate proxy URL (empty when disabled).
func (h *SpineHub) GateURL() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.gateURL
}

// SetGateEvents attaches the bounded Gate proxy egress audit ring exposed via GET /v2/gate/events.
func (h *SpineHub) SetGateEvents(events *proxy.EventRing) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.gateEvents = events
}

// GateEvents returns the attached Gate proxy egress audit ring (nil when proxy is disabled).
func (h *SpineHub) GateEvents() *proxy.EventRing {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.gateEvents
}

// SetGateGateway attaches the loopback Gate HTTP proxy gateway for scoped proxy Outbox visibility and cancel.
func (h *SpineHub) SetGateGateway(gw *proxy.Gateway) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.gateGW = gw
}

// GateGateway returns the attached loopback Gate HTTP proxy gateway (nil when proxy is disabled).
func (h *SpineHub) GateGateway() *proxy.Gateway {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.gateGW
}

// SetPolicy updates the host egress/taint policy enforced by this SpineHub.
func (h *SpineHub) SetPolicy(pol proxy.PolicyFile) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.policy = pol
}

// SetDefaultConnectors stores declarative host-vault connectors and registers any missing
// connectors on already-open Spines without overriding explicitly registered ones.
func (h *SpineHub) SetDefaultConnectors(conns *proxy.PolicyConnectors) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.defaultConnectors = conns
	if conns == nil {
		return
	}
	for _, sp := range h.spines {
		h.applyDefaultConnectorsLocked(sp)
	}
}

// ListDefaultConnectors returns redacted summaries of the hub's declarative policy connectors.
func (h *SpineHub) ListDefaultConnectors() []gate.ConnectorSummary {
	h.mu.Lock()
	conns := h.defaultConnectors
	h.mu.Unlock()

	out := make([]gate.ConnectorSummary, 0, 5)
	if conns == nil {
		return out
	}
	if conns.Email != nil {
		sum := gate.NewEmailConnector(policyEmailToGateConfig(conns.Email)).Summary()
		sum.Source = "policy"
		out = append(out, sum)
	}
	if conns.Git != nil {
		sum := gate.NewGitConnector(policyGitToGateConfig(conns.Git)).Summary()
		sum.Source = "policy"
		out = append(out, sum)
	}
	if conns.GitHub != nil {
		sum := gate.NewGitHubConnector(policyGitHubToGateConfig(conns.GitHub)).Summary()
		sum.Source = "policy"
		out = append(out, sum)
	}
	if conns.SSH != nil {
		sum := gate.NewSSHConnector(policySSHToGateConfig(conns.SSH), nil).Summary()
		sum.Source = "policy"
		out = append(out, sum)
	}
	if conns.Webhook != nil {
		sum := gate.NewWebhookConnector(policyWebhookToGateConfig(conns.Webhook)).Summary()
		sum.Source = "policy"
		out = append(out, sum)
	}
	return out
}

func (h *SpineHub) applyDefaultConnectorsLocked(sp *core.Spine) {
	if sp == nil || sp.Gate == nil || h.defaultConnectors == nil {
		return
	}
	existing := make(map[string]bool)
	for _, sum := range sp.Gate.ListConnectors() {
		existing[sum.Name] = true
	}
	if h.defaultConnectors.Git != nil && !existing["git"] {
		sp.Gate.RegisterConnector(gate.NewGitConnector(policyGitToGateConfig(h.defaultConnectors.Git)))
	}
	if h.defaultConnectors.SSH != nil && !existing["ssh"] {
		sp.Gate.RegisterConnector(gate.NewSSHConnector(policySSHToGateConfig(h.defaultConnectors.SSH), nil))
	}
	if h.defaultConnectors.Email != nil && !existing["email"] {
		sp.Gate.RegisterConnector(gate.NewEmailConnector(policyEmailToGateConfig(h.defaultConnectors.Email)))
	}
	if h.defaultConnectors.GitHub != nil && !existing["github"] {
		sp.Gate.RegisterConnector(gate.NewGitHubConnector(policyGitHubToGateConfig(h.defaultConnectors.GitHub)))
	}
	if h.defaultConnectors.Webhook != nil && !existing["webhook"] {
		sp.Gate.RegisterConnector(gate.NewWebhookConnector(policyWebhookToGateConfig(h.defaultConnectors.Webhook)))
	}
}

func policyGitToGateConfig(g *proxy.PolicyGitConnector) gate.GitConfig {
	return gate.GitConfig{
		AllowedRemotes:  append([]string(nil), g.AllowedRemotes...),
		AllowedBranches: append([]string(nil), g.AllowedBranches...),
		Token:           g.Token,
		SSHIdentityFile: g.SSHIdentityFile,
		AuthorName:      g.AuthorName,
		AuthorEmail:     g.AuthorEmail,
		PublicRepo:      g.PublicRepo,
		DefaultTaint:    g.DefaultTaint,
	}
}

func policySSHToGateConfig(s *proxy.PolicySSHConnector) gate.SSHConfig {
	return gate.SSHConfig{
		IdentityFile:     s.IdentityFile,
		DefaultUser:      s.DefaultUser,
		AllowedHosts:     append([]string(nil), s.AllowedHosts...),
		ReadOnlyPrefixes: append([]string(nil), s.ReadOnlyPrefixes...),
		Timeout:          time.Duration(s.TimeoutSeconds) * time.Second,
	}
}

func policyEmailToGateConfig(e *proxy.PolicyEmailConnector) gate.EmailConfig {
	return gate.EmailConfig{
		SMTPHost:          e.SMTPHost,
		SMTPPort:          e.SMTPPort,
		Username:          e.Username,
		Password:          e.Password,
		From:              e.From,
		UseTLS:            e.UseTLS,
		AllowedRecipients: append([]string(nil), e.AllowedRecipients...),
		MailboxDir:        e.MailboxDir,
		SensitiveKeywords: append([]string(nil), e.SensitiveKeywords...),
	}
}

func policyGitHubToGateConfig(g *proxy.PolicyGitHubConnector) gate.GitHubConfig {
	return gate.GitHubConfig{
		APIBaseURL:     g.APIBaseURL,
		AllowedRepos:   append([]string(nil), g.AllowedRepos...),
		Token:          g.Token,
		DefaultTaint:   g.DefaultTaint,
		TimeoutSeconds: g.TimeoutSeconds,
	}
}

func policyWebhookToGateConfig(w *proxy.PolicyWebhookConnector) gate.WebhookConfig {
	return gate.WebhookConfig{
		AllowedURLPrefixes: append([]string(nil), w.AllowedURLPrefixes...),
		AllowedMethods:     append([]string(nil), w.AllowedMethods...),
		Secret:             w.Secret,
		AuthHeader:         w.AuthHeader,
		AuthToken:          w.AuthToken,
		DefaultTaint:       w.DefaultTaint,
		TimeoutSeconds:     w.TimeoutSeconds,
	}
}

// MaxLiveTaint returns the highest live taint watermark across all active Spines in this hub,
// including fail-closed workspace TaintedPaths matching when configured in policy.
func (h *SpineHub) MaxLiveTaint() int {
	if h == nil {
		return 0
	}
	h.mu.Lock()
	pol := h.policy
	spines := make([]*core.Spine, 0, len(h.spines))
	for _, sp := range h.spines {
		if sp != nil {
			spines = append(spines, sp)
		}
	}
	h.mu.Unlock()

	maxTaint := 0
	for _, sp := range spines {
		if level := sp.MaxLiveTaint(); level > maxTaint {
			maxTaint = level
		}
		if len(pol.TaintedPaths) == 0 {
			continue
		}
		if sp.Tree != nil {
			if matched, err := pol.MatchWorkspaceTaintedPaths(sp.Tree.BaseDir()); err != nil || len(matched) > 0 {
				if gate.TaintConfidential > maxTaint {
					maxTaint = gate.TaintConfidential
				}
			}
		}
		for _, wd := range sp.ActiveBoxWorkDirs() {
			if matched, err := pol.MatchWorkspaceTaintedPaths(wd); err != nil || len(matched) > 0 {
				if gate.TaintConfidential > maxTaint {
					maxTaint = gate.TaintConfidential
				}
			}
		}
	}
	return maxTaint
}

func (h *SpineHub) issueBoxTokenForCanon(canonDir string, sp *core.Spine, boxID, workDir string) string {
	boxID = strings.TrimSpace(boxID)
	if boxID == "" || sp == nil {
		return ""
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return ""
	}
	if h.boxSessions == nil {
		h.boxSessions = make(map[string]boxProxySession)
	}
	var token string
	for {
		cand := "bxs_" + randomHex(24)
		if _, exists := h.boxSessions[cand]; !exists {
			token = cand
			break
		}
	}
	h.nextSessionSeq++
	sessionKey := fmt.Sprintf("sess-%d", h.nextSessionSeq)
	h.boxSessions[token] = boxProxySession{
		token:      token,
		sessionKey: sessionKey,
		boxID:      boxID,
		repoDir:    canonDir,
		spine:      sp,
		workDir:    workDir,
	}
	return token
}

// SetOnSessionRevoke registers a callback invoked with the non-secret sessionKey
// whenever a Box proxy session is revoked or the SpineHub closes (used to drop Gateway.staged).
func (h *SpineHub) SetOnSessionRevoke(fn func(sessionKey string)) {
	h.mu.Lock()
	h.onSessionRevoke = fn
	h.mu.Unlock()
}

// ActiveProxySessionCount returns the number of currently active Box proxy sessions.
func (h *SpineHub) ActiveProxySessionCount() int {
	if h == nil {
		return 0
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.boxSessions)
}

// IssueProxySession mints an opaque per-Box proxy session credential bound strictly to (repoDir, boxID).
// Discarding or pruning boxID automatically revokes the credential.
func (h *SpineHub) IssueProxySession(repoDir, boxID string) (string, error) {
	boxID = strings.TrimSpace(boxID)
	if boxID == "" {
		return "", errors.New("daemon: boxID is required to issue proxy session")
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return "", ErrHubClosed
	}
	if repoDir == "" {
		repoDir = h.defaultDir
	}
	canonDir, _ := canonicalSpineKey(repoDir)
	sp, ok := h.spines[canonDir]
	h.mu.Unlock()
	if !ok || sp == nil {
		return "", fmt.Errorf("daemon: no registered spine for %q", repoDir)
	}
	workDir, _ := sp.BoxWorkDir(boxID)
	token := h.issueBoxTokenForCanon(canonDir, sp, boxID, workDir)
	if token == "" {
		return "", ErrHubClosed
	}
	if !sp.AttachBoxGateToken(boxID, token) {
		h.RevokeProxySession(token)
		return "", core.ErrSpineClosed
	}
	return token, nil
}

// validateGateSessionID enforces the wrap session identifier grammar:
// 1..64 bytes, starts with an ASCII alphanumeric, remaining bytes in [A-Za-z0-9._-], no "..".
func validateGateSessionID(id string) bool {
	if len(id) == 0 || len(id) > 64 || strings.Contains(id, "..") {
		return false
	}
	first := id[0]
	if !((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || (first >= '0' && first <= '9')) {
		return false
	}
	for i := 1; i < len(id); i++ {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// reapExpiredEphemeralSessions removes expired ephemeral wrap sessions and revokes only
// ephemeral tokens outside h.mu. Kernel-managed Box sessions are never touched.
func (h *SpineHub) reapExpiredEphemeralSessions() {
	h.mu.Lock()
	now := h.now()
	var expiredTokens []string
	for tok, sess := range h.boxSessions {
		if sess.ephemeral && !sess.expiresAt.IsZero() && !now.Before(sess.expiresAt) {
			expiredTokens = append(expiredTokens, tok)
		}
	}
	h.mu.Unlock()
	for _, tok := range expiredTokens {
		_, _ = h.revokeToken(tok, true)
	}
}

func (h *SpineHub) activeEphemeralSessionCount() int {
	if h == nil {
		return 0
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.activeEphemeralSessionCountLocked()
}

func (h *SpineHub) activeEphemeralSessionCountLocked() int {
	count := 0
	for _, sess := range h.boxSessions {
		if sess.ephemeral {
			count++
		}
	}
	return count
}

// IssueEphemeralGateSession mints a bounded-TTL Gate proxy session for an isolated wrap subprocess.
// It shares the exact same proxy.Gateway SessionResolver, BoxTaintForToken, EventRing, and
// ApprovalBroker isolation as in-kernel Box instances without ever hijacking an active Box.
func (h *SpineHub) IssueEphemeralGateSession(repoDir, requestedSessionID string, ttl time.Duration) (GateSessionReceipt, error) {
	if ttl == 0 {
		ttl = defaultGateSessionTTL
	}
	if ttl < 0 || ttl > maxGateSessionTTL {
		return GateSessionReceipt{}, ErrInvalidGateSession
	}
	sessionID := strings.TrimSpace(requestedSessionID)
	if sessionID == "" {
		sessionID = "wrap-" + randomHex(8)
	} else if !validateGateSessionID(sessionID) {
		return GateSessionReceipt{}, ErrInvalidGateSession
	}
	if repoDir == "" {
		repoDir = h.defaultDir
	}
	canonDir, _ := canonicalSpineKey(repoDir)

	// Reap expired ephemeral sessions and atomically reserve a capacity slot BEFORE
	// allocating a Spine for an unregistered repo_dir.
	h.reapExpiredEphemeralSessions()
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return GateSessionReceipt{}, ErrHubClosed
	}
	if h.activeEphemeralSessionCountLocked()+h.pendingEphemeral >= maxEphemeralGateSessions {
		h.mu.Unlock()
		return GateSessionReceipt{}, ErrTooManyGateSessions
	}
	h.pendingEphemeral++
	h.mu.Unlock()
	reserved := true
	defer func() {
		if reserved {
			h.mu.Lock()
			h.pendingEphemeral--
			h.mu.Unlock()
		}
	}()

	sp, err := h.spineFor(repoDir)
	if err != nil {
		return GateSessionReceipt{}, err
	}

	for {
		token := "bxs_" + randomHex(24)
		// Attach to the Spine BEFORE publishing into h.boxSessions so an active in-kernel
		// Box/branch or concurrent fork/handoff can never be hijacked or raced.
		if err := sp.TryAttachBoxGateToken(sessionID, token); err != nil {
			switch {
			case errors.Is(err, core.ErrBoxSessionConflict):
				return GateSessionReceipt{}, ErrGateSessionConflict
			case errors.Is(err, core.ErrSpineClosed):
				return GateSessionReceipt{}, core.ErrSpineClosed
			default:
				return GateSessionReceipt{}, err
			}
		}
		if h.afterEphemeralAttach != nil {
			h.afterEphemeralAttach(sessionID, token)
		}

		h.mu.Lock()
		if h.closed {
			h.mu.Unlock()
			sp.DetachBoxGateToken(sessionID, token)
			return GateSessionReceipt{}, ErrHubClosed
		}
		if h.activeEphemeralSessionCountLocked() >= maxEphemeralGateSessions {
			h.mu.Unlock()
			sp.DetachBoxGateToken(sessionID, token)
			return GateSessionReceipt{}, ErrTooManyGateSessions
		}
		if _, exists := h.boxSessions[token]; exists {
			h.mu.Unlock()
			sp.DetachBoxGateToken(sessionID, token)
			continue
		}
		conflict := false
		for _, sess := range h.boxSessions {
			if sess.repoDir == canonDir && sess.boxID == sessionID {
				conflict = true
				break
			}
		}
		if conflict {
			h.mu.Unlock()
			sp.DetachBoxGateToken(sessionID, token)
			return GateSessionReceipt{}, ErrGateSessionConflict
		}
		if h.boxSessions == nil {
			h.boxSessions = make(map[string]boxProxySession)
		}
		now := h.now()
		h.nextSessionSeq++
		sessionKey := fmt.Sprintf("sess-%d", h.nextSessionSeq)
		expiresAt := now.Add(ttl)
		h.boxSessions[token] = boxProxySession{
			token:      token,
			sessionKey: sessionKey,
			boxID:      sessionID,
			repoDir:    canonDir,
			spine:      sp,
			ephemeral:  true,
			expiresAt:  expiresAt,
		}
		h.pendingEphemeral--
		reserved = false
		h.mu.Unlock()

		taint, err := h.sessionTaint(token)
		if err != nil {
			_, _ = h.revokeToken(token, true)
			sp.DetachBoxGateToken(sessionID, token)
			return GateSessionReceipt{}, err
		}
		return GateSessionReceipt{
			SessionID:      sessionID,
			Token:          token,
			RepoDir:        canonDir,
			GateURL:        h.GateURL(),
			ExpiresAt:      expiresAt,
			TTLSeconds:     int(ttl / time.Second),
			TaintWatermark: taint,
		}, nil
	}
}

// revokeToken atomically removes token from the session table under h.mu, then runs
// post-unlock Spine detach, session-revoke hook, and approval-scope cancellation.
// When requireEphemeral is set, a kernel-managed Box session is left untouched and
// reported via notEphemeral.
func (h *SpineHub) revokeToken(token string, requireEphemeral bool) (revoked bool, notEphemeral bool) {
	h.mu.Lock()
	sess, ok := h.boxSessions[token]
	if !ok {
		h.mu.Unlock()
		return false, false
	}
	if requireEphemeral && !sess.ephemeral {
		h.mu.Unlock()
		return false, true
	}
	delete(h.boxSessions, token)
	onRevoke := h.onSessionRevoke
	approvals := h.approvals
	h.mu.Unlock()
	if sess.spine != nil {
		sess.spine.DetachBoxGateToken(sess.boxID, token)
	}
	if onRevoke != nil && sess.sessionKey != "" {
		onRevoke(sess.sessionKey)
	}
	if approvals != nil && sess.sessionKey != "" {
		approvals.CancelScope(sess.sessionKey)
	}
	return true, false
}

// RevokeProxySession immediately invalidates a previously issued per-Box proxy session credential,
// detaches it from its Spine, notifies the session-revoke hook (e.g. Gateway.Drop), and cancels
// pending approval holds scoped to that exact sessionKey.
func (h *SpineHub) RevokeProxySession(token string) {
	if token == "" {
		return
	}
	_, _ = h.revokeToken(token, false)
}

// RevokeEphemeralGateSession revokes only an ephemeral wrap session credential. Kernel-managed
// Box sessions are never revoked through this path (ErrNotEphemeralGateSession). Unknown or
// already-expired tokens are idempotent (false, nil). Taint watermarks are never cleared or lowered.
func (h *SpineHub) RevokeEphemeralGateSession(token string) (bool, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return false, ErrInvalidGateSession
	}
	revoked, notEphemeral := h.revokeToken(token, true)
	if notEphemeral {
		return false, ErrNotEphemeralGateSession
	}
	return revoked, nil
}

func (h *SpineHub) sessionKeysForSpine(sp *core.Spine) map[string]bool {
	if h == nil || sp == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	keys := make(map[string]bool)
	for _, sess := range h.boxSessions {
		if sess.spine == sp && sess.sessionKey != "" {
			keys[sess.sessionKey] = true
		}
	}
	return keys
}

// ResolveProxySession authenticates an opaque Box proxy credential and returns its attributed
// BoxID, non-secret SessionKey, and live per-Box taint lookup callback. Unknown, empty, or revoked
// credentials fail closed.
func (h *SpineHub) ResolveProxySession(credential string) (proxy.SessionInfo, bool) {
	if h == nil || strings.TrimSpace(credential) == "" {
		return proxy.SessionInfo{}, false
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return proxy.SessionInfo{}, false
	}
	sess, ok := h.boxSessions[credential]
	expired := ok && sess.ephemeral && !sess.expiresAt.IsZero() && !h.now().Before(sess.expiresAt)
	h.mu.Unlock()
	if expired {
		_, _ = h.revokeToken(credential, true)
		return proxy.SessionInfo{}, false
	}
	if !ok || sess.boxID == "" {
		return proxy.SessionInfo{}, false
	}
	return proxy.SessionInfo{
		BoxID:      sess.boxID,
		SessionKey: sess.sessionKey,
		Taint: func() (int, error) {
			return h.sessionTaint(credential)
		},
	}, true
}

func (h *SpineHub) sessionTaint(token string) (int, error) {
	if h == nil || token == "" {
		return 0, proxy.ErrProxyAuthRequired
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return 0, ErrHubClosed
	}
	sess, ok := h.boxSessions[token]
	expired := ok && sess.ephemeral && !sess.expiresAt.IsZero() && !h.now().Before(sess.expiresAt)
	pol := h.policy
	h.mu.Unlock()
	if expired {
		_, _ = h.revokeToken(token, true)
		return 0, proxy.ErrProxyAuthRequired
	}
	if !ok || sess.boxID == "" || sess.spine == nil {
		return 0, proxy.ErrProxyAuthRequired
	}

	// Atomically verify token binding and read taint under Spine.mu (closes fail-open TOCTOU).
	taint, active := sess.spine.BoxTaintForToken(sess.boxID, token)
	if !active {
		return 0, proxy.ErrProxyAuthRequired
	}
	if len(pol.TaintedPaths) == 0 {
		return taint, nil
	}
	workDir := sess.workDir
	if workDir == "" {
		if wd, ok := sess.spine.BoxWorkDir(sess.boxID); ok {
			workDir = wd
		}
	}
	if workDir != "" {
		if matched, err := pol.MatchWorkspaceTaintedPaths(workDir); err != nil || len(matched) > 0 {
			if gate.TaintConfidential > taint {
				taint = gate.TaintConfidential
			}
		}
	}
	if sess.spine.Tree != nil {
		if matched, err := pol.MatchWorkspaceTaintedPaths(sess.spine.Tree.BaseDir()); err != nil || len(matched) > 0 {
			if gate.TaintConfidential > taint {
				taint = gate.TaintConfidential
			}
		}
	}
	return taint, nil
}

func (h *SpineHub) bindSpineGateTokenHooks(canonDir string, sp *core.Spine) {
	if sp == nil {
		return
	}
	sp.SetBoxGateTokenHooks(
		func(boxID, workDir string) string {
			return h.issueBoxTokenForCanon(canonDir, sp, boxID, workDir)
		},
		h.RevokeProxySession,
	)
}

// RegisterSpine binds an explicit Spine instance to repoDir (canonicalized).
// If the hub is already closed, sp is closed and not registered.
func (h *SpineHub) RegisterSpine(repoDir string, sp *core.Spine) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		if sp != nil {
			_ = sp.Close()
		}
		return
	}
	canonDir, _ := canonicalSpineKey(repoDir)
	if sp != nil {
		for _, id := range h.pairedRings {
			sp.EnrollRing(id)
		}
		h.bindSpineGateTokenHooks(canonDir, sp)
		h.applyDefaultConnectorsLocked(sp)
	}
	h.spines[canonDir] = sp
	h.mu.Unlock()
}

// SetRingsFile configures durable Ring pairing persistence at path and loads any existing
// rings from disk. Fails closed if the file exists but is unreadable, malformed, or invalid.
// If path is empty, persistence is disabled (purely in-memory).
func (h *SpineHub) SetRingsFile(path string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return ErrHubClosed
	}
	if path == "" {
		h.ringsFile = ""
		return nil
	}
	loaded, err := loadRingsFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			return err
		}
		h.ringsFile = path
		return nil
	}
	for _, id := range loaded {
		h.pairedRings[id.RingID] = id
		for _, sp := range h.spines {
			sp.EnrollRing(id)
		}
	}
	h.ringsFile = path
	return nil
}

// ListRings returns a deterministic sorted snapshot of all enrolled Ring public identities.
func (h *SpineHub) ListRings() []ring.PublicIdentity {
	h.mu.Lock()
	defer h.mu.Unlock()
	list := make([]ring.PublicIdentity, 0, len(h.pairedRings))
	for _, id := range h.pairedRings {
		list = append(list, id)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].RingID < list[j].RingID })
	return list
}

// EnrollRing validates id, atomically persists the updated paired set when ringsFile is configured,
// and registers id in memory and across all active Spines. Fails closed on validation, key conflict,
// or persistence error.
func (h *SpineHub) EnrollRing(id ring.PublicIdentity) error {
	if err := ring.ValidatePublicIdentity(id); err != nil {
		return err
	}
	newPub, err := hex.DecodeString(id.PublicKeyHex)
	if err != nil {
		return err
	}
	id.PublicKeyHex = hex.EncodeToString(newPub)

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return ErrHubClosed
	}
	if existing, exists := h.pairedRings[id.RingID]; exists {
		existingPub, decErr := hex.DecodeString(existing.PublicKeyHex)
		if decErr != nil || !bytes.Equal(existingPub, newPub) {
			return fmt.Errorf("%w: %s", ErrRingConflict, id.RingID)
		}
	}
	if h.ringsFile != "" {
		next := make([]ring.PublicIdentity, 0, len(h.pairedRings)+1)
		replaced := false
		for rid, existing := range h.pairedRings {
			if rid == id.RingID {
				next = append(next, id)
				replaced = true
			} else {
				next = append(next, existing)
			}
		}
		if !replaced {
			next = append(next, id)
		}
		sort.Slice(next, func(i, j int) bool { return next[i].RingID < next[j].RingID })
		if err := writeRingsFileAtomic(h.ringsFile, next); err != nil {
			return fmt.Errorf("persist rings file %s: %w", h.ringsFile, err)
		}
	}
	h.pairedRings[id.RingID] = id
	for _, sp := range h.spines {
		sp.EnrollRing(id)
	}
	return nil
}

func loadRingsFile(path string) ([]ring.PublicIdentity, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, fmt.Errorf("rings file %s is empty or null; expected JSON array", path)
	}
	var list []ring.PublicIdentity
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&list); err != nil {
		return nil, fmt.Errorf("parse rings file %s: %w", path, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("parse rings file %s: unexpected trailing JSON data", path)
	}
	if list == nil {
		return nil, fmt.Errorf("parse rings file %s: expected JSON array", path)
	}
	seen := make(map[string]struct{}, len(list))
	for i, id := range list {
		if err := ring.ValidatePublicIdentity(id); err != nil {
			return nil, fmt.Errorf("rings file %s entry %d: %w", path, i, err)
		}
		if _, dup := seen[id.RingID]; dup {
			return nil, fmt.Errorf("rings file %s entry %d: duplicate ring_id %q", path, i, id.RingID)
		}
		seen[id.RingID] = struct{}{}
	}
	return list, nil
}

func writeRingsFileAtomic(path string, rings []ring.PublicIdentity) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(rings, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".rings.json.tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return syncDir(dir)
}

func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

// CloseAll marks the hub closed, drains active schedulers, and closes all open Spine ledgers cleanly.
func (h *SpineHub) CloseAll() {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.closed = true
	schedulers := make([]*core.Scheduler, 0, len(h.schedulers))
	for k, sc := range h.schedulers {
		schedulers = append(schedulers, sc)
		delete(h.schedulers, k)
	}
	spines := make([]*core.Spine, 0, len(h.spines))
	for k, sp := range h.spines {
		spines = append(spines, sp)
		delete(h.spines, k)
	}
	revokedKeys := make([]string, 0, len(h.boxSessions))
	for _, sess := range h.boxSessions {
		if sess.sessionKey != "" {
			revokedKeys = append(revokedKeys, sess.sessionKey)
		}
	}
	onRevoke := h.onSessionRevoke
	approvals := h.approvals
	h.boxSessions = make(map[string]boxProxySession)
	h.mu.Unlock()
	if onRevoke != nil {
		for _, k := range revokedKeys {
			onRevoke(k)
		}
	}
	if approvals != nil {
		for _, k := range revokedKeys {
			approvals.CancelScope(k)
		}
	}
	for _, sc := range schedulers {
		sc.Stop()
	}
	for _, sp := range spines {
		_ = sp.Close()
	}
}

func (h *SpineHub) spineFor(repoDir string) (*core.Spine, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, ErrHubClosed
	}
	if repoDir == "" {
		repoDir = h.defaultDir
	}
	canonDir, key := canonicalSpineKey(repoDir)
	if sp, ok := h.spines[canonDir]; ok {
		for _, id := range h.pairedRings {
			sp.EnrollRing(id)
		}
		return sp, nil
	}

	// Stable deterministic state directory keyed by canonical workspace path,
	// so daemon restarts always reopen the exact same Log ledger, Tree WAL, and Gate Point-A permits.
	stateDir := filepath.Join(h.workRoot, "spine-"+key)
	if _, statErr := os.Stat(stateDir); os.IsNotExist(statErr) {
		// Fail closed if unassociated spine directories with ledgers exist without workspace association
		// in either the current root OR the default temp root.
		scanRoots := []string{h.workRoot}
		defaultTempRoot := filepath.Join(os.TempDir(), "boled-spines")
		if filepath.Clean(defaultTempRoot) != filepath.Clean(h.workRoot) {
			scanRoots = append(scanRoots, defaultTempRoot)
		}
		for _, root := range scanRoots {
			entries, readErr := os.ReadDir(root)
			if readErr != nil {
				continue
			}
			for _, ent := range entries {
				if !ent.IsDir() || !strings.HasPrefix(ent.Name(), "spine-") {
					continue
				}
				cand := filepath.Join(root, ent.Name())
				if _, lErr := os.Stat(filepath.Join(cand, "log", "ledger.jsonl")); lErr == nil {
					if _, mErr := os.Stat(filepath.Join(cand, ".aios-workspace-path")); os.IsNotExist(mErr) {
						return nil, fmt.Errorf("legacy unassociated spine directory %q contains a ledger; associate or rename it to %q before opening a fresh ledger", cand, stateDir)
					}
				}
			}
		}
	}
	cfg := core.Config{
		BaseDir: canonDir,
		WorkDir: stateDir,
		GateURL: h.gateURL,
	}
	ctrRoot := h.containerRootFS()
	if ctrRoot != "" {
		// Tier-2 isolated Linux container: OverlayFS + pivot_root + mount/PID/net/UTS/IPC namespaces + cgroups v2.
		// Zero host '/' exposure; high_risk=false runs in <25ms while high_risk=true still mandates hardware KVM.
		cfg.ContainerDriver = &box.ContainerDriver{
			RootFSPath:  ctrRoot,
			MemoryBytes: 256 << 20,
			MaxPIDs:     64,
		}
	}
	if h.hasMicroVM() {
		if h.gateEvents == nil {
			h.gateEvents = proxy.NewEventRing(0)
		}
		vmDrv := box.NewMicroVMDriver(h.hvDriver, h.kernelPath, h.rootfsPath)
		vmDrv.Policy = h.policy
		vmDrv.Approvals = h.approvals
		vmDrv.Events = h.gateEvents
		if h.Images != nil {
			vmDrv.ImageResolver = h.Images.ResolvePath
		}
		cfg.VMDriver = vmDrv
		hv, kp, rp := h.hvDriver, h.kernelPath, h.rootfsPath
		cfg.JudgeRunner = func(ctx context.Context, cleanDir, cmd string) (string, error) {
			out, rc, err := hypervisor.RunInCleanRoomVM(ctx, hv, kp, rp, cleanDir, cmd)
			if err != nil {
				return out, err
			}
			if rc != 0 {
				return out, fmt.Errorf("air-gapped clean-room VM exited %d", rc)
			}
			return out, nil
		}
	} else if ctrRoot != "" {
		// No KVM available (VPS/WSL/Raspberry Pi): run air-gapped Judge inside pivot_root networkless container.
		judgeCtr := &box.ContainerDriver{RootFSPath: ctrRoot, MemoryBytes: 256 << 20, MaxPIDs: 64}
		cfg.JudgeRunner = func(ctx context.Context, cleanDir, cmd string) (string, error) {
			var buf bytes.Buffer
			err := judgeCtr.Exec(ctx, box.Spec{ID: "judge-cleanroom", WorkDir: cleanDir}, cmd, &buf)
			return buf.String(), err
		}
	} else {
		// Fail closed without KVM or isolated container rootfs: hard-abort untrusted executable workloads.
		cfg.ContainerDriver = &box.ContainerDriver{AllowHostFS: false}
	}

	sp, err := core.New(cfg)
	if err != nil {
		return nil, err
	}
	_ = os.WriteFile(filepath.Join(stateDir, ".aios-workspace-path"), []byte(canonDir+"\n"), 0o600)
	for _, id := range h.pairedRings {
		sp.EnrollRing(id)
	}
	h.bindSpineGateTokenHooks(canonDir, sp)
	h.applyDefaultConnectorsLocked(sp)
	h.spines[canonDir] = sp
	return sp, nil
}

func registerV2Routes(mux *http.ServeMux, mgr *Manager) {
	if mgr.V2 == nil {
		durableRoot := ""
		if mgr.MemoryFile != "" {
			durableRoot = filepath.Join(filepath.Dir(mgr.MemoryFile), "v2-spines")
		}
		mgr.V2 = NewSpineHub(durableRoot, mgr.Driver, mgr.KernelPath, mgr.RootfsPath, mgr.Policy, mgr.Approvals)
	}
	if mgr.GateURL != "" && mgr.V2.GateURL() == "" {
		mgr.V2.SetGateURL(mgr.GateURL)
	}
	if mgr.GateEvents != nil && mgr.V2.GateEvents() == nil {
		mgr.V2.SetGateEvents(mgr.GateEvents)
	}

	// GET /v2/images & POST /v2/images/seal — Immutable read-only Tree.Image software layers
	mux.HandleFunc("/v2/images", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "use GET")
			return
		}
		if mgr.V2.Images == nil {
			writeJSON(w, http.StatusOK, []any{})
			return
		}
		writeJSON(w, http.StatusOK, mgr.V2.Images.List())
	})
	mux.HandleFunc("/v2/images/seal", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "use POST")
			return
		}
		var req struct {
			Name      string   `json:"name"`
			LayerPath string   `json:"layer_path"`
			Packages  []string `json:"packages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		img, err := mgr.V2.Images.SealFile(req.Name, req.LayerPath, req.Packages)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, img)
	})

	// POST /v2/images/build — Secretless, workspace-free Builder Box producing an immutable SHA-256 Tree.Image layer
	mux.HandleFunc("/v2/images/build", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "use POST")
			return
		}
		var req struct {
			Name       string   `json:"name"`
			InstallCmd string   `json:"install_cmd"`
			Packages   []string `json:"packages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if req.Name == "" || strings.ContainsAny(req.Name, "/\\.. ") || strings.TrimSpace(req.InstallCmd) == "" {
			writeError(w, http.StatusBadRequest, "valid name and install_cmd required")
			return
		}
		ctrRoot := mgr.V2.containerRootFS()
		if ctrRoot == "" {
			writeError(w, http.StatusPreconditionFailed, "isolated container-rootfs unavailable for secretless Builder Box")
			return
		}
		buildStage, err := os.MkdirTemp("", "bole-img-build-*")
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		defer os.RemoveAll(buildStage)

		builder := &box.ContainerDriver{RootFSPath: ctrRoot, MemoryBytes: 256 << 20, MaxPIDs: 64}
		buildCtx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
		defer cancel()
		var out bytes.Buffer
		if err := builder.Exec(buildCtx, box.Spec{ID: "img-builder-" + req.Name, WorkDir: buildStage}, req.InstallCmd, &out); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("builder box failed: %v (%s)", err, strings.TrimSpace(out.String())))
			return
		}

		imgDir := filepath.Join(mgr.V2.workRoot, "images")
		if err := os.MkdirAll(imgDir, 0o755); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		artifactPath := filepath.Join(imgDir, req.Name+".layer.json")
		hash, err := tree.HashDirectory(buildStage)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		manifest, _ := json.MarshalIndent(map[string]any{
			"name":           req.Name,
			"packages":       req.Packages,
			"tree_sha256":    hash,
			"builder_output": strings.TrimSpace(out.String()),
			"sealed_at":      time.Now().UTC(),
		}, "", "  ")
		_ = os.Remove(artifactPath)
		if err := os.WriteFile(artifactPath, manifest, 0o444); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		img, err := mgr.V2.Images.SealFile(req.Name, artifactPath, req.Packages)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"image":          img,
			"tree_sha256":    hash,
			"builder_output": strings.TrimSpace(out.String()),
		})
	})

	// GET /v2/architecture — Live introspection of the 7 modules & 4 tiers
	mux.HandleFunc("/v2/architecture", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "use GET")
			return
		}
		sp, err := mgr.V2.spineFor("")
		if err != nil {
			writeHubErr(w, http.StatusInternalServerError, err)
			return
		}
		mgr.V2.mu.Lock()
		ringCount := len(mgr.V2.pairedRings)
		mgr.V2.mu.Unlock()

		judgeMode := "fail-closed"
		if mgr.V2.hasMicroVM() {
			judgeMode = "air-gapped-microvm"
		} else if mgr.V2.containerRootFS() != "" {
			judgeMode = "air-gapped-pivot-container"
		}
		gateURL := sp.GateURL
		if gateURL == "" {
			gateURL = mgr.V2.GateURL()
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"os":             "AionOS",
			"kernel":         "Bole",
			"version":        "0.1.4",
			"modules":        []string{"Ring", "Core", "Gate", "Box", "Judge", "Tree", "Log"},
			"signals":        []string{"Goal", "Diff", "Draft", "Proof", "Scar", "Seal"},
			"drivers":        []string{string(box.KindContainer), string(box.KindMicroVM), string(box.KindRemote)},
			"microVMReady":   mgr.V2.hasMicroVM(),
			"containerReady": mgr.V2.containerRootFS() != "",
			"judgeMode":      judgeMode,
			"pairedRings":    ringCount,
			"judgeID":        sp.Judge.JudgeID,
			"baseState":      sp.Tree.CurrentBase(),
			"logEntries":     sp.Log.Len(),
			"gate_url":       gateURL,
		})
	})

	// GET / POST /v2/rings — Pair edge/wearable Ring public keys (private key never leaves Ring)
	mux.HandleFunc("/v2/rings", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, mgr.V2.ListRings())
		case http.MethodPost:
			var id ring.PublicIdentity
			if err := json.NewDecoder(r.Body).Decode(&id); err != nil {
				writeError(w, http.StatusBadRequest, "valid ring_id and public_key_hex required")
				return
			}
			if err := mgr.V2.EnrollRing(id); err != nil {
				switch {
				case errors.Is(err, ring.ErrInvalidIdentity):
					writeError(w, http.StatusBadRequest, err.Error())
				case errors.Is(err, ErrRingConflict):
					writeError(w, http.StatusConflict, err.Error())
				default:
					writeHubErr(w, http.StatusInternalServerError, err)
				}
				return
			}
			writeJSON(w, http.StatusCreated, map[string]any{"enrolled": id})
		default:
			writeError(w, http.StatusMethodNotAllowed, "use GET or POST")
		}
	})

	// GET /v2/log & GET /v2/handoff — Monotonic Log and clearance-filtered cross-model HandoffView
	mux.HandleFunc("/v2/log", func(w http.ResponseWriter, r *http.Request) {
		sp, err := mgr.V2.spineFor(r.URL.Query().Get("repoDir"))
		if err != nil {
			writeHubErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, sp.Log.List())
	})

	// GET /v2/branches — Live and recently completed branch progress snapshots
	mux.HandleFunc("/v2/branches", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "use GET")
			return
		}
		sp, err := mgr.V2.spineFor(r.URL.Query().Get("repoDir"))
		if err != nil {
			writeHubErr(w, http.StatusBadRequest, err)
			return
		}
		gateURL := sp.GateURL
		if gateURL == "" {
			gateURL = mgr.V2.GateURL()
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"revision": sp.Tree.CurrentRevision(),
			"base":     sp.Tree.CurrentBase(),
			"gate_url": gateURL,
			"branches": sp.ListBranches(),
		})
	})

	// GET /v2/pending — Verified candidate branches awaiting Ring Seal plus pending/unknown Point-A obligations
	mux.HandleFunc("/v2/pending", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "use GET")
			return
		}
		sp, err := mgr.V2.spineFor(r.URL.Query().Get("repoDir"))
		if err != nil {
			writeHubErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"revision":    sp.Tree.CurrentRevision(),
			"base":        sp.Tree.CurrentBase(),
			"candidates":  sp.ListCandidates(),
			"obligations": sp.Gate.PendingObligations(),
		})
	})

	// GET /v2/diff — Cryptographically verified, size-bounded unified diff for a pending candidate branch
	mux.HandleFunc("/v2/diff", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "use GET")
			return
		}
		q := r.URL.Query()
		branch := q.Get("branch")
		if err := tree.ValidateBranchID(branch); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		maxBytes := 0
		if rawMax := q.Get("maxBytes"); rawMax != "" {
			n, err := strconv.Atoi(rawMax)
			if err != nil || n <= 0 {
				writeError(w, http.StatusBadRequest, "maxBytes must be a positive integer")
				return
			}
			if n > tree.HardMaxDiffBytes {
				n = tree.HardMaxDiffBytes
			}
			maxBytes = n
		}
		sp, err := mgr.V2.spineFor(q.Get("repoDir"))
		if err != nil {
			writeHubErr(w, http.StatusBadRequest, err)
			return
		}
		vd, err := sp.DiffCandidate(branch, maxBytes)
		if err != nil {
			switch {
			case errors.Is(err, tree.ErrInvalidBranchID):
				writeError(w, http.StatusBadRequest, err.Error())
			case errors.Is(err, core.ErrUnknownCandidate):
				writeError(w, http.StatusNotFound, err.Error())
			case errors.Is(err, tree.ErrDiffDigestMismatch),
				errors.Is(err, tree.ErrBaseDriftConflict),
				errors.Is(err, tree.ErrRevisionConflict),
				errors.Is(err, tree.ErrUnsafeDiffPath):
				writeError(w, http.StatusConflict, err.Error())
			default:
				writeError(w, http.StatusInternalServerError, err.Error())
			}
			return
		}
		writeJSON(w, http.StatusOK, vd)
	})

	mux.HandleFunc("/v2/handoff", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			q := r.URL.Query()
			clearance := 0
			if rawClearance := q.Get("clearance"); rawClearance != "" {
				n, err := strconv.Atoi(rawClearance)
				if err != nil || n < gate.TaintPublic || n > gate.TaintLocalOnly {
					writeError(w, http.StatusBadRequest, "clearance must be an integer between 0 and 3")
					return
				}
				clearance = n
			}
			sp, err := mgr.V2.spineFor(q.Get("repoDir"))
			if err != nil {
				writeHubErr(w, http.StatusBadRequest, err)
				return
			}
			writeJSON(w, http.StatusOK, sp.Log.ProjectHandoff(q.Get("taskID"), clearance))
		case http.MethodPost:
			var req struct {
				RepoDir     string `json:"repo_dir"`
				GoalID      string `json:"goal_id"`
				FromAgent   string `json:"from_agent"`
				ToAgent     string `json:"to_agent"`
				ToClearance int    `json:"to_clearance"`
				NewBranchID string `json:"new_branch_id"`
				ImageName   string `json:"image_name"`
				Command     string `json:"command,omitempty"` // Optional: immediately execute Model B step + Judge
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			sp, err := mgr.V2.spineFor(req.RepoDir)
			if err != nil {
				writeHubErr(w, http.StatusBadRequest, err)
				return
			}
			if req.NewBranchID == "" {
				req.NewBranchID = "box-ho-" + randomHex(4)
			}
			if req.ImageName == "" {
				req.ImageName = "pi-agent"
			}
			rcpt, inst, err := sp.Handoff(core.HandoffRequest{
				GoalID:      req.GoalID,
				FromAgent:   req.FromAgent,
				ToAgent:     req.ToAgent,
				ToClearance: req.ToClearance,
				NewBranchID: req.NewBranchID,
				ImageName:   req.ImageName,
			})
			if err != nil {
				writeError(w, http.StatusForbidden, err.Error())
				return
			}
			if req.Command == "" {
				writeJSON(w, http.StatusOK, map[string]any{
					"status":  "handed_off",
					"driver":  string(inst.Driver.Kind()),
					"handoff": rcpt,
				})
				return
			}
			stepOut, stepErr := sp.StepBox(r.Context(), req.NewBranchID, req.Command, 200, 50)
			if stepErr != nil {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
					"status":  "step_failed",
					"driver":  string(inst.Driver.Kind()),
					"handoff": rcpt,
					"output":  stepOut,
					"error":   stepErr.Error(),
				})
				return
			}
			proof, scar, err := sp.VerifyBranch(r.Context(), req.NewBranchID)
			if err != nil {
				writeError(w, verifyBranchHTTPStatus(err), err.Error())
				return
			}
			if scar != nil {
				writeJSON(w, http.StatusOK, map[string]any{
					"status":  "pruned",
					"driver":  string(inst.Driver.Kind()),
					"handoff": rcpt,
					"output":  stepOut,
					"scar":    *scar,
				})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"status":    "verified",
				"branch_id": req.NewBranchID,
				"driver":    string(inst.Driver.Kind()),
				"handoff":   rcpt,
				"output":    stepOut,
				"proof":     *proof,
			})
		default:
			writeError(w, http.StatusMethodNotAllowed, "use GET or POST")
		}
	})

	// POST /v2/evolve — Run Beats 1..3 (Bind -> Evolve in Box -> Offline Judge Verify -> Proof or Scar)
	mux.HandleFunc("/v2/evolve", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "use POST")
			return
		}
		var req struct {
			RepoDir   string    `json:"repo_dir"`
			BranchID  string    `json:"branch_id"`
			ImageName string    `json:"image_name"`
			Command   string    `json:"command"`
			Goal      ring.Goal `json:"goal"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		sp, err := mgr.V2.spineFor(req.RepoDir)
		if err != nil {
			writeHubErr(w, http.StatusBadRequest, err)
			return
		}
		if req.BranchID == "" {
			req.BranchID = "box-" + randomHex(4)
		}
		if req.ImageName == "" {
			req.ImageName = "dev-alpine"
		}
		if req.Goal.ID == "" {
			req.Goal.ID = "goal-" + randomHex(4)
		}
		if err := sp.Bind(req.Goal); err != nil {
			status := http.StatusForbidden
			if errors.Is(err, core.ErrGoalConflict) {
				status = http.StatusConflict
			}
			writeError(w, status, err.Error())
			return
		}
		inst, err := sp.ForkBox(req.Goal.ID, req.BranchID, req.ImageName)
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, tree.ErrInvalidBranchID) {
				status = http.StatusBadRequest
			}
			writeError(w, status, err.Error())
			return
		}
		driverKind := string(inst.Driver.Kind())
		stepOut, stepErr := sp.StepBox(r.Context(), req.BranchID, req.Command, 200, 50)
		if stepErr != nil {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
				"branch_id": req.BranchID,
				"driver":    driverKind,
				"output":    stepOut,
				"error":     stepErr.Error(),
			})
			return
		}
		proof, scar, err := sp.VerifyBranch(r.Context(), req.BranchID)
		if err != nil {
			writeError(w, verifyBranchHTTPStatus(err), err.Error())
			return
		}
		if scar != nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"status":    "pruned",
				"branch_id": req.BranchID,
				"driver":    driverKind,
				"output":    stepOut,
				"scar":      *scar,
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":    "verified",
			"branch_id": req.BranchID,
			"driver":    driverKind,
			"output":    stepOut,
			"proof":     *proof,
		})
	})

	// Re-verify the live branch without purging drafts staged after evolve.
	mux.HandleFunc("/v2/verify", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "use POST")
			return
		}
		var req struct {
			RepoDir  string `json:"repo_dir"`
			BranchID string `json:"branch_id"`
		}
		dec := json.NewDecoder(r.Body)
		if err := dec.Decode(&req); err != nil || dec.Decode(new(json.RawMessage)) != io.EOF {
			writeError(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		if req.BranchID == "" {
			writeError(w, http.StatusBadRequest, "branch_id is required")
			return
		}
		sp, err := mgr.V2.spineFor(req.RepoDir)
		if err != nil {
			writeHubErr(w, http.StatusBadRequest, err)
			return
		}
		proof, scar, err := sp.VerifyBranch(r.Context(), req.BranchID)
		if err != nil {
			writeError(w, verifyBranchHTTPStatus(err), err.Error())
			return
		}
		if scar != nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"status": "pruned", "branch_id": req.BranchID, "scar": *scar,
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "verified", "branch_id": req.BranchID, "proof": *proof,
		})
	})

	// POST /v2/compose — Axiom 7 ordered orthogonal parallel composition (P1 ⊕ P2) awaiting fresh Ring Seal
	mux.HandleFunc("/v2/compose", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "use POST")
			return
		}
		var req struct {
			RepoDir        string    `json:"repo_dir"`
			Branch1        string    `json:"branch_1"`
			Branch2        string    `json:"branch_2"`
			MergedBranchID string    `json:"merged_branch_id,omitempty"`
			ReadSet1       *[]string `json:"read_set_1"`
			ReadSet2       *[]string `json:"read_set_2"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if req.Branch1 == "" || req.Branch2 == "" {
			writeError(w, http.StatusBadRequest, "branch_1 and branch_2 are required")
			return
		}
		sp, err := mgr.V2.spineFor(req.RepoDir)
		if err != nil {
			writeHubErr(w, http.StatusBadRequest, err)
			return
		}
		mergedID := req.MergedBranchID
		if mergedID == "" {
			mergedID = "compose-" + randomHex(4)
		}
		proof, scar, err := sp.ComposeAuto(r.Context(), req.Branch1, req.Branch2, mergedID, req.ReadSet1, req.ReadSet2)
		if err != nil {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		if scar != nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"status": "pruned",
				"scar":   *scar,
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":    "verified",
			"branch_id": mergedID,
			"proof":     *proof,
		})
	})

	// POST / DELETE /v2/gate/sessions — Ephemeral isolated Gate proxy sessions for wrap subprocesses
	mux.HandleFunc("/v2/gate/sessions", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		switch r.Method {
		case http.MethodPost:
			var req struct {
				RepoDir    string `json:"repo_dir"`
				SessionID  string `json:"session_id"`
				TTLSeconds int64  `json:"ttl_seconds"`
			}
			if err := decodeGateSessionBody(r, &req); err != nil {
				writeError(w, http.StatusBadRequest, "invalid JSON request body")
				return
			}
			maxTTLSeconds := int64(maxGateSessionTTL / time.Second)
			if req.TTLSeconds < 0 || req.TTLSeconds > maxTTLSeconds {
				writeError(w, http.StatusBadRequest, ErrInvalidGateSession.Error())
				return
			}
			rcpt, err := mgr.V2.IssueEphemeralGateSession(req.RepoDir, req.SessionID, time.Duration(req.TTLSeconds)*time.Second)
			if err != nil {
				switch {
				case errors.Is(err, ErrInvalidGateSession):
					writeError(w, http.StatusBadRequest, err.Error())
				case errors.Is(err, ErrGateSessionConflict):
					writeError(w, http.StatusConflict, err.Error())
				case errors.Is(err, ErrTooManyGateSessions):
					writeError(w, http.StatusTooManyRequests, err.Error())
				case errors.Is(err, ErrHubClosed), errors.Is(err, core.ErrSpineClosed):
					writeHubErr(w, http.StatusServiceUnavailable, err)
				default:
					writeHubErr(w, http.StatusBadRequest, err)
				}
				return
			}
			writeJSON(w, http.StatusCreated, rcpt)
		case http.MethodDelete:
			var req struct {
				Token string `json:"token"`
			}
			if err := decodeGateSessionBody(r, &req); err != nil {
				writeError(w, http.StatusBadRequest, "invalid JSON request body")
				return
			}
			if strings.TrimSpace(req.Token) == "" {
				writeError(w, http.StatusBadRequest, "token is required")
				return
			}
			revoked, err := mgr.V2.RevokeEphemeralGateSession(req.Token)
			if err != nil {
				switch {
				case errors.Is(err, ErrNotEphemeralGateSession):
					writeError(w, http.StatusForbidden, err.Error())
				case errors.Is(err, ErrInvalidGateSession):
					writeError(w, http.StatusBadRequest, err.Error())
				default:
					writeHubErr(w, http.StatusInternalServerError, err)
				}
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"status": "revoked", "revoked": revoked})
		default:
			writeError(w, http.StatusMethodNotAllowed, "use POST or DELETE")
		}
	})

	// GET /v2/gate/events — Admin-only read-only view of the bounded Gate proxy egress audit ring
	mux.HandleFunc("/v2/gate/events", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "use GET")
			return
		}
		q := r.URL.Query()
		limit := 100
		if q.Has("limit") {
			n, err := strconv.Atoi(q.Get("limit"))
			if err != nil || n <= 0 {
				writeError(w, http.StatusBadRequest, "limit must be a positive integer")
				return
			}
			limit = n
		}
		var sinceSeq uint64
		if q.Has("since_seq") {
			n, err := strconv.ParseUint(q.Get("since_seq"), 10, 64)
			if err != nil {
				writeError(w, http.StatusBadRequest, "since_seq must be a non-negative integer")
				return
			}
			sinceSeq = n
		}
		boxID := q.Get("box_id")

		evRing := mgr.V2.GateEvents()
		if evRing == nil {
			evRing = mgr.GateEvents
		}
		if evRing == nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"events":        []proxy.GateEvent{},
				"next_seq":      uint64(0),
				"dropped":       uint64(0),
				"proxy_enabled": false,
			})
			return
		}
		if capLimit := evRing.Capacity(); capLimit > 0 && limit > capLimit {
			limit = capLimit
		}
		events, nextSeq, dropped := evRing.Query(sinceSeq, limit, boxID)
		writeJSON(w, http.StatusOK, map[string]any{
			"events":        events,
			"next_seq":      nextSeq,
			"dropped":       dropped,
			"proxy_enabled": true,
		})
	})

	// GET / POST /v2/gate/connectors — List redacted connector summaries or register host-side connectors on Spine Gate
	mux.HandleFunc("/v2/gate/connectors", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			repoDir := strings.TrimSpace(r.URL.Query().Get("repoDir"))
			var conns []gate.ConnectorSummary
			if repoDir != "" {
				sp, err := mgr.V2.spineFor(repoDir)
				if err != nil {
					writeHubErr(w, http.StatusBadRequest, err)
					return
				}
				conns = sp.Gate.ListConnectors()
			} else {
				conns = mgr.V2.ListDefaultConnectors()
			}
			if conns == nil {
				conns = []gate.ConnectorSummary{}
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"repo_dir":   repoDir,
				"connectors": conns,
			})
			return
		case http.MethodPost:
			var req struct {
				RepoDir string              `json:"repo_dir"`
				Email   *gate.EmailConfig   `json:"email,omitempty"`
				SSH     *gate.SSHConfig     `json:"ssh,omitempty"`
				Git     *gate.GitConfig     `json:"git,omitempty"`
				GitHub  *gate.GitHubConfig  `json:"github,omitempty"`
				Webhook *gate.WebhookConfig `json:"webhook,omitempty"`
			}
			if status, msg := decodeStrictBoundedBody(w, r, maxGateConnectorsBodyBytes, &req); status != 0 {
				writeError(w, status, msg)
				return
			}
			if req.Email == nil && req.SSH == nil && req.Git == nil && req.GitHub == nil && req.Webhook == nil {
				writeError(w, http.StatusBadRequest, "at least one connector configuration is required")
				return
			}
			if req.Email != nil && strings.TrimSpace(req.Email.Password) != "" {
				resolved, err := proxy.ResolveEnvValue(req.Email.Password)
				if err != nil {
					writeError(w, http.StatusBadRequest, fmt.Sprintf("email.password: %v", err))
					return
				}
				req.Email.Password = resolved
			}
			if req.SSH != nil && strings.TrimSpace(req.SSH.IdentityFile) != "" {
				resolved, err := proxy.ResolveEnvValue(req.SSH.IdentityFile)
				if err != nil {
					writeError(w, http.StatusBadRequest, fmt.Sprintf("ssh.identity_file: %v", err))
					return
				}
				req.SSH.IdentityFile = resolved
			}
			if req.Git != nil && strings.TrimSpace(req.Git.Token) != "" {
				resolved, err := proxy.ResolveEnvValue(req.Git.Token)
				if err != nil {
					writeError(w, http.StatusBadRequest, fmt.Sprintf("git.token: %v", err))
					return
				}
				req.Git.Token = resolved
			}
			if req.Git != nil && strings.TrimSpace(req.Git.SSHIdentityFile) != "" {
				resolved, err := proxy.ResolveEnvValue(req.Git.SSHIdentityFile)
				if err != nil {
					writeError(w, http.StatusBadRequest, fmt.Sprintf("git.ssh_identity_file: %v", err))
					return
				}
				req.Git.SSHIdentityFile = resolved
			}
			if req.GitHub != nil {
				if strings.TrimSpace(req.GitHub.Token) != "" {
					resolved, err := proxy.ResolveEnvValue(req.GitHub.Token)
					if err != nil {
						writeError(w, http.StatusBadRequest, fmt.Sprintf("github.token: %v", err))
						return
					}
					req.GitHub.Token = resolved
				}
				if err := gate.ValidateGitHubConfig(*req.GitHub); err != nil {
					writeError(w, http.StatusBadRequest, fmt.Sprintf("github: %v", err))
					return
				}
			}
			if req.Webhook != nil {
				if strings.TrimSpace(req.Webhook.Secret) != "" {
					resolved, err := proxy.ResolveEnvValue(req.Webhook.Secret)
					if err != nil {
						writeError(w, http.StatusBadRequest, fmt.Sprintf("webhook.secret: %v", err))
						return
					}
					req.Webhook.Secret = resolved
				}
				if strings.TrimSpace(req.Webhook.AuthToken) != "" {
					resolved, err := proxy.ResolveEnvValue(req.Webhook.AuthToken)
					if err != nil {
						writeError(w, http.StatusBadRequest, fmt.Sprintf("webhook.auth_token: %v", err))
						return
					}
					req.Webhook.AuthToken = resolved
				}
				if err := gate.ValidateWebhookConfig(*req.Webhook); err != nil {
					writeError(w, http.StatusBadRequest, fmt.Sprintf("webhook: %v", err))
					return
				}
			}
			sp, err := mgr.V2.spineFor(req.RepoDir)
			if err != nil {
				writeHubErr(w, http.StatusBadRequest, err)
				return
			}
			registered := []string{}
			if req.Email != nil {
				sp.Gate.RegisterConnector(gate.NewEmailConnector(*req.Email))
				registered = append(registered, "email")
			}
			if req.SSH != nil {
				sp.Gate.RegisterConnector(gate.NewSSHConnector(*req.SSH, nil))
				registered = append(registered, "ssh")
			}
			if req.Git != nil {
				sp.Gate.RegisterConnector(gate.NewGitConnector(*req.Git))
				registered = append(registered, "git")
			}
			if req.GitHub != nil {
				sp.Gate.RegisterConnector(gate.NewGitHubConnector(*req.GitHub))
				registered = append(registered, "github")
			}
			if req.Webhook != nil {
				sp.Gate.RegisterConnector(gate.NewWebhookConnector(*req.Webhook))
				registered = append(registered, "webhook")
			}
			writeJSON(w, http.StatusOK, map[string]any{"registered": registered})
			return
		default:
			writeError(w, http.StatusMethodNotAllowed, "use GET or POST")
			return
		}
	})

	// GET /v2/gate/outbox — Redacted read-only inspection of Gate Point-A outbox drafts/obligations
	mux.HandleFunc("/v2/gate/outbox", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "use GET")
			return
		}
		repoDir := strings.TrimSpace(r.URL.Query().Get("repoDir"))
		sp, err := mgr.V2.spineFor(repoDir)
		if err != nil {
			writeHubErr(w, http.StatusBadRequest, err)
			return
		}
		boxID := strings.TrimSpace(r.URL.Query().Get("box_id"))
		statusFilter := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("status")))
		switch statusFilter {
		case "", "DRAFT", "PENDING", "CANCELLED", "ATTEMPTED", "UNKNOWN", "ACKED":
		default:
			writeError(w, http.StatusBadRequest, "invalid status filter")
			return
		}

		type outboxItem struct {
			ID             string            `json:"id"`
			Seq            uint64            `json:"seq"`
			BoxID          string            `json:"box_id"`
			Connector      string            `json:"connector"`
			Operation      string            `json:"operation"`
			Target         string            `json:"target"`
			SlotKey        string            `json:"slot_key"`
			IdempotencyKey string            `json:"idempotency_key"`
			PayloadSHA256  string            `json:"payload_sha256"`
			Metadata       map[string]string `json:"metadata"`
			Status         string            `json:"status"`
			Receipt        string            `json:"receipt"`
			CreatedAt      time.Time         `json:"created_at"`
			TxID           string            `json:"tx_id"`
			Preview        string            `json:"preview"`
		}

		counts := map[string]int{
			"draft":     0,
			"pending":   0,
			"attempted": 0,
			"unknown":   0,
			"acked":     0,
			"cancelled": 0,
		}
		allDrafts := sp.Gate.ListDrafts(boxID, "")
		items := make([]outboxItem, 0, len(allDrafts))
		for _, d := range allDrafts {
			switch strings.ToUpper(d.Status) {
			case "DRAFT":
				counts["draft"]++
			case "PENDING":
				counts["pending"]++
			case "ATTEMPTED":
				counts["attempted"]++
			case "UNKNOWN":
				counts["unknown"]++
			case "ACKED":
				counts["acked"]++
			case "CANCELLED":
				counts["cancelled"]++
			}
			if statusFilter != "" && !strings.EqualFold(d.Status, statusFilter) {
				continue
			}
			meta := d.Metadata
			if meta == nil {
				meta = map[string]string{}
			}
			items = append(items, outboxItem{
				ID:             d.ID,
				Seq:            d.Seq,
				BoxID:          d.BoxID,
				Connector:      d.Connector,
				Operation:      d.Operation,
				Target:         d.Target,
				SlotKey:        d.SlotKey,
				IdempotencyKey: d.IdempotencyKey,
				PayloadSHA256:  d.PayloadSHA256,
				Metadata:       meta,
				Status:         d.Status,
				Receipt:        d.Receipt,
				CreatedAt:      d.CreatedAt,
				TxID:           sp.TxForAction(d.ID),
				Preview:        sp.Gate.PreviewDraft(d),
			})
		}

		proxyStaged := make([]proxy.StagedOutboxItem, 0)
		if gateGW := mgr.V2.GateGateway(); gateGW != nil {
			if keys := mgr.V2.sessionKeysForSpine(sp); len(keys) > 0 {
				ctrItems := gateGW.PendingOutbox(keys, boxID)
				for i := range ctrItems {
					ctrItems[i].Driver = "container"
				}
				proxyStaged = append(proxyStaged, ctrItems...)
			}
		}
		if prov, ok := sp.VMDriver.(proxyOutboxProvider); ok {
			vmItems := prov.PendingProxyOutbox(boxID)
			for i := range vmItems {
				vmItems[i].Driver = "microvm"
			}
			proxyStaged = append(proxyStaged, vmItems...)
		}
		sort.Slice(proxyStaged, func(i, j int) bool {
			if proxyStaged[i].CreatedAt.Equal(proxyStaged[j].CreatedAt) {
				return proxyStaged[i].ID < proxyStaged[j].ID
			}
			return proxyStaged[i].CreatedAt.Before(proxyStaged[j].CreatedAt)
		})

		writeJSON(w, http.StatusOK, map[string]any{
			"repo_dir":     repoDir,
			"items":        items,
			"counts":       counts,
			"proxy_staged": proxyStaged,
		})
	})

	// POST /v2/gate/observe — Read external Email/SSH via Gate (automatically raises Box taint watermark!)
	mux.HandleFunc("/v2/gate/observe", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "use POST")
			return
		}
		var req struct {
			RepoDir   string `json:"repo_dir"`
			BoxID     string `json:"box_id"`
			Connector string `json:"connector"`
			Target    string `json:"target"`
		}
		if status, msg := decodeStrictBoundedBody(w, r, maxGateObserveBodyBytes, &req); status != 0 {
			writeError(w, status, msg)
			return
		}
		sp, err := mgr.V2.spineFor(req.RepoDir)
		if err != nil {
			writeHubErr(w, http.StatusBadRequest, err)
			return
		}
		data, prov, err := sp.Gate.ObserveThroughConnector(req.BoxID, req.Connector, req.Target)
		if err != nil {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"provenance_sha256": prov,
			"taint_watermark":   sp.Gate.BoxTaint(req.BoxID),
			"data":              string(data),
		})
	})

	// POST /v2/gate/stage — Stage an external Email/SSH write Draft into Gate Outbox (pre-Point-A)
	mux.HandleFunc("/v2/gate/stage", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "use POST")
			return
		}
		var req struct {
			RepoDir   string          `json:"repo_dir"`
			BoxID     string          `json:"box_id"`
			Connector string          `json:"connector"`
			Operation string          `json:"operation"`
			Target    string          `json:"target"`
			SlotKey   string          `json:"slot_key"`
			Payload   json.RawMessage `json:"payload"`
		}
		if status, msg := decodeStrictBoundedBody(w, r, maxGateStageBodyBytes, &req); status != 0 {
			writeError(w, status, msg)
			return
		}
		if strings.TrimSpace(req.Connector) == "" {
			writeError(w, http.StatusBadRequest, "connector is required")
			return
		}
		sp, err := mgr.V2.spineFor(req.RepoDir)
		if err != nil {
			writeHubErr(w, http.StatusBadRequest, err)
			return
		}
		d, err := sp.Gate.StageDraft(gate.Draft{
			BoxID:     req.BoxID,
			Connector: req.Connector,
			Operation: req.Operation,
			Target:    req.Target,
			SlotKey:   req.SlotKey,
			Payload:   []byte(req.Payload),
		})
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusAccepted, d)
	})

	// POST /v2/gate/cancel — Cancel a Draft strictly before Point-A
	mux.HandleFunc("/v2/gate/cancel", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "use POST")
			return
		}
		var req struct {
			RepoDir  string `json:"repo_dir"`
			ActionID string `json:"action_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		sp, err := mgr.V2.spineFor(req.RepoDir)
		if err != nil {
			writeHubErr(w, http.StatusBadRequest, err)
			return
		}
		if err := sp.Gate.CancelPrePointA(req.ActionID); err != nil {
			if errors.Is(err, gate.ErrUnknownAction) {
				canceled := false
				if gateGW := mgr.V2.GateGateway(); gateGW != nil {
					if keys := mgr.V2.sessionKeysForSpine(sp); len(keys) > 0 {
						canceled = gateGW.CancelOutboxAction(keys, req.ActionID)
					}
				}
				if !canceled {
					if prov, ok := sp.VMDriver.(proxyOutboxProvider); ok {
						canceled = prov.CancelProxyOutbox(req.ActionID)
					}
				}
				if canceled {
					writeJSON(w, http.StatusOK, map[string]string{
						"status":    "CANCELLED",
						"action_id": req.ActionID,
						"source":    "proxy_staged",
					})
					return
				}
			}
			status := http.StatusInternalServerError
			if errors.Is(err, gate.ErrAlreadyAttempted) || errors.Is(err, gate.ErrUnknownAction) {
				status = http.StatusConflict
			}
			writeError(w, status, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "CANCELLED", "action_id": req.ActionID})
	})

	// POST /v2/gate/dispatch — Admin-only idempotent Point-A dispatch for PENDING obligations of a committed tx
	mux.HandleFunc("/v2/gate/dispatch", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "use POST")
			return
		}
		var req struct {
			RepoDir  string `json:"repo_dir"`
			TxID     string `json:"tx_id,omitempty"`
			ActionID string `json:"action_id,omitempty"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		sp, err := mgr.V2.spineFor(req.RepoDir)
		if err != nil {
			writeHubErr(w, http.StatusBadRequest, err)
			return
		}
		txID := strings.TrimSpace(req.TxID)
		actionID := strings.TrimSpace(req.ActionID)
		if txID == "" && actionID == "" {
			writeError(w, http.StatusBadRequest, "tx_id or action_id is required")
			return
		}
		if actionID != "" {
			mappedTx := sp.TxForAction(actionID)
			if mappedTx == "" {
				writeError(w, http.StatusNotFound, fmt.Sprintf("unknown committed action_id %q", actionID))
				return
			}
			if txID != "" && txID != mappedTx {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("tx_id %q does not match action_id %q", txID, actionID))
				return
			}
			txID = mappedTx
		}
		res, err := sp.DispatchPending(txID)
		if err != nil {
			switch {
			case errors.Is(err, core.ErrUnknownTx):
				writeError(w, http.StatusNotFound, err.Error())
			case errors.Is(err, core.ErrSpineClosed):
				writeError(w, http.StatusServiceUnavailable, err.Error())
			default:
				writeError(w, http.StatusInternalServerError, err.Error())
			}
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	// POST /v2/race — N-way parallel world-tree race with Darwinian Judge auto-pruning & optional 46ms freeze
	mux.HandleFunc("/v2/race", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "use POST")
			return
		}
		var req struct {
			RepoDir string           `json:"repo_dir"`
			Race    core.RaceRequest `json:"race"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		sp, err := mgr.V2.spineFor(req.RepoDir)
		if err != nil {
			writeHubErr(w, http.StatusBadRequest, err)
			return
		}
		if req.Race.Goal.ID == "" {
			req.Race.Goal.ID = "race-" + randomHex(4)
		}
		res, err := sp.Race(r.Context(), req.Race)
		if err != nil {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	// GET / POST /v2/schedules & POST /v2/schedules/run — Periodic Cron wake jobs & auto-freeze scheduler
	mux.HandleFunc("/v2/schedules", func(w http.ResponseWriter, r *http.Request) {
		repoDir := r.URL.Query().Get("repoDir")
		switch r.Method {
		case http.MethodGet:
			sc, err := mgr.V2.schedulerFor(repoDir)
			if err != nil {
				writeHubErr(w, http.StatusBadRequest, err)
				return
			}
			writeJSON(w, http.StatusOK, sc.ListJobs())
		case http.MethodPost:
			var req struct {
				RepoDir string       `json:"repo_dir"`
				Job     core.CronJob `json:"job"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			sc, err := mgr.V2.schedulerFor(req.RepoDir)
			if err != nil {
				writeHubErr(w, http.StatusBadRequest, err)
				return
			}
			added := sc.AddJob(req.Job)
			writeJSON(w, http.StatusCreated, added)
		default:
			writeError(w, http.StatusMethodNotAllowed, "use GET or POST")
		}
	})

	mux.HandleFunc("/v2/schedules/run", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "use POST")
			return
		}
		var req struct {
			RepoDir string `json:"repo_dir"`
			JobID   string `json:"job_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		sc, err := mgr.V2.schedulerFor(req.RepoDir)
		if err != nil {
			writeHubErr(w, http.StatusBadRequest, err)
			return
		}
		ran, err := sc.RunJobNow(r.Context(), req.JobID)
		if err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, ran)
	})

	// POST /v2/discard — Human Judge explicitly rejects a candidate branch (optionally recording a Scar)
	mux.HandleFunc("/v2/discard", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "use POST")
			return
		}
		var req struct {
			RepoDir  string `json:"repo_dir"`
			BranchID string `json:"branch_id"`
			Reason   string `json:"reason"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		sp, err := mgr.V2.spineFor(req.RepoDir)
		if err != nil {
			writeHubErr(w, http.StatusBadRequest, err)
			return
		}
		if err := sp.DiscardBranch(req.BranchID, req.Reason); err != nil {
			status := http.StatusNotFound
			if errors.Is(err, core.ErrBoxSessionConflict) {
				status = http.StatusConflict
			}
			writeError(w, status, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "discarded", "branch_id": req.BranchID})
	})

	// POST /v2/collapse — Beat 4: Verify Judge Proof + Ring Seal -> Atomic Base Commit & Point-A Release
	mux.HandleFunc("/v2/collapse", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "use POST")
			return
		}
		var req struct {
			RepoDir  string    `json:"repo_dir"`
			TxID     string    `json:"tx_id,omitempty"`
			BranchID string    `json:"branch_id"`
			Seal     ring.Seal `json:"seal"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		sp, err := mgr.V2.spineFor(req.RepoDir)
		if err != nil {
			writeHubErr(w, http.StatusBadRequest, err)
			return
		}
		res, err := sp.CollapseTx(req.TxID, req.BranchID, req.Seal)
		if err != nil {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
}

// Ensure judge import is referenced for OpenAPI clarity
var _ = judge.RuleSuite{}
