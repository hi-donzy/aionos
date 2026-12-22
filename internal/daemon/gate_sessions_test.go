package daemon

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/core"
	"github.com/hi-donzy/aionos/internal/gate"
	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/proxy"
	"github.com/hi-donzy/aionos/internal/ring"
)

type gateSessionEnv struct {
	t            *testing.T
	tmp          string
	repoDir      string
	canonDir     string
	sp           *core.Spine
	mgr          *Manager
	gw           *proxy.Gateway
	apiSrv       *httptest.Server
	gwSrv        *httptest.Server
	upstream     *httptest.Server
	upstreamHost string
	adminToken   string
	agentToken   string
}

func newGateSessionEnv(t *testing.T) *gateSessionEnv {
	t.Helper()
	tmp := t.TempDir()
	repoDir := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "hello.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sp, err := core.New(core.Config{
		BaseDir:         repoDir,
		WorkDir:         filepath.Join(tmp, "work"),
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager("", "", filepath.Join(tmp, "dead-ends.json"))
	mgr.V2 = NewSpineHub(filepath.Join(tmp, "spines"), nil, "", "", proxy.PolicyFile{}, mgr.Approvals)
	mgr.V2.RegisterSpine(repoDir, sp)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("upstream-ok"))
	}))

	gw := proxy.NewGateway([]string{"127.0.0.1"}, nil, nil)
	gw.SessionResolver = mgr.V2.ResolveProxySession
	gw.Broker = mgr.Approvals
	mgr.V2.SetGateGateway(gw)
	mgr.V2.SetGateEvents(gw.Events)
	mgr.V2.SetOnSessionRevoke(gw.Drop)

	const (
		adminToken = "bole_admin_secret_0123456789abcdef"
		agentToken = "bole_agent_secret_fedcba9876543210"
	)
	handler, err := NewHTTPHandlerWithAuthConfig(mgr, AuthConfig{
		AdminToken: adminToken,
		AgentToken: agentToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	canonDir, _ := canonicalSpineKey(repoDir)
	env := &gateSessionEnv{
		t:            t,
		tmp:          tmp,
		repoDir:      repoDir,
		canonDir:     canonDir,
		sp:           sp,
		mgr:          mgr,
		gw:           gw,
		apiSrv:       httptest.NewServer(handler),
		gwSrv:        httptest.NewServer(gw.HTTPHandler("")),
		upstream:     upstream,
		upstreamHost: strings.TrimPrefix(upstream.URL, "http://"),
		adminToken:   adminToken,
		agentToken:   agentToken,
	}
	t.Cleanup(func() {
		env.apiSrv.Close()
		env.gwSrv.Close()
		env.upstream.Close()
		mgr.ShutdownAll(context.Background())
	})
	return env
}

func (e *gateSessionEnv) doRaw(method, path, token, body string) (int, http.Header, []byte) {
	e.t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, e.apiSrv.URL+path, reader)
	if err != nil {
		e.t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, raw
}

func (e *gateSessionEnv) doJSON(method, path, token string, body any) (int, http.Header, []byte) {
	e.t.Helper()
	if body == nil {
		return e.doRaw(method, path, token, "")
	}
	raw, err := json.Marshal(body)
	if err != nil {
		e.t.Fatal(err)
	}
	return e.doRaw(method, path, token, string(raw))
}

func (e *gateSessionEnv) mint(sessionID string, ttlSeconds int) GateSessionReceipt {
	e.t.Helper()
	code, hdr, raw := e.doJSON(http.MethodPost, "/v2/gate/sessions", e.agentToken, map[string]any{
		"repo_dir":    e.repoDir,
		"session_id":  sessionID,
		"ttl_seconds": ttlSeconds,
	})
	if code != http.StatusCreated {
		e.t.Fatalf("POST /v2/gate/sessions(%q) = %d (%s), want 201", sessionID, code, string(raw))
	}
	if got := hdr.Get("Cache-Control"); got != "no-store" {
		e.t.Fatalf("POST /v2/gate/sessions Cache-Control = %q, want no-store", got)
	}
	var rcpt GateSessionReceipt
	if err := json.Unmarshal(raw, &rcpt); err != nil {
		e.t.Fatalf("decode receipt: %v (%s)", err, string(raw))
	}
	return rcpt
}

func (e *gateSessionEnv) revoke(token string) (int, http.Header, []byte) {
	e.t.Helper()
	return e.doJSON(http.MethodDelete, "/v2/gate/sessions", e.agentToken, map[string]any{"token": token})
}

func (e *gateSessionEnv) proxyGet(tok string, useBasic bool) (int, string) {
	e.t.Helper()
	var req *http.Request
	var err error
	if useBasic {
		req, err = http.NewRequest(http.MethodGet, e.gwSrv.URL+"/http/"+e.upstreamHost+"/ok", nil)
		if err == nil {
			req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("bole:"+tok)))
		}
	} else {
		req, err = http.NewRequest(http.MethodGet, e.gwSrv.URL+"/box/"+tok+"/http/"+e.upstreamHost+"/ok", nil)
	}
	if err != nil {
		e.t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatalf("proxy GET: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

func (e *gateSessionEnv) proxyPost(tok, path, body string) int {
	e.t.Helper()
	req, err := http.NewRequest(http.MethodPost, e.gwSrv.URL+"/box/"+tok+"/http/"+e.upstreamHost+path, strings.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatalf("proxy POST: %v", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func TestEphemeralGateSessionsIsolationTaintAndRevoke(t *testing.T) {
	env := newGateSessionEnv(t)

	s1 := env.mint("wrap-s1", 0)
	s2 := env.mint("wrap-s2", 0)
	for _, rcpt := range []GateSessionReceipt{s1, s2} {
		if rcpt.SessionID == "" || !strings.HasPrefix(rcpt.Token, "bxs_") {
			t.Fatalf("unexpected receipt: %+v", rcpt)
		}
		if rcpt.RepoDir != env.canonDir {
			t.Fatalf("receipt RepoDir = %q, want %q", rcpt.RepoDir, env.canonDir)
		}
		if rcpt.TTLSeconds != int(defaultGateSessionTTL/time.Second) {
			t.Fatalf("receipt TTLSeconds = %d, want %d", rcpt.TTLSeconds, int(defaultGateSessionTTL/time.Second))
		}
		if rcpt.ExpiresAt.IsZero() {
			t.Fatalf("receipt ExpiresAt is zero: %+v", rcpt)
		}
		if rcpt.TaintWatermark != gate.TaintPublic {
			t.Fatalf("receipt TaintWatermark = %d, want 0", rcpt.TaintWatermark)
		}
	}

	// Both sessions reach the allowed host: s1 via Basic Proxy-Authorization, s2 via /box/<tok>/ path.
	if code, body := env.proxyGet(s1.Token, true); code != http.StatusOK || body != "upstream-ok" {
		t.Fatalf("s1 proxy GET = %d (%q), want 200 upstream-ok", code, body)
	}
	if code, body := env.proxyGet(s2.Token, false); code != http.StatusOK || body != "upstream-ok" {
		t.Fatalf("s2 proxy GET = %d (%q), want 200 upstream-ok", code, body)
	}

	// Stage a proxy write on s1 so revoke must drop it via Gateway.Drop.
	if code := env.proxyPost(s1.Token, "/write", `{"secret":"body"}`); code != http.StatusAccepted {
		t.Fatalf("s1 proxy POST = %d, want 202", code)
	}
	if staged := env.gw.PendingOutbox(nil, ""); len(staged) != 1 || staged[0].BoxID != "wrap-s1" {
		t.Fatalf("expected 1 staged item for wrap-s1, got %+v", staged)
	}

	// Raise taint ONLY on s1.
	env.sp.Gate.RaiseTaint("wrap-s1", gate.TaintConfidential)

	if code, body := env.proxyGet(s1.Token, true); code != http.StatusForbidden || !strings.Contains(body, "tainted sandbox cannot disclose data") {
		t.Fatalf("tainted s1 proxy GET = %d (%q), want 403 taint block", code, body)
	}
	if code, body := env.proxyGet(s2.Token, false); code != http.StatusOK || body != "upstream-ok" {
		t.Fatalf("clean s2 proxy GET = %d (%q), want 200 unaffected", code, body)
	}

	// EventRing attributes the taint block to s1.SessionID, never to s2.
	s1Events, _, _ := env.gw.Events.Query(0, 100, "wrap-s1")
	foundBlock := false
	for _, ev := range s1Events {
		if ev.Decision == proxy.DecisionTaintBlock && strings.HasPrefix(ev.Host, "127.0.0.1") && ev.BoxID == "wrap-s1" {
			foundBlock = true
		}
	}
	if !foundBlock {
		t.Fatalf("expected TAINT_BLOCK event attributed to wrap-s1, got %+v", s1Events)
	}
	s2Events, _, _ := env.gw.Events.Query(0, 100, "wrap-s2")
	for _, ev := range s2Events {
		if ev.Decision == proxy.DecisionTaintBlock {
			t.Fatalf("s2 must not have taint-block events, got %+v", ev)
		}
	}

	// Revoke s1 via DELETE /v2/gate/sessions.
	code, hdr, raw := env.revoke(s1.Token)
	if code != http.StatusOK {
		t.Fatalf("DELETE /v2/gate/sessions(s1) = %d (%s), want 200", code, string(raw))
	}
	if got := hdr.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("DELETE Cache-Control = %q, want no-store", got)
	}
	var delResp struct {
		Status  string `json:"status"`
		Revoked bool   `json:"revoked"`
	}
	if err := json.Unmarshal(raw, &delResp); err != nil || delResp.Status != "revoked" || !delResp.Revoked {
		t.Fatalf("unexpected DELETE response: %s", string(raw))
	}

	// s1 token is immediately rejected; staged items dropped; taint stays elevated (monotonic).
	if code, _ := env.proxyGet(s1.Token, true); code != http.StatusForbidden {
		t.Fatalf("revoked s1 proxy GET = %d, want 403", code)
	}
	if staged := env.gw.PendingOutbox(nil, ""); len(staged) != 0 {
		t.Fatalf("expected staged items dropped after revoke, got %+v", staged)
	}
	if lvl := env.sp.Gate.BoxTaint("wrap-s1"); lvl != gate.TaintConfidential {
		t.Fatalf("Gate taint after revoke = %d, want %d (must never clear/lower)", lvl, gate.TaintConfidential)
	}
	if _, ok := env.mgr.V2.ResolveProxySession(s1.Token); ok {
		t.Fatal("revoked s1 token must not resolve")
	}
	if _, err := env.mgr.V2.sessionTaint(s1.Token); !errors.Is(err, proxy.ErrProxyAuthRequired) {
		t.Fatalf("sessionTaint(revoked) = %v, want ErrProxyAuthRequired", err)
	}

	// Revoking again is idempotent.
	code, _, raw = env.revoke(s1.Token)
	if code != http.StatusOK || !strings.Contains(string(raw), `"revoked":false`) {
		t.Fatalf("second DELETE s1 = %d (%s), want 200 revoked=false", code, string(raw))
	}

	// s2 remains functional until explicitly revoked.
	if code, body := env.proxyGet(s2.Token, false); code != http.StatusOK || body != "upstream-ok" {
		t.Fatalf("s2 after s1 revoke = %d (%q), want 200", code, body)
	}
	if code, _, raw := env.revoke(s2.Token); code != http.StatusOK || !strings.Contains(string(raw), `"revoked":true`) {
		t.Fatalf("DELETE s2 = %d (%s), want 200 revoked=true", code, string(raw))
	}
}

func TestEphemeralGateSessionCannotHijackOrRevokeKernelBox(t *testing.T) {
	env := newGateSessionEnv(t)

	// TryAttachBoxGateToken argument and conflict invariants.
	if err := env.sp.TryAttachBoxGateToken("", "tok"); err == nil {
		t.Fatal("TryAttachBoxGateToken with empty boxID must fail")
	}
	if err := env.sp.TryAttachBoxGateToken("box", ""); err == nil {
		t.Fatal("TryAttachBoxGateToken with empty token must fail")
	}

	// Fork a real in-kernel Box so the Spine has both an active Box instance and a kernel token.
	dev, err := ring.Generate("gate-session-ring")
	if err != nil {
		t.Fatal(err)
	}
	env.sp.EnrollRing(dev.Identity())
	if err := env.sp.Bind(ring.Goal{
		ID:           "g-kernel-box",
		Objective:    "in-kernel box isolation",
		IssuedByRing: dev.RingID,
		Quota:        box.DefaultQuota(),
		Rules:        judge.RuleSuite{ID: "r-ok", Command: "true"},
	}); err != nil {
		t.Fatal(err)
	}
	inst, err := env.sp.ForkBox("g-kernel-box", "kernel-box-1", "dev-alpine")
	if err != nil {
		t.Fatal(err)
	}
	kernelTok := inst.Spec.GateToken
	if kernelTok == "" {
		t.Fatal("expected non-empty kernel Box GateToken")
	}

	// Direct TryAttach against an active in-kernel Box must conflict and never overwrite its token.
	if err := env.sp.TryAttachBoxGateToken("kernel-box-1", "hijack-token"); !errors.Is(err, core.ErrBoxSessionConflict) {
		t.Fatalf("TryAttachBoxGateToken(active box) = %v, want ErrBoxSessionConflict", err)
	}
	if got := env.sp.BoxGateToken("kernel-box-1"); got != kernelTok {
		t.Fatalf("kernel Box token changed to %q, want original %q", got, kernelTok)
	}

	// POST /v2/gate/sessions colliding with the active in-kernel Box ID returns 409 and leaves it intact.
	code, _, raw := env.doJSON(http.MethodPost, "/v2/gate/sessions", env.agentToken, map[string]any{
		"repo_dir":   env.repoDir,
		"session_id": "kernel-box-1",
	})
	if code != http.StatusConflict {
		t.Fatalf("POST colliding with kernel box = %d (%s), want 409", code, string(raw))
	}
	if info, ok := env.mgr.V2.ResolveProxySession(kernelTok); !ok || info.BoxID != "kernel-box-1" {
		t.Fatalf("kernel box session disrupted after conflict: info=%+v ok=%v", info, ok)
	}
	if lvl, ok := env.sp.BoxTaintForToken("kernel-box-1", kernelTok); !ok || lvl != gate.TaintPublic {
		t.Fatalf("BoxTaintForToken after conflict = (%d, %v), want (0, true)", lvl, ok)
	}

	// DELETE /v2/gate/sessions with an in-kernel Box token returns 403 and does NOT revoke it.
	code, _, raw = env.revoke(kernelTok)
	if code != http.StatusForbidden || !strings.Contains(string(raw), "non-ephemeral") {
		t.Fatalf("DELETE kernel box token = %d (%s), want 403 non-ephemeral", code, string(raw))
	}
	if info, ok := env.mgr.V2.ResolveProxySession(kernelTok); !ok || info.BoxID != "kernel-box-1" {
		t.Fatalf("kernel box session revoked via DELETE /v2/gate/sessions: info=%+v ok=%v", info, ok)
	}
	if got := env.sp.BoxGateToken("kernel-box-1"); got != kernelTok {
		t.Fatalf("kernel Box token detached after forbidden DELETE: got %q want %q", got, kernelTok)
	}

	// Non-ephemeral proxy session issued via IssueProxySession is also protected.
	proxyTok, err := env.mgr.V2.IssueProxySession(env.repoDir, "kernel-proxy-1")
	if err != nil {
		t.Fatal(err)
	}
	if code, _, raw := env.revoke(proxyTok); code != http.StatusForbidden {
		t.Fatalf("DELETE non-ephemeral proxy session = %d (%s), want 403", code, string(raw))
	}
	if _, ok := env.mgr.V2.ResolveProxySession(proxyTok); !ok {
		t.Fatal("non-ephemeral proxy session must remain active after forbidden DELETE")
	}
	if code, _, raw := env.doJSON(http.MethodPost, "/v2/gate/sessions", env.agentToken, map[string]any{
		"repo_dir":   env.repoDir,
		"session_id": "kernel-proxy-1",
	}); code != http.StatusConflict {
		t.Fatalf("POST colliding with non-ephemeral proxy session = %d (%s), want 409", code, string(raw))
	}

	// Active wrap session IDs also conflict without disturbing the existing session.
	wrap := env.mint("wrap-collide", 0)
	if code, _, raw := env.doJSON(http.MethodPost, "/v2/gate/sessions", env.agentToken, map[string]any{
		"repo_dir":   env.repoDir,
		"session_id": "wrap-collide",
	}); code != http.StatusConflict {
		t.Fatalf("POST colliding with active wrap session = %d (%s), want 409", code, string(raw))
	}
	if _, ok := env.mgr.V2.ResolveProxySession(wrap.Token); !ok {
		t.Fatal("existing wrap session must remain active after conflict")
	}
	if code, _, raw := env.revoke(wrap.Token); code != http.StatusOK || !strings.Contains(string(raw), `"revoked":true`) {
		t.Fatalf("DELETE wrap-collide = %d (%s), want 200 revoked=true", code, string(raw))
	}
}

func TestEphemeralGateSessionTTLExpiryAndReaping(t *testing.T) {
	env := newGateSessionEnv(t)
	var clockMu sync.Mutex
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	env.mgr.V2.nowFunc = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	sA := env.mint("wrap-ttl-a", 10)
	sB := env.mint("wrap-ttl-b", 10)
	if sA.TTLSeconds != 10 || !sA.ExpiresAt.Equal(now.Add(10*time.Second)) {
		t.Fatalf("unexpected TTL/ExpiresAt: ttl=%d expires=%v want=%v", sA.TTLSeconds, sA.ExpiresAt, now.Add(10*time.Second))
	}
	if _, ok := env.mgr.V2.ResolveProxySession(sA.Token); !ok {
		t.Fatal("sA must resolve before expiry")
	}
	if lvl, err := env.mgr.V2.sessionTaint(sB.Token); err != nil || lvl != 0 {
		t.Fatalf("sB sessionTaint before expiry = (%d, %v), want (0, nil)", lvl, err)
	}

	advance(11 * time.Second)

	// ResolveProxySession fails closed and revokes on expiry.
	if _, ok := env.mgr.V2.ResolveProxySession(sA.Token); ok {
		t.Fatal("expired sA must fail closed in ResolveProxySession")
	}
	if env.sp.BoxGateToken("wrap-ttl-a") != "" {
		t.Fatal("expired sA token must be detached from Spine")
	}

	// sessionTaint fails closed and revokes on expiry.
	if _, err := env.mgr.V2.sessionTaint(sB.Token); !errors.Is(err, proxy.ErrProxyAuthRequired) {
		t.Fatalf("expired sB sessionTaint = %v, want ErrProxyAuthRequired", err)
	}
	if env.sp.BoxGateToken("wrap-ttl-b") != "" {
		t.Fatal("expired sB token must be detached from Spine")
	}

	// Gateway path also fails closed after expiry.
	sC := env.mint("wrap-ttl-c", 5)
	advance(6 * time.Second)
	if code, _ := env.proxyGet(sC.Token, true); code != http.StatusForbidden {
		t.Fatalf("expired sC proxy GET = %d, want 403", code)
	}

	// Expired session IDs are reaped and reusable.
	reused := env.mint("wrap-ttl-a", 10)
	if reused.SessionID != "wrap-ttl-a" || reused.Token == "" {
		t.Fatalf("re-issue after expiry failed: %+v", reused)
	}
	if code, _, raw := env.revoke(reused.Token); code != http.StatusOK || !strings.Contains(string(raw), `"revoked":true`) {
		t.Fatalf("DELETE reused session = %d (%s), want 200 revoked=true", code, string(raw))
	}
}

func TestEphemeralGateSessionCapacityAndValidation(t *testing.T) {
	env := newGateSessionEnv(t)
	var clockMu sync.Mutex
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	env.mgr.V2.nowFunc = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	// TTL validation (including int64 overflow values that would wrap to a valid duration).
	// Raw JSON bodies keep large literals valid on 32-bit builds.
	badTTLBodies := []string{
		fmt.Sprintf(`{"repo_dir":%q,"session_id":"bad-ttl","ttl_seconds":-1}`, env.repoDir),
		fmt.Sprintf(`{"repo_dir":%q,"session_id":"bad-ttl","ttl_seconds":-3600}`, env.repoDir),
		fmt.Sprintf(`{"repo_dir":%q,"session_id":"bad-ttl","ttl_seconds":-18446744073}`, env.repoDir),
		fmt.Sprintf(`{"repo_dir":%q,"session_id":"bad-ttl","ttl_seconds":288230376151711744}`, env.repoDir),
		fmt.Sprintf(`{"repo_dir":%q,"session_id":"bad-ttl","ttl_seconds":%d}`, env.repoDir, int64(maxGateSessionTTL/time.Second)+1),
	}
	for _, body := range badTTLBodies {
		code, hdr, raw := env.doRaw(http.MethodPost, "/v2/gate/sessions", env.agentToken, body)
		if code != http.StatusBadRequest {
			t.Fatalf("POST %s = %d (%s), want 400", body, code, string(raw))
		}
		if got := hdr.Get("Cache-Control"); got != "no-store" {
			t.Fatalf("error response Cache-Control = %q, want no-store", got)
		}
	}

	// Session ID validation.
	badIDs := []string{
		"..",
		"a..b",
		"bad/id",
		"bad\\id",
		"-leading",
		".leading",
		"_leading",
		"has space",
		"tab\tid",
		"a@b",
		strings.Repeat("a", 65),
	}
	for _, id := range badIDs {
		code, _, raw := env.doJSON(http.MethodPost, "/v2/gate/sessions", env.agentToken, map[string]any{
			"repo_dir":   env.repoDir,
			"session_id": id,
		})
		if code != http.StatusBadRequest {
			t.Fatalf("POST session_id=%q = %d (%s), want 400", id, code, string(raw))
		}
	}

	// Whitespace is trimmed and auto-generated IDs use the wrap- prefix.
	trimmed := env.mint("  trimmed-ok  ", 0)
	if trimmed.SessionID != "trimmed-ok" {
		t.Fatalf("trimmed SessionID = %q, want trimmed-ok", trimmed.SessionID)
	}
	if code, _, _ := env.revoke(trimmed.Token); code != http.StatusOK {
		t.Fatalf("revoke trimmed session failed: %d", code)
	}
	auto := env.mint("", 0)
	if !strings.HasPrefix(auto.SessionID, "wrap-") || len(auto.SessionID) != len("wrap-")+16 {
		t.Fatalf("auto SessionID = %q, want wrap-<16 hex>", auto.SessionID)
	}
	if code, _, _ := env.revoke(auto.Token); code != http.StatusOK {
		t.Fatalf("revoke auto session failed: %d", code)
	}

	// Strict JSON body validation for POST and DELETE.
	postBadBodies := []string{
		"{not-json",
		`{"repo_dir":"x","bogus":1}`,
		`{"repo_dir":"x"} trailing`,
		"",
	}
	for _, body := range postBadBodies {
		code, _, raw := env.doRaw(http.MethodPost, "/v2/gate/sessions", env.agentToken, body)
		if code != http.StatusBadRequest {
			t.Fatalf("POST body %q = %d (%s), want 400", body, code, string(raw))
		}
	}
	delBadBodies := []string{
		"{not-json",
		`{"token":"x","bogus":1}`,
		`{"token":""}`,
		`{"token":"   "}`,
		`{}`,
		"",
	}
	for _, body := range delBadBodies {
		code, _, raw := env.doRaw(http.MethodDelete, "/v2/gate/sessions", env.agentToken, body)
		if code != http.StatusBadRequest {
			t.Fatalf("DELETE body %q = %d (%s), want 400", body, code, string(raw))
		}
	}

	// Unknown-field JSON decode errors must never echo attacker-controlled field names.
	for _, tc := range []struct{ method, body string }{
		{http.MethodPost, `{"secret_field_xyz":1}`},
		{http.MethodDelete, `{"secret_field_xyz":1}`},
	} {
		code, _, raw := env.doRaw(tc.method, "/v2/gate/sessions", env.agentToken, tc.body)
		if code != http.StatusBadRequest {
			t.Fatalf("%s unknown-field body = %d (%s), want 400", tc.method, code, string(raw))
		}
		if !strings.Contains(string(raw), "invalid JSON request body") {
			t.Fatalf("%s decode error = %s, want fixed invalid JSON message", tc.method, string(raw))
		}
		if strings.Contains(string(raw), "secret_field_xyz") {
			t.Fatalf("%s decode error leaked unknown field name: %s", tc.method, string(raw))
		}
	}

	// DELETE must never accept a token from the URL query string.
	s := env.mint("wrap-query-check", 0)
	code, _, raw := env.doRaw(http.MethodDelete, "/v2/gate/sessions?token="+url.QueryEscape(s.Token), env.agentToken, `{}`)
	if code != http.StatusBadRequest {
		t.Fatalf("DELETE with query token = %d (%s), want 400", code, string(raw))
	}
	if _, ok := env.mgr.V2.ResolveProxySession(s.Token); !ok {
		t.Fatal("query-string token must never revoke a session")
	}
	if code, _, _ := env.revoke(s.Token); code != http.StatusOK {
		t.Fatalf("revoke query-check session failed: %d", code)
	}

	// Unsupported methods are 405 even for Admin and still carry Cache-Control: no-store.
	for _, method := range []string{http.MethodGet, http.MethodPut} {
		code, hdr, raw := env.doJSON(method, "/v2/gate/sessions", env.adminToken, nil)
		if code != http.StatusMethodNotAllowed {
			t.Fatalf("%s /v2/gate/sessions = %d (%s), want 405", method, code, string(raw))
		}
		if got := hdr.Get("Cache-Control"); got != "no-store" {
			t.Fatalf("%s Cache-Control = %q, want no-store", method, got)
		}
	}

	// Capacity cap: fill all maxEphemeralGateSessions slots.
	capTokens := make([]string, 0, maxEphemeralGateSessions)
	for i := 0; i < maxEphemeralGateSessions; i++ {
		rcpt, err := env.mgr.V2.IssueEphemeralGateSession(env.repoDir, fmt.Sprintf("cap-%d", i), 0)
		if err != nil {
			t.Fatalf("issue cap-%d: %v", i, err)
		}
		capTokens = append(capTokens, rcpt.Token)
	}
	code, hdr, raw := env.doJSON(http.MethodPost, "/v2/gate/sessions", env.agentToken, map[string]any{
		"repo_dir":   env.repoDir,
		"session_id": "cap-overflow",
	})
	if code != http.StatusTooManyRequests {
		t.Fatalf("POST over capacity = %d (%s), want 429", code, string(raw))
	}
	if got := hdr.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("429 Cache-Control = %q, want no-store", got)
	}

	// Capacity rejection must happen BEFORE allocating a Spine for an unregistered repo_dir.
	freshRepo := filepath.Join(env.tmp, "fresh-repo-cap")
	if err := os.MkdirAll(freshRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	freshCanon, freshKey := canonicalSpineKey(freshRepo)
	code, _, raw = env.doJSON(http.MethodPost, "/v2/gate/sessions", env.agentToken, map[string]any{
		"repo_dir":   freshRepo,
		"session_id": "cap-fresh-repo",
	})
	if code != http.StatusTooManyRequests {
		t.Fatalf("POST over capacity on fresh repo = %d (%s), want 429", code, string(raw))
	}
	env.mgr.V2.mu.Lock()
	_, allocated := env.mgr.V2.spines[freshCanon]
	env.mgr.V2.mu.Unlock()
	if allocated {
		t.Fatal("capacity-rejected POST allocated a new Spine for fresh repo_dir")
	}
	if _, statErr := os.Stat(filepath.Join(env.mgr.V2.workRoot, "spine-"+freshKey)); !os.IsNotExist(statErr) {
		t.Fatalf("capacity-rejected POST created spine state dir: stat err=%v", statErr)
	}

	// Revoking one session frees a slot immediately.
	code, _, raw = env.revoke(capTokens[0])
	if code != http.StatusOK || !strings.Contains(string(raw), `"revoked":true`) {
		t.Fatalf("revoke cap-0 = %d (%s), want 200 revoked=true", code, string(raw))
	}
	code, _, raw = env.doJSON(http.MethodPost, "/v2/gate/sessions", env.agentToken, map[string]any{
		"repo_dir":   env.repoDir,
		"session_id": "cap-after-revoke",
	})
	if code != http.StatusCreated {
		t.Fatalf("POST after revoke = %d (%s), want 201", code, string(raw))
	}
	var afterRevokeRcpt GateSessionReceipt
	if err := json.Unmarshal(raw, &afterRevokeRcpt); err != nil {
		t.Fatal(err)
	}
	if code, _, raw := env.revoke(afterRevokeRcpt.Token); code != http.StatusOK || !strings.Contains(string(raw), `"revoked":true`) {
		t.Fatalf("revoke cap-after-revoke = %d (%s), want 200 revoked=true", code, string(raw))
	}

	// Expire all remaining slots; a new POST must reap them and succeed.
	advance(2 * time.Hour)
	code, _, raw = env.doJSON(http.MethodPost, "/v2/gate/sessions", env.agentToken, map[string]any{
		"repo_dir":   env.repoDir,
		"session_id": "cap-after-expiry",
	})
	if code != http.StatusCreated {
		t.Fatalf("POST after expiry reap = %d (%s), want 201", code, string(raw))
	}
	var afterExpiryRcpt GateSessionReceipt
	if err := json.Unmarshal(raw, &afterExpiryRcpt); err != nil {
		t.Fatal(err)
	}
	if code, _, raw := env.revoke(afterExpiryRcpt.Token); code != http.StatusOK || !strings.Contains(string(raw), `"revoked":true`) {
		t.Fatalf("revoke cap-after-expiry = %d (%s), want 200 revoked=true", code, string(raw))
	}
}

func TestEphemeralGateSessionsConcurrentStress(t *testing.T) {
	env := newGateSessionEnv(t)
	hub := env.mgr.V2

	const (
		workers    = 4
		iterations = 12
	)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				sessionID := fmt.Sprintf("stress-%d-%d", w, i)
				rcpt, err := hub.IssueEphemeralGateSession(env.repoDir, sessionID, 0)
				if err != nil {
					if errors.Is(err, ErrTooManyGateSessions) || errors.Is(err, ErrGateSessionConflict) {
						continue
					}
					t.Errorf("worker %d iter %d issue: %v", w, i, err)
					return
				}
				_, _ = hub.ResolveProxySession(rcpt.Token)
				_, _ = hub.sessionTaint(rcpt.Token)
				env.sp.Gate.RaiseTaint(sessionID, gate.TaintInternal)
				if _, err := hub.RevokeEphemeralGateSession(rcpt.Token); err != nil {
					t.Errorf("worker %d iter %d revoke: %v", w, i, err)
					return
				}
			}
		}(w)
	}

	// Concurrent same-ID contention: exactly one issuer wins, the rest conflict.
	const contenders = 8
	start := make(chan struct{})
	var (
		mu      sync.Mutex
		winners []GateSessionReceipt
		conflic = 0
		otherEr = []error{}
	)
	var cwg sync.WaitGroup
	for i := 0; i < contenders; i++ {
		cwg.Add(1)
		go func() {
			defer cwg.Done()
			<-start
			rcpt, err := hub.IssueEphemeralGateSession(env.repoDir, "stress-same-id", 0)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				winners = append(winners, rcpt)
			case errors.Is(err, ErrGateSessionConflict):
				conflic++
			default:
				otherEr = append(otherEr, err)
			}
		}()
	}
	close(start)
	cwg.Wait()
	if len(otherEr) > 0 {
		t.Fatalf("unexpected contention errors: %v", otherEr)
	}
	if len(winners) != 1 || conflic != contenders-1 {
		t.Fatalf("same-ID contention: winners=%d conflicts=%d, want 1/%d", len(winners), conflic, contenders-1)
	}
	if _, err := hub.RevokeEphemeralGateSession(winners[0].Token); err != nil {
		t.Fatalf("revoke contention winner: %v", err)
	}

	wg.Wait()
}

func TestEphemeralGateSessionDiscardCannotClearTaint(t *testing.T) {
	env := newGateSessionEnv(t)

	sess := env.mint("wrap-discard", 0)
	env.sp.Gate.RaiseTaint("wrap-discard", gate.TaintConfidential)

	// Active ephemeral session: POST /v2/discard must conflict and leave the session intact.
	code, _, raw := env.doJSON(http.MethodPost, "/v2/discard", env.agentToken, map[string]any{
		"repo_dir":  env.repoDir,
		"branch_id": "wrap-discard",
		"reason":    "attempt to discard active wrap session",
	})
	if code != http.StatusConflict {
		t.Fatalf("POST /v2/discard active wrap session = %d (%s), want 409", code, string(raw))
	}
	if info, ok := env.mgr.V2.ResolveProxySession(sess.Token); !ok || info.BoxID != "wrap-discard" {
		t.Fatalf("active wrap session disrupted by discard: info=%+v ok=%v", info, ok)
	}
	if got := env.sp.BoxGateToken("wrap-discard"); got != sess.Token {
		t.Fatalf("active wrap token detached by discard: got %q want %q", got, sess.Token)
	}
	if lvl := env.sp.Gate.BoxTaint("wrap-discard"); lvl != gate.TaintConfidential {
		t.Fatalf("active wrap taint after discard = %d, want %d", lvl, gate.TaintConfidential)
	}

	// Revoke the session, then attempt to discard the revoked session ID: it must never clear taint.
	if code, _, raw := env.revoke(sess.Token); code != http.StatusOK || !strings.Contains(string(raw), `"revoked":true`) {
		t.Fatalf("DELETE wrap-discard = %d (%s), want 200 revoked=true", code, string(raw))
	}
	code, _, raw = env.doJSON(http.MethodPost, "/v2/discard", env.agentToken, map[string]any{
		"repo_dir":  env.repoDir,
		"branch_id": "wrap-discard",
		"reason":    "attempt to discard revoked wrap session",
	})
	if code == http.StatusOK {
		t.Fatalf("POST /v2/discard revoked wrap session = 200 (%s), want error", string(raw))
	}
	if lvl := env.sp.Gate.BoxTaint("wrap-discard"); lvl != gate.TaintConfidential {
		t.Fatalf("revoked wrap taint cleared by discard: got %d, want %d", lvl, gate.TaintConfidential)
	}

	// An arbitrary never-issued wrap session ID must not clear taint either.
	env.sp.Gate.RaiseTaint("wrap-arbitrary", gate.TaintLocalOnly)
	code, _, raw = env.doJSON(http.MethodPost, "/v2/discard", env.agentToken, map[string]any{
		"repo_dir":  env.repoDir,
		"branch_id": "wrap-arbitrary",
	})
	if code == http.StatusOK {
		t.Fatalf("POST /v2/discard arbitrary wrap session = 200 (%s), want error", string(raw))
	}
	if lvl := env.sp.Gate.BoxTaint("wrap-arbitrary"); lvl != gate.TaintLocalOnly {
		t.Fatalf("arbitrary wrap taint cleared by discard: got %d, want %d", lvl, gate.TaintLocalOnly)
	}
}

func TestEphemeralGateSessionPostAttachRollbackLeavesNoOrphan(t *testing.T) {
	env := newGateSessionEnv(t)

	first := env.mint("wrap-reused-id", 0)

	// Register a second Spine for the same repo_dir so TryAttachBoxGateToken succeeds on the
	// new Spine while the hub-level (canonDir, sessionID) conflict check fails after attach.
	sp2, err := core.New(core.Config{
		BaseDir:         env.repoDir,
		WorkDir:         filepath.Join(env.tmp, "work2"),
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatal(err)
	}
	env.mgr.V2.RegisterSpine(env.repoDir, sp2)

	if _, err := env.mgr.V2.IssueEphemeralGateSession(env.repoDir, "wrap-reused-id", 0); !errors.Is(err, ErrGateSessionConflict) {
		t.Fatalf("IssueEphemeralGateSession conflict = %v, want ErrGateSessionConflict", err)
	}
	if got := sp2.BoxGateToken("wrap-reused-id"); got != "" {
		t.Fatalf("post-attach rollback orphaned token on Spine: got %q", got)
	}
	if got := env.sp.BoxGateToken("wrap-reused-id"); got != first.Token {
		t.Fatalf("existing session token disturbed: got %q want %q", got, first.Token)
	}
	if info, ok := env.mgr.V2.ResolveProxySession(first.Token); !ok || info.BoxID != "wrap-reused-id" {
		t.Fatalf("existing session disrupted: info=%+v ok=%v", info, ok)
	}
	if got := env.mgr.V2.ActiveProxySessionCount(); got != 1 {
		t.Fatalf("ActiveProxySessionCount = %d, want 1", got)
	}
	if _, err := env.mgr.V2.RevokeEphemeralGateSession(first.Token); err != nil {
		t.Fatalf("revoke first session: %v", err)
	}
	if err := env.sp.Close(); err != nil {
		t.Fatalf("close first spine: %v", err)
	}
}

func TestEphemeralGateSessionBlocksForkAndHandoff(t *testing.T) {
	env := newGateSessionEnv(t)

	dev, err := ring.Generate("gate-session-fork-ring")
	if err != nil {
		t.Fatal(err)
	}
	env.sp.EnrollRing(dev.Identity())
	if err := env.sp.Bind(ring.Goal{
		ID:           "g-wrap-conflict",
		Objective:    "wrap session cannot be forked over",
		IssuedByRing: dev.RingID,
		Quota:        box.DefaultQuota(),
		Rules:        judge.RuleSuite{ID: "r-ok", Command: "true"},
	}); err != nil {
		t.Fatal(err)
	}

	sess := env.mint("wrap-fork-target", 0)
	env.sp.Gate.RaiseTaint("wrap-fork-target", gate.TaintInternal)

	if _, err := env.sp.ForkBox("g-wrap-conflict", "wrap-fork-target", "dev-alpine"); !errors.Is(err, core.ErrBoxSessionConflict) {
		t.Fatalf("ForkBox against active wrap session = %v, want ErrBoxSessionConflict", err)
	}
	if info, ok := env.mgr.V2.ResolveProxySession(sess.Token); !ok || info.BoxID != "wrap-fork-target" {
		t.Fatalf("wrap session disrupted by ForkBox conflict: info=%+v ok=%v", info, ok)
	}
	if got := env.sp.BoxGateToken("wrap-fork-target"); got != sess.Token {
		t.Fatalf("wrap token after ForkBox conflict = %q, want %q", got, sess.Token)
	}
	if lvl := env.sp.Gate.BoxTaint("wrap-fork-target"); lvl != gate.TaintInternal {
		t.Fatalf("wrap taint after ForkBox conflict = %d, want %d", lvl, gate.TaintInternal)
	}

	if _, _, err := env.sp.Handoff(core.HandoffRequest{
		GoalID:      "g-wrap-conflict",
		FromAgent:   "model-a",
		ToAgent:     "model-b",
		ToClearance: gate.TaintLocalOnly,
		NewBranchID: "wrap-fork-target",
		ImageName:   "dev-alpine",
	}); !errors.Is(err, core.ErrBoxSessionConflict) {
		t.Fatalf("Handoff against active wrap session = %v, want ErrBoxSessionConflict", err)
	}
	if info, ok := env.mgr.V2.ResolveProxySession(sess.Token); !ok || info.BoxID != "wrap-fork-target" {
		t.Fatalf("wrap session disrupted by Handoff conflict: info=%+v ok=%v", info, ok)
	}
	if got := env.sp.BoxGateToken("wrap-fork-target"); got != sess.Token {
		t.Fatalf("wrap token after Handoff conflict = %q, want %q", got, sess.Token)
	}
	if code, _, raw := env.revoke(sess.Token); code != http.StatusOK || !strings.Contains(string(raw), `"revoked":true`) {
		t.Fatalf("DELETE wrap-fork-target = %d (%s), want 200 revoked=true", code, string(raw))
	}
}

func TestEphemeralGateSessionAfterAttachHubCloseRollsBack(t *testing.T) {
	env := newGateSessionEnv(t)
	hub := env.mgr.V2
	const sessionID = "wrap-hook-close"
	var attachedToken string
	hub.afterEphemeralAttach = func(sid, token string) {
		if sid != sessionID {
			t.Errorf("afterEphemeralAttach sessionID = %q, want %q", sid, sessionID)
		}
		if got := env.sp.BoxGateToken(sid); got != token {
			t.Errorf("token must be attached before hook: got %q want %q", got, token)
		}
		attachedToken = token
		hub.CloseAll()
	}
	if _, err := hub.IssueEphemeralGateSession(env.repoDir, sessionID, 0); !errors.Is(err, ErrHubClosed) {
		t.Fatalf("IssueEphemeralGateSession after hub close = %v, want ErrHubClosed", err)
	}
	if attachedToken == "" {
		t.Fatal("afterEphemeralAttach hook did not run")
	}
	if got := env.sp.BoxGateToken(sessionID); got != "" {
		t.Fatalf("post-attach rollback left token attached: got %q", got)
	}
	hub.mu.Lock()
	pending := hub.pendingEphemeral
	hub.mu.Unlock()
	if pending != 0 {
		t.Fatalf("pendingEphemeral = %d after rollback, want 0", pending)
	}
}

func TestEphemeralGateSessionAfterAttachConflictRollsBack(t *testing.T) {
	env := newGateSessionEnv(t)
	hub := env.mgr.V2
	const sessionID = "wrap-hook-conflict"
	const injectedToken = "bxs_injected_conflict"
	hookRan := false
	hub.afterEphemeralAttach = func(sid, token string) {
		hookRan = true
		if got := env.sp.BoxGateToken(sid); got != token {
			t.Errorf("token must be attached before hook: got %q want %q", got, token)
		}
		hub.mu.Lock()
		hub.boxSessions[injectedToken] = boxProxySession{
			token:      injectedToken,
			sessionKey: "sess-injected-conflict",
			boxID:      sid,
			repoDir:    env.canonDir,
			spine:      env.sp,
			ephemeral:  true,
			expiresAt:  hub.now().Add(time.Hour),
		}
		hub.mu.Unlock()
	}
	if _, err := hub.IssueEphemeralGateSession(env.repoDir, sessionID, 0); !errors.Is(err, ErrGateSessionConflict) {
		t.Fatalf("IssueEphemeralGateSession with injected conflict = %v, want ErrGateSessionConflict", err)
	}
	if !hookRan {
		t.Fatal("afterEphemeralAttach hook did not run")
	}
	if got := env.sp.BoxGateToken(sessionID); got != "" {
		t.Fatalf("post-attach rollback left token attached: got %q", got)
	}
	hub.mu.Lock()
	delete(hub.boxSessions, injectedToken)
	pending := hub.pendingEphemeral
	hub.mu.Unlock()
	if pending != 0 {
		t.Fatalf("pendingEphemeral = %d after rollback, want 0", pending)
	}
}

func TestEphemeralGateSessionAfterAttachCapacityRollsBack(t *testing.T) {
	env := newGateSessionEnv(t)
	hub := env.mgr.V2
	const sessionID = "wrap-hook-capacity"
	hookRan := false
	hub.afterEphemeralAttach = func(sid, token string) {
		hookRan = true
		if got := env.sp.BoxGateToken(sid); got != token {
			t.Errorf("token must be attached before hook: got %q want %q", got, token)
		}
		hub.mu.Lock()
		for i := 0; i < maxEphemeralGateSessions; i++ {
			tok := fmt.Sprintf("bxs_fill_%02d", i)
			hub.boxSessions[tok] = boxProxySession{
				token:      tok,
				sessionKey: fmt.Sprintf("sess-fill-%02d", i),
				boxID:      fmt.Sprintf("fill-%02d", i),
				repoDir:    env.canonDir,
				spine:      env.sp,
				ephemeral:  true,
				expiresAt:  hub.now().Add(time.Hour),
			}
		}
		hub.mu.Unlock()
	}
	if _, err := hub.IssueEphemeralGateSession(env.repoDir, sessionID, 0); !errors.Is(err, ErrTooManyGateSessions) {
		t.Fatalf("IssueEphemeralGateSession after capacity fill = %v, want ErrTooManyGateSessions", err)
	}
	if !hookRan {
		t.Fatal("afterEphemeralAttach hook did not run")
	}
	if got := env.sp.BoxGateToken(sessionID); got != "" {
		t.Fatalf("post-attach rollback left token attached: got %q", got)
	}
	hub.mu.Lock()
	for i := 0; i < maxEphemeralGateSessions; i++ {
		delete(hub.boxSessions, fmt.Sprintf("bxs_fill_%02d", i))
	}
	pending := hub.pendingEphemeral
	hub.mu.Unlock()
	if pending != 0 {
		t.Fatalf("pendingEphemeral = %d after rollback, want 0", pending)
	}
}

func TestEphemeralRevokePathNeverRevokesKernelBoxSession(t *testing.T) {
	env := newGateSessionEnv(t)
	hub := env.mgr.V2

	dev, err := ring.Generate("gate-session-non-ephemeral-ring")
	if err != nil {
		t.Fatal(err)
	}
	env.sp.EnrollRing(dev.Identity())
	if err := env.sp.Bind(ring.Goal{
		ID:           "g-non-ephemeral",
		Objective:    "kernel box session is never ephemeral",
		IssuedByRing: dev.RingID,
		Quota:        box.DefaultQuota(),
		Rules:        judge.RuleSuite{ID: "r-ok", Command: "true"},
	}); err != nil {
		t.Fatal(err)
	}
	inst, err := env.sp.ForkBox("g-non-ephemeral", "kernel-box-noneph", "dev-alpine")
	if err != nil {
		t.Fatal(err)
	}
	kernelTok := inst.Spec.GateToken
	if kernelTok == "" {
		t.Fatal("expected non-empty kernel Box GateToken")
	}

	// Direct ephemeral-only revoke must refuse a kernel Box session.
	revoked, notEphemeral := hub.revokeToken(kernelTok, true)
	if revoked || !notEphemeral {
		t.Fatalf("revokeToken(kernelBox, true) = (revoked=%v, notEphemeral=%v), want (false, true)", revoked, notEphemeral)
	}
	if info, ok := hub.ResolveProxySession(kernelTok); !ok || info.BoxID != "kernel-box-noneph" {
		t.Fatalf("kernel box session revoked: info=%+v ok=%v", info, ok)
	}
	if got := env.sp.BoxGateToken("kernel-box-noneph"); got != kernelTok {
		t.Fatalf("kernel Box token detached: got %q want %q", got, kernelTok)
	}
	if _, err := hub.sessionTaint(kernelTok); err != nil {
		t.Fatalf("sessionTaint(kernelBox) = %v, want nil", err)
	}

	// Even if a non-ephemeral entry carries a past expiresAt, the expiry paths must not revoke it.
	past := hub.now().Add(-time.Hour)
	hub.mu.Lock()
	sess := hub.boxSessions[kernelTok]
	sess.expiresAt = past
	hub.boxSessions[kernelTok] = sess
	hub.mu.Unlock()
	if info, ok := hub.ResolveProxySession(kernelTok); !ok || info.BoxID != "kernel-box-noneph" {
		t.Fatalf("ResolveProxySession treated non-ephemeral past-expiry token as expired: info=%+v ok=%v", info, ok)
	}
	if _, err := hub.sessionTaint(kernelTok); err != nil {
		t.Fatalf("sessionTaint treated non-ephemeral past-expiry token as expired: %v", err)
	}
	if revoked, notEphemeral := hub.revokeToken(kernelTok, true); revoked || !notEphemeral {
		t.Fatalf("second revokeToken(kernelBox, true) = (%v, %v), want (false, true)", revoked, notEphemeral)
	}
	if info, ok := hub.ResolveProxySession(kernelTok); !ok || info.BoxID != "kernel-box-noneph" {
		t.Fatalf("kernel box session revoked after expiry-path probe: info=%+v ok=%v", info, ok)
	}
	if got := env.sp.BoxGateToken("kernel-box-noneph"); got != kernelTok {
		t.Fatalf("kernel Box token detached after expiry-path probe: got %q want %q", got, kernelTok)
	}
}
