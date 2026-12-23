package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/core"
	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/proxy"
	"github.com/hi-donzy/aionos/internal/ring"
)

func TestAuthConfigFailClosed(t *testing.T) {
	mgr := NewManager("", "", filepath.Join(t.TempDir(), "dead-ends.json"))

	// Agent token without Admin token must fail closed.
	if _, err := NewHTTPHandlerWithAuthConfig(mgr, AuthConfig{AgentToken: "agent-only-tok"}); err == nil {
		t.Fatal("expected error when AgentToken is set without AdminToken")
	}

	// Equal Admin and Agent tokens must fail closed.
	if _, err := NewHTTPHandlerWithAuthConfig(mgr, AuthConfig{AdminToken: "same-token", AgentToken: "same-token"}); err == nil {
		t.Fatal("expected error when AdminToken == AgentToken")
	}

	// Whitespace-only or leading/trailing whitespace tokens must fail closed.
	badConfigs := []AuthConfig{
		{AdminToken: "   "},
		{AdminToken: "\t\n"},
		{AdminToken: "admin-tok", AgentToken: "   "},
		{AdminToken: "secret\n", AgentToken: "secret"},
		{AdminToken: "secret", AgentToken: "secret\n"},
		{AdminToken: " secret", AgentToken: "other"},
		{AdminToken: "admin-tok", AgentToken: " agent-tok"},
	}
	for _, cfg := range badConfigs {
		if _, err := NewHTTPHandlerWithAuthConfig(mgr, cfg); err == nil {
			t.Fatalf("expected error for whitespace token config %+q, got nil", cfg)
		}
	}

	// Legacy single-token constructor must trim whitespace and never return a nil handler.
	hTrim := NewHTTPHandlerWithAuth(mgr, "legacy-secret\n")
	if hTrim == nil {
		t.Fatal("NewHTTPHandlerWithAuth returned nil for newline-terminated token")
	}
	srvTrim := httptest.NewServer(hTrim)
	defer srvTrim.Close()
	reqBad, _ := http.NewRequest(http.MethodGet, srvTrim.URL+"/v2/rings", nil)
	respBad, err := http.DefaultClient.Do(reqBad)
	if err != nil {
		t.Fatal(err)
	}
	respBad.Body.Close()
	if respBad.StatusCode != http.StatusUnauthorized {
		t.Fatalf("legacy trimmed auth without token = %d, want 401", respBad.StatusCode)
	}
	reqGood, _ := http.NewRequest(http.MethodGet, srvTrim.URL+"/v2/rings", nil)
	reqGood.Header.Set("Authorization", "Bearer legacy-secret")
	respGood, err := http.DefaultClient.Do(reqGood)
	if err != nil {
		t.Fatal(err)
	}
	respGood.Body.Close()
	if respGood.StatusCode != http.StatusOK {
		t.Fatalf("legacy trimmed auth with token = %d, want 200", respGood.StatusCode)
	}
	hWS := NewHTTPHandlerWithAuth(mgr, "   \n")
	if hWS == nil {
		t.Fatal("NewHTTPHandlerWithAuth returned nil for whitespace-only token")
	}
	srvWS := httptest.NewServer(hWS)
	defer srvWS.Close()
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/v2/images"},
		{http.MethodPost, "/v2/rings"},
	} {
		reqWS, _ := http.NewRequest(tc.method, srvWS.URL+tc.path, nil)
		respWS, err := http.DefaultClient.Do(reqWS)
		if err != nil {
			t.Fatal(err)
		}
		respWS.Body.Close()
		if respWS.StatusCode != http.StatusInternalServerError {
			t.Fatalf("whitespace-only NewHTTPHandlerWithAuth %s %s = %d, want 500 fail-closed", tc.method, tc.path, respWS.StatusCode)
		}
	}

	// Valid split tokens succeed.
	if _, err := NewHTTPHandlerWithAuthConfig(mgr, AuthConfig{AdminToken: "admin-tok", AgentToken: "agent-tok"}); err != nil {
		t.Fatalf("unexpected error for distinct Admin/Agent tokens: %v", err)
	}

	// Unauthenticated mode succeeds.
	if _, err := NewHTTPHandlerWithAuthConfig(mgr, AuthConfig{}); err != nil {
		t.Fatalf("unexpected error for empty AuthConfig: %v", err)
	}
}

func TestSplitAuthRouteMatrix(t *testing.T) {
	tmp := t.TempDir()
	repoDir := filepath.Join(tmp, "repo")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "hello.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	sp, err := core.New(core.Config{
		BaseDir:         repoDir,
		WorkDir:         workDir,
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatal(err)
	}

	mgr := NewManager("", "", filepath.Join(tmp, "dead-ends.json"))
	mgr.V2 = NewSpineHub(filepath.Join(tmp, "spines"), nil, "", "", proxy.PolicyFile{}, mgr.Approvals)
	mgr.V2.RegisterSpine(repoDir, sp)
	defer mgr.ShutdownAll(context.Background())

	const (
		adminToken = "bole_admin_secret_0123456789abcdef"
		agentToken = "bole_agent_secret_fedcba9876543210"
		badToken   = "bole_wrong_secret_0000000000000000"
	)

	handler, err := NewHTTPHandlerWithAuthConfig(mgr, AuthConfig{
		AdminToken: adminToken,
		AgentToken: agentToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler)
	defer srv.Close()

	doReq := func(method, path, token string, useAPIKey bool, body any) (int, []byte) {
		t.Helper()
		var reader io.Reader
		if body != nil {
			switch v := body.(type) {
			case string:
				reader = strings.NewReader(v)
			default:
				raw, err := json.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				reader = bytes.NewReader(raw)
			}
		}
		req, err := http.NewRequest(method, srv.URL+path, reader)
		if err != nil {
			t.Fatal(err)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			if useAPIKey {
				req.Header.Set("X-API-Key", token)
			} else {
				req.Header.Set("Authorization", "Bearer "+token)
			}
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, out
	}

	// 1. /health remains public (200 OK without token) and reports split auth flags.
	status, healthBody := doReq(http.MethodGet, "/health", "", false, nil)
	if status != http.StatusOK {
		t.Fatalf("GET /health unauthenticated = %d, want 200", status)
	}
	var health map[string]any
	if err := json.Unmarshal(healthBody, &health); err != nil {
		t.Fatal(err)
	}
	if health["authRequired"] != true || health["agentTokenAuth"] != true {
		t.Fatalf("unexpected /health payload: %+v", health)
	}

	// 2. Missing and invalid tokens return 401 Unauthorized on both Agent-allowed and Admin-only routes.
	unauthChecks := []struct{ method, path string }{
		{http.MethodGet, "/"},
		{http.MethodGet, "/v2/architecture"},
		{http.MethodGet, "/v2/rings"},
		{http.MethodPost, "/v2/rings"},
		{http.MethodGet, "/v2/branches?repoDir=" + url.QueryEscape(repoDir)},
		{http.MethodPost, "/v2/branches"},
		{http.MethodGet, "/v2/pending?repoDir=" + url.QueryEscape(repoDir)},
		{http.MethodGet, "/v2/diff?repoDir=" + url.QueryEscape(repoDir) + "&branch=b-agent-1"},
		{http.MethodGet, "/v2/log?repoDir=" + url.QueryEscape(repoDir)},
		{http.MethodGet, "/v2/handoff?repoDir=" + url.QueryEscape(repoDir)},
		{http.MethodPost, "/v2/evolve"},
		{http.MethodPost, "/v2/collapse"},
		{http.MethodGet, "/v2/images"},
		{http.MethodGet, "/v2/schedules"},
		{http.MethodGet, "/v2/gate/events"},
		{http.MethodGet, "/v2/gate/sessions"},
		{http.MethodPost, "/v2/gate/sessions"},
		{http.MethodDelete, "/v2/gate/sessions"},
		{http.MethodGet, "/approvals"},
	}
	for _, tc := range unauthChecks {
		if code, _ := doReq(tc.method, tc.path, "", false, nil); code != http.StatusUnauthorized {
			t.Fatalf("missing token %s %s = %d, want 401", tc.method, tc.path, code)
		}
		if code, _ := doReq(tc.method, tc.path, badToken, false, nil); code != http.StatusUnauthorized {
			t.Fatalf("invalid Bearer %s %s = %d, want 401", tc.method, tc.path, code)
		}
		if code, _ := doReq(tc.method, tc.path, badToken, true, nil); code != http.StatusUnauthorized {
			t.Fatalf("invalid X-API-Key %s %s = %d, want 401", tc.method, tc.path, code)
		}
	}

	// 3. Enroll a Ring with Admin token so end-to-end Agent proposal flows work.
	dev, err := ring.Generate("split-auth-ring")
	if err != nil {
		t.Fatal(err)
	}
	if code, raw := doReq(http.MethodPost, "/v2/rings", adminToken, false, dev.Identity()); code != http.StatusCreated {
		t.Fatalf("Admin POST /v2/rings = %d (%s), want 201", code, string(raw))
	}

	// 4. Every route on the Agent allowlist MUST succeed with Agent token.
	// GET /health
	if code, _ := doReq(http.MethodGet, "/health", agentToken, false, nil); code != http.StatusOK {
		t.Fatalf("Agent GET /health = %d, want 200", code)
	}
	// GET /v2/architecture (via X-API-Key too)
	if code, _ := doReq(http.MethodGet, "/v2/architecture", agentToken, true, nil); code != http.StatusOK {
		t.Fatalf("Agent GET /v2/architecture = %d, want 200", code)
	}
	// GET /v2/rings
	if code, _ := doReq(http.MethodGet, "/v2/rings", agentToken, false, nil); code != http.StatusOK {
		t.Fatalf("Agent GET /v2/rings = %d, want 200", code)
	}
	// GET /v2/branches
	if code, _ := doReq(http.MethodGet, "/v2/branches?repoDir="+url.QueryEscape(repoDir), agentToken, false, nil); code != http.StatusOK {
		t.Fatalf("Agent GET /v2/branches = %d, want 200", code)
	}
	// GET /v2/pending
	if code, _ := doReq(http.MethodGet, "/v2/pending?repoDir="+url.QueryEscape(repoDir), agentToken, false, nil); code != http.StatusOK {
		t.Fatalf("Agent GET /v2/pending = %d, want 200", code)
	}
	// GET /v2/log
	if code, _ := doReq(http.MethodGet, "/v2/log?repoDir="+url.QueryEscape(repoDir), agentToken, false, nil); code != http.StatusOK {
		t.Fatalf("Agent GET /v2/log = %d, want 200", code)
	}
	// GET /v2/handoff (read-only clearance-filtered view)
	if code, raw := doReq(http.MethodGet, "/v2/handoff?repoDir="+url.QueryEscape(repoDir), agentToken, false, nil); code != http.StatusOK {
		t.Fatalf("Agent GET /v2/handoff = %d (%s), want 200", code, string(raw))
	}
	// GET /v2/handoff rejects malformed, negative, or out-of-lattice clearance with 400.
	for _, badClearance := range []string{"abc", "-1", "1.5", "4", "99"} {
		if code, raw := doReq(http.MethodGet, "/v2/handoff?repoDir="+url.QueryEscape(repoDir)+"&clearance="+url.QueryEscape(badClearance), agentToken, false, nil); code != http.StatusBadRequest {
			t.Fatalf("Agent GET /v2/handoff?clearance=%s = %d (%s), want 400", badClearance, code, string(raw))
		}
	}
	for clearance := 0; clearance <= 3; clearance++ {
		path := "/v2/handoff?repoDir=" + url.QueryEscape(repoDir) + "&clearance=" + url.QueryEscape(string(rune('0'+clearance)))
		if code, raw := doReq(http.MethodGet, path, agentToken, false, nil); code != http.StatusOK {
			t.Fatalf("Agent GET /v2/handoff?clearance=%d = %d (%s), want 200", clearance, code, string(raw))
		}
	}

	// POST /v2/evolve (evolve two orthogonal branches for compose + collapse tests)
	const goalID = "g-agent-split"
	var firstProof judge.Proof
	for i, tc := range []struct{ id, cmd string }{
		{"b-agent-1", "printf 'a\n' > a.txt"},
		{"b-agent-2", "printf 'b\n' > b.txt"},
	} {
		code, raw := doReq(http.MethodPost, "/v2/evolve", agentToken, false, map[string]any{
			"repo_dir":  repoDir,
			"branch_id": tc.id,
			"command":   tc.cmd,
			"goal": ring.Goal{
				ID:           goalID,
				Objective:    "agent proposal edit",
				IssuedByRing: dev.RingID,
				Quota:        box.Quota{MaxSteps: 8, MaxTokens: 4000, MaxCostMicros: 4000, MaxWallTime: 30 * time.Second, MaxDiskBytes: 4 << 20},
				Rules:        judge.RuleSuite{ID: "r-ok", Command: "true"},
			},
		})
		if code != http.StatusOK {
			t.Fatalf("Agent POST /v2/evolve(%s) = %d (%s), want 200", tc.id, code, string(raw))
		}
		if i == 0 {
			var evOut struct {
				Proof judge.Proof `json:"proof"`
			}
			if err := json.Unmarshal(raw, &evOut); err != nil {
				t.Fatal(err)
			}
			firstProof = evOut.Proof
		}
	}

	// POST /v2/race
	if code, raw := doReq(http.MethodPost, "/v2/race", agentToken, false, map[string]any{
		"repo_dir": repoDir,
		"race": core.RaceRequest{
			Goal: ring.Goal{
				ID:           "g-agent-race",
				Objective:    "agent race",
				IssuedByRing: dev.RingID,
				Quota:        box.DefaultQuota(),
				Rules:        judge.RuleSuite{ID: "r-race", Command: "true"},
			},
			Candidates: []core.RaceCandidate{{ImageName: "dev-alpine", Command: "printf 'r\n' > race.txt"}},
			Count:      1,
		},
	}); code != http.StatusOK {
		t.Fatalf("Agent POST /v2/race = %d (%s), want 200", code, string(raw))
	}

	// POST /v2/compose
	if code, raw := doReq(http.MethodPost, "/v2/compose", agentToken, false, map[string]any{
		"repo_dir":         repoDir,
		"branch_1":         "b-agent-1",
		"branch_2":         "b-agent-2",
		"merged_branch_id": "b-agent-composed",
		"read_set_1":       []string{},
		"read_set_2":       []string{},
	}); code != http.StatusOK {
		t.Fatalf("Agent POST /v2/compose = %d (%s), want 200", code, string(raw))
	}

	// GET /v2/diff (Agent token MUST be allowed on read-only verified diff)
	if code, raw := doReq(http.MethodGet, "/v2/diff?repoDir="+url.QueryEscape(repoDir)+"&branch=b-agent-1", agentToken, false, nil); code != http.StatusOK {
		t.Fatalf("Agent GET /v2/diff = %d (%s), want 200", code, string(raw))
	}

	// POST /v2/discard
	if code, raw := doReq(http.MethodPost, "/v2/discard", agentToken, false, map[string]any{
		"repo_dir":  repoDir,
		"branch_id": "b-agent-composed",
		"reason":    "agent discards superseded candidate",
	}); code != http.StatusOK {
		t.Fatalf("Agent POST /v2/discard = %d (%s), want 200", code, string(raw))
	}

	// POST /v2/handoff (on g-agent-race so b-agent-1 stays live for Admin /v2/collapse verification)
	if code, raw := doReq(http.MethodPost, "/v2/handoff", agentToken, false, map[string]any{
		"repo_dir":      repoDir,
		"goal_id":       "g-agent-race",
		"from_agent":    "agent-a",
		"to_agent":      "agent-b",
		"to_clearance":  2,
		"new_branch_id": "b-agent-handoff",
	}); code != http.StatusOK {
		t.Fatalf("Agent POST /v2/handoff = %d (%s), want 200", code, string(raw))
	}

	// POST /v2/gate/stage
	stageCode, stageRaw := doReq(http.MethodPost, "/v2/gate/stage", agentToken, false, map[string]any{
		"repo_dir":  repoDir,
		"box_id":    "b-agent-1",
		"connector": "email",
		"operation": "send",
		"target":    "ops@example.com",
		"slot_key":  "slot-agent-1",
		"payload":   map[string]string{"subject": "hello"},
	})
	if stageCode != http.StatusAccepted {
		t.Fatalf("Agent POST /v2/gate/stage = %d (%s), want 202", stageCode, string(stageRaw))
	}
	var staged struct {
		ActionID string `json:"id"`
	}
	if err := json.Unmarshal(stageRaw, &staged); err != nil || staged.ActionID == "" {
		t.Fatalf("unexpected staged draft response: %s", string(stageRaw))
	}

	// POST /v2/gate/observe (malformed JSON returns 400 from handler, proving Agent auth passed)
	if code, raw := doReq(http.MethodPost, "/v2/gate/observe", agentToken, false, "{not-json"); code != http.StatusBadRequest {
		t.Fatalf("Agent POST /v2/gate/observe = %d (%s), want 400 from handler (past auth)", code, string(raw))
	}

	// POST /v2/gate/sessions + DELETE /v2/gate/sessions (AgentToken may manage ephemeral wrap sessions)
	sessCode, sessRaw := doReq(http.MethodPost, "/v2/gate/sessions", agentToken, false, map[string]any{
		"repo_dir":   repoDir,
		"session_id": "agent-wrap-session",
	})
	if sessCode != http.StatusCreated {
		t.Fatalf("Agent POST /v2/gate/sessions = %d (%s), want 201", sessCode, string(sessRaw))
	}
	var sessRcpt GateSessionReceipt
	if err := json.Unmarshal(sessRaw, &sessRcpt); err != nil || sessRcpt.Token == "" {
		t.Fatalf("unexpected gate session receipt: %s", string(sessRaw))
	}
	if code, raw := doReq(http.MethodDelete, "/v2/gate/sessions", agentToken, false, map[string]any{"token": sessRcpt.Token}); code != http.StatusOK || !strings.Contains(string(raw), `"revoked":true`) {
		t.Fatalf("Agent DELETE /v2/gate/sessions = %d (%s), want 200 revoked=true", code, string(raw))
	}

	// 5. Every restricted / non-allowlisted route MUST return 403 Forbidden for Agent token.
	forbiddenForAgent := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPost, "/v2/rings", dev.Identity()},
		{http.MethodPut, "/v2/rings", dev.Identity()},
		{http.MethodDelete, "/v2/rings", nil},
		{http.MethodGet, "/v2/images", nil},
		{http.MethodPost, "/v2/images/seal", map[string]any{}},
		{http.MethodPost, "/v2/images/build", map[string]any{}},
		{http.MethodGet, "/v2/images/other", nil},
		{http.MethodGet, "/v2/schedules?repoDir=" + url.QueryEscape(repoDir), nil},
		{http.MethodPost, "/v2/schedules", map[string]any{}},
		{http.MethodPost, "/v2/schedules/run", map[string]any{}},
		{http.MethodPost, "/v2/gate/cancel", map[string]any{"repo_dir": repoDir, "action_id": staged.ActionID}},
		{http.MethodPost, "/v2/gate/connectors", map[string]any{"repo_dir": repoDir}},
		{http.MethodGet, "/v2/gate/events", nil},
		{http.MethodGet, "/v2/gate/sessions", nil},
		{http.MethodPost, "/v2/collapse", map[string]any{"repo_dir": repoDir, "branch_id": "b-agent-1", "seal": dev.SignSeal(firstProof)}},
		{http.MethodGet, "/approvals", nil},
		{http.MethodPost, "/approvals/apr-1/approve", nil},
		{http.MethodPost, "/approvals/apr-1/deny", nil},
		{http.MethodPost, "/approvals/apr-1/decide", map[string]bool{"allow": true}},
		// Non-allowlisted methods or paths must also fail closed with 403.
		{http.MethodPost, "/v2/branches", nil},
		{http.MethodPost, "/v2/pending", nil},
		{http.MethodPost, "/v2/diff", nil},
		{http.MethodPost, "/v2/log", nil},
		{http.MethodPost, "/v2/architecture", nil},
		{http.MethodPost, "/health", nil},
		{http.MethodGet, "/", nil},
		{http.MethodGet, "/v2/unknown-admin-route", nil},
	}
	for _, tc := range forbiddenForAgent {
		code, raw := doReq(tc.method, tc.path, agentToken, false, tc.body)
		if code != http.StatusForbidden {
			t.Fatalf("Agent %s %s = %d (%s), want 403", tc.method, tc.path, code, string(raw))
		}
		if !strings.Contains(string(raw), "admin token required") {
			t.Fatalf("Agent %s %s 403 body = %s, want auth middleware forbidden message", tc.method, tc.path, string(raw))
		}
	}

	// 6. Admin token MUST still be authorized on all restricted routes.
	if code, raw := doReq(http.MethodGet, "/", adminToken, false, nil); code != http.StatusOK {
		t.Fatalf("Admin GET / = %d (%s), want 200", code, string(raw))
	} else {
		var root map[string]string
		if err := json.Unmarshal(raw, &root); err != nil || root["service"] != "boled" || root["status"] != "ok" {
			t.Fatalf("Admin GET / payload = %s, want {\"service\":\"boled\",\"status\":\"ok\"}", string(raw))
		}
	}
	if code, raw := doReq(http.MethodPost, "/", adminToken, false, nil); code != http.StatusMethodNotAllowed {
		t.Fatalf("Admin POST / = %d (%s), want 405", code, string(raw))
	}
	if code, raw := doReq(http.MethodGet, "/nonexistent-path", adminToken, false, nil); code != http.StatusNotFound {
		t.Fatalf("Admin GET /nonexistent-path = %d (%s), want 404", code, string(raw))
	}
	if code, raw := doReq(http.MethodGet, "/v2/images", adminToken, false, nil); code != http.StatusOK {
		t.Fatalf("Admin GET /v2/images = %d (%s), want 200", code, string(raw))
	}
	if code, raw := doReq(http.MethodGet, "/v2/branches?repoDir="+url.QueryEscape(repoDir), adminToken, false, nil); code != http.StatusOK {
		t.Fatalf("Admin GET /v2/branches = %d (%s), want 200", code, string(raw))
	}
	if code, raw := doReq(http.MethodGet, "/v2/diff?repoDir="+url.QueryEscape(repoDir)+"&branch=b-agent-1", adminToken, false, nil); code != http.StatusOK {
		t.Fatalf("Admin GET /v2/diff = %d (%s), want 200", code, string(raw))
	}
	if code, raw := doReq(http.MethodGet, "/v2/schedules?repoDir="+url.QueryEscape(repoDir), adminToken, false, nil); code != http.StatusOK {
		t.Fatalf("Admin GET /v2/schedules = %d (%s), want 200", code, string(raw))
	}
	if code, raw := doReq(http.MethodGet, "/approvals", adminToken, false, nil); code != http.StatusOK {
		t.Fatalf("Admin GET /approvals = %d (%s), want 200", code, string(raw))
	}
	if code, raw := doReq(http.MethodGet, "/v2/gate/events", adminToken, false, nil); code != http.StatusOK {
		t.Fatalf("Admin GET /v2/gate/events = %d (%s), want 200", code, string(raw))
	}
	if code, raw := doReq(http.MethodGet, "/v2/gate/sessions", adminToken, false, nil); code != http.StatusMethodNotAllowed {
		t.Fatalf("Admin GET /v2/gate/sessions = %d (%s), want 405", code, string(raw))
	}
	if code, raw := doReq(http.MethodPost, "/v2/gate/connectors", adminToken, false, map[string]any{
		"repo_dir": repoDir,
		"git":      map[string]any{"allowed_remotes": []string{"https://github.com/org/repo.git"}},
	}); code != http.StatusOK {
		t.Fatalf("Admin POST /v2/gate/connectors = %d (%s), want 200", code, string(raw))
	}
	if code, raw := doReq(http.MethodPost, "/v2/gate/cancel", adminToken, false, map[string]any{
		"repo_dir":  repoDir,
		"action_id": staged.ActionID,
	}); code != http.StatusOK {
		t.Fatalf("Admin POST /v2/gate/cancel = %d (%s), want 200", code, string(raw))
	}
	if code, raw := doReq(http.MethodPost, "/v2/collapse", adminToken, false, map[string]any{
		"repo_dir":  repoDir,
		"tx_id":     "tx-admin-collapse-1",
		"branch_id": "b-agent-1",
		"seal":      dev.SignSeal(firstProof),
	}); code != http.StatusOK {
		t.Fatalf("Admin POST /v2/collapse = %d (%s), want 200", code, string(raw))
	}
}

func TestUnauthenticatedModePreserved(t *testing.T) {
	tmp := t.TempDir()
	mgr := NewManager("", "", filepath.Join(tmp, "dead-ends.json"))
	defer mgr.ShutdownAll(context.Background())

	srv := httptest.NewServer(NewHTTPHandler(mgr))
	defer srv.Close()

	for _, ep := range []string{"/health", "/v2/rings", "/v2/images", "/approvals"} {
		resp, err := http.Get(srv.URL + ep)
		if err != nil {
			t.Fatalf("GET %s: %v", ep, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("unauthenticated GET %s = %d, want 200", ep, resp.StatusCode)
		}
	}
}
