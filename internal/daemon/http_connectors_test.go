package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hi-donzy/aionos/internal/core"
	"github.com/hi-donzy/aionos/internal/gate"
	"github.com/hi-donzy/aionos/internal/proxy"
)

func doAuthJSONRequest(t *testing.T, method, endpoint, token string, body any) (int, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal request: %v", err)
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, endpoint, r)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, endpoint, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

func doAuthRawRequest(t *testing.T, method, endpoint, token string, raw []byte) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, endpoint, bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, endpoint, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

func TestGateConnectors_GitHubAndWebhookPolicySummaries(t *testing.T) {
	mgr := NewManager("", "", filepath.Join(t.TempDir(), "dead-ends.json"))
	if err := mgr.InitV2(); err != nil {
		t.Fatalf("InitV2: %v", err)
	}
	defer mgr.V2.CloseAll()

	h := NewHTTPHandlerWithAuth(mgr, "admin-tok")
	srv := httptest.NewServer(h)
	defer srv.Close()

	const (
		ghToken   = "ghp_policy_secret_value"
		whSecret  = "wh_policy_secret_value"
		whAuthTok = "Bearer wh_policy_auth_value"
	)
	mgr.V2.SetDefaultConnectors(&proxy.PolicyConnectors{
		Email: &proxy.PolicyEmailConnector{
			SMTPHost:          "smtp.example.com",
			SMTPPort:          587,
			From:              "noreply@example.com",
			AllowedRecipients: []string{"ops@example.com"},
		},
		Git: &proxy.PolicyGitConnector{
			AllowedRemotes: []string{"https://github.com/org/repo.git"},
		},
		GitHub: &proxy.PolicyGitHubConnector{
			AllowedRepos: []string{"org/repo"},
			Token:        ghToken,
		},
		SSH: &proxy.PolicySSHConnector{
			AllowedHosts: []string{"prod.example.com"},
		},
		Webhook: &proxy.PolicyWebhookConnector{
			AllowedURLPrefixes: []string{"https://hooks.example.com/v1"},
			AllowedMethods:     []string{"POST"},
			Secret:             whSecret,
			AuthHeader:         "Authorization",
			AuthToken:          whAuthTok,
		},
	})

	status, body := doAuthJSONRequest(t, http.MethodGet, srv.URL+"/v2/gate/connectors", "admin-tok", nil)
	if status != http.StatusOK {
		t.Fatalf("GET /v2/gate/connectors = %d: %s", status, string(body))
	}
	var parsed struct {
		Connectors []gate.ConnectorSummary `json:"connectors"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("decode connectors: %v", err)
	}
	names := make([]string, 0, len(parsed.Connectors))
	for _, c := range parsed.Connectors {
		names = append(names, c.Name)
	}
	wantOrder := []string{"email", "git", "github", "ssh", "webhook"}
	if len(names) != len(wantOrder) {
		t.Fatalf("connectors = %v, want %v", names, wantOrder)
	}
	for i, want := range wantOrder {
		if names[i] != want {
			t.Fatalf("connectors[%d] = %q, want %q (all=%v)", i, names[i], want, names)
		}
	}

	for _, secret := range []string{ghToken, whSecret, "wh_policy_auth_value"} {
		if strings.Contains(string(body), secret) {
			t.Fatalf("GET /v2/gate/connectors leaked %q: %s", secret, string(body))
		}
	}
	var ghSum, whSum gate.ConnectorSummary
	for _, c := range parsed.Connectors {
		switch c.Name {
		case "github":
			ghSum = c
		case "webhook":
			whSum = c
		}
	}
	if ghSum.Source != "policy" || ghSum.APIBaseURL != "https://api.github.com" || !ghSum.HasCredentials || ghSum.DefaultTaint != gate.TaintExternal {
		t.Fatalf("unexpected github summary: %+v", ghSum)
	}
	if len(ghSum.AllowedTargets) != 1 || ghSum.AllowedTargets[0] != "org/repo" {
		t.Fatalf("unexpected github allowed targets: %+v", ghSum.AllowedTargets)
	}
	if whSum.Source != "policy" || !whSum.HasCredentials || whSum.DefaultTaint != gate.TaintExternal {
		t.Fatalf("unexpected webhook summary: %+v", whSum)
	}
	if len(whSum.AllowedTargets) != 1 || whSum.AllowedTargets[0] != "https://hooks.example.com/v1" {
		t.Fatalf("unexpected webhook allowed targets: %+v", whSum.AllowedTargets)
	}
	if len(whSum.AllowedMethods) != 1 || whSum.AllowedMethods[0] != "POST" {
		t.Fatalf("unexpected webhook allowed methods: %+v", whSum.AllowedMethods)
	}

	// Newly created Spines inherit policy connectors, still redacted.
	repoDir := filepath.Join(t.TempDir(), "repo-policy")
	status, body = doAuthJSONRequest(t, http.MethodGet, srv.URL+"/v2/gate/connectors?repoDir="+url.QueryEscape(repoDir), "admin-tok", nil)
	if status != http.StatusOK {
		t.Fatalf("GET /v2/gate/connectors?repoDir = %d: %s", status, string(body))
	}
	for _, secret := range []string{ghToken, whSecret, "wh_policy_auth_value"} {
		if strings.Contains(string(body), secret) {
			t.Fatalf("GET ?repoDir leaked %q: %s", secret, string(body))
		}
	}
	for _, want := range []string{`"name":"github"`, `"name":"webhook"`, `"api_base_url":"https://api.github.com"`, `"allowed_methods":["POST"]`} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("GET ?repoDir missing %s: %s", want, string(body))
		}
	}
}

func TestGateConnectors_PostGitHubAndWebhookConfigs(t *testing.T) {
	mgr := NewManager("", "", filepath.Join(t.TempDir(), "dead-ends.json"))
	if err := mgr.InitV2(); err != nil {
		t.Fatalf("InitV2: %v", err)
	}
	defer mgr.V2.CloseAll()

	h := NewHTTPHandlerWithAuth(mgr, "admin-tok")
	srv := httptest.NewServer(h)
	defer srv.Close()

	repoDir := filepath.Join(t.TempDir(), "repo-post")
	t.Setenv("GH_TOKEN_ENV", "ghp_env_secret_value")
	t.Setenv("WH_SECRET_ENV", "wh_env_secret_value")
	t.Setenv("WH_AUTH_ENV", "Bearer wh_env_auth_value")

	invalid := []struct {
		name   string
		body   map[string]any
		noLeak string
	}{
		{
			name: "github unresolved token",
			body: map[string]any{
				"repo_dir": repoDir,
				"github": map[string]any{
					"allowed_repos": []string{"org/repo"},
					"token":         "${GH_TOKEN_ENV}-${MISSING_GH_TOKEN}",
				},
			},
			noLeak: "ghp_env_secret_value",
		},
		{
			name: "github invalid repo",
			body: map[string]any{
				"repo_dir": repoDir,
				"github": map[string]any{
					"allowed_repos": []string{"not-a-repo"},
				},
			},
		},
		{
			name: "github insecure api base",
			body: map[string]any{
				"repo_dir": repoDir,
				"github": map[string]any{
					"api_base_url":  "http://api.github.com",
					"allowed_repos": []string{"org/repo"},
				},
			},
		},
		{
			name: "github empty repos",
			body: map[string]any{
				"repo_dir": repoDir,
				"github":   map[string]any{"allowed_repos": []string{}},
			},
		},
		{
			name: "webhook unresolved secret",
			body: map[string]any{
				"repo_dir": repoDir,
				"webhook": map[string]any{
					"allowed_url_prefixes": []string{"https://hooks.example.com/v1"},
					"secret":               "${WH_SECRET_ENV}-${MISSING_WH_SECRET}",
				},
			},
			noLeak: "wh_env_secret_value",
		},
		{
			name: "webhook unresolved auth token",
			body: map[string]any{
				"repo_dir": repoDir,
				"webhook": map[string]any{
					"allowed_url_prefixes": []string{"https://hooks.example.com/v1"},
					"auth_header":          "Authorization",
					"auth_token":           "${WH_AUTH_ENV}-${MISSING_WH_AUTH}",
				},
			},
			noLeak: "wh_env_auth_value",
		},
		{
			name: "webhook insecure prefix",
			body: map[string]any{
				"repo_dir": repoDir,
				"webhook": map[string]any{
					"allowed_url_prefixes": []string{"http://hooks.example.com/v1"},
				},
			},
		},
		{
			name: "webhook auth header without token",
			body: map[string]any{
				"repo_dir": repoDir,
				"webhook": map[string]any{
					"allowed_url_prefixes": []string{"https://hooks.example.com/v1"},
					"auth_header":          "Authorization",
				},
			},
		},
		{
			name: "webhook forbidden auth header",
			body: map[string]any{
				"repo_dir": repoDir,
				"webhook": map[string]any{
					"allowed_url_prefixes": []string{"https://hooks.example.com/v1"},
					"auth_header":          "Host",
					"auth_token":           "token",
				},
			},
		},
		{
			name: "webhook invalid method",
			body: map[string]any{
				"repo_dir": repoDir,
				"webhook": map[string]any{
					"allowed_url_prefixes": []string{"https://hooks.example.com/v1"},
					"allowed_methods":      []string{"DELETE"},
				},
			},
		},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			status, body := doAuthJSONRequest(t, http.MethodPost, srv.URL+"/v2/gate/connectors", "admin-tok", tc.body)
			if status != http.StatusBadRequest {
				t.Fatalf("POST %s = %d, want 400: %s", tc.name, status, string(body))
			}
			if tc.noLeak != "" && strings.Contains(string(body), tc.noLeak) {
				t.Fatalf("POST %s leaked secret %q: %s", tc.name, tc.noLeak, string(body))
			}
		})
	}

	// Invalid configs must not have registered any connector on the Spine.
	status, body := doAuthJSONRequest(t, http.MethodGet, srv.URL+"/v2/gate/connectors?repoDir="+url.QueryEscape(repoDir), "admin-tok", nil)
	if status != http.StatusOK {
		t.Fatalf("GET connectors after invalid posts = %d: %s", status, string(body))
	}
	var empty struct {
		Connectors []gate.ConnectorSummary `json:"connectors"`
	}
	if err := json.Unmarshal(body, &empty); err != nil {
		t.Fatalf("decode connectors: %v", err)
	}
	if len(empty.Connectors) != 0 {
		t.Fatalf("invalid POSTs registered connectors: %+v", empty.Connectors)
	}

	// Valid configs with ${ENV_VAR} and env: expansion register and redact.
	validBody := map[string]any{
		"repo_dir": repoDir,
		"github": map[string]any{
			"api_base_url":    "https://api.github.com",
			"allowed_repos":   []string{"org/repo"},
			"token":           "${GH_TOKEN_ENV}",
			"timeout_seconds": 5,
		},
		"webhook": map[string]any{
			"allowed_url_prefixes": []string{"https://hooks.example.com/v1"},
			"allowed_methods":      []string{"POST", "PUT"},
			"secret":               "env:WH_SECRET_ENV",
			"auth_header":          "Authorization",
			"auth_token":           "${WH_AUTH_ENV}",
			"timeout_seconds":      5,
		},
	}
	status, body = doAuthJSONRequest(t, http.MethodPost, srv.URL+"/v2/gate/connectors", "admin-tok", validBody)
	if status != http.StatusOK {
		t.Fatalf("POST valid github/webhook = %d: %s", status, string(body))
	}
	var reg struct {
		Registered []string `json:"registered"`
	}
	if err := json.Unmarshal(body, &reg); err != nil {
		t.Fatalf("decode registered: %v", err)
	}
	if len(reg.Registered) != 2 || reg.Registered[0] != "github" || reg.Registered[1] != "webhook" {
		t.Fatalf("registered = %v, want [github webhook]", reg.Registered)
	}

	status, body = doAuthJSONRequest(t, http.MethodGet, srv.URL+"/v2/gate/connectors?repoDir="+url.QueryEscape(repoDir), "admin-tok", nil)
	if status != http.StatusOK {
		t.Fatalf("GET connectors after valid post = %d: %s", status, string(body))
	}
	for _, secret := range []string{"ghp_env_secret_value", "wh_env_secret_value", "wh_env_auth_value"} {
		if strings.Contains(string(body), secret) {
			t.Fatalf("GET connectors leaked %q: %s", secret, string(body))
		}
	}
	for _, want := range []string{
		`"name":"github"`, `"name":"webhook"`,
		`"api_base_url":"https://api.github.com"`,
		`"allowed_methods":["POST","PUT"]`,
		`"has_credentials":true`,
	} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("GET connectors missing %s: %s", want, string(body))
		}
	}
}

func TestGateConnectors_AgentTokenObserveAndStageGitHubWebhook(t *testing.T) {
	mgr := NewManager("", "", filepath.Join(t.TempDir(), "dead-ends.json"))
	if err := mgr.InitV2(); err != nil {
		t.Fatalf("InitV2: %v", err)
	}
	defer mgr.V2.CloseAll()

	repoDir := filepath.Join(t.TempDir(), "repo-agent")
	workDir := t.TempDir()

	ghSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/org/repo/pulls/7" || r.Header.Get("Authorization") != "Bearer ghp_agent_secret" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, "diff-body-content")
	}))
	defer ghSrv.Close()

	whSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/hook" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, "webhook-body-content")
			return
		}
		if r.Method == http.MethodPost {
			if r.Header.Get("X-AionOS-Signature-256") == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"ok":true}`)
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	defer whSrv.Close()

	sp, err := core.New(core.Config{
		BaseDir: repoDir,
		WorkDir: workDir,
		JudgeRunner: func(_ context.Context, _, _ string) (string, error) {
			return "ok", nil
		},
	})
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	sp.Gate.RegisterConnector(gate.NewGitHubConnector(gate.GitHubConfig{
		APIBaseURL:   ghSrv.URL,
		AllowedRepos: []string{"org/repo"},
		Token:        "ghp_agent_secret",
		HTTPClient:   ghSrv.Client(),
	}))
	sp.Gate.RegisterConnector(gate.NewWebhookConnector(gate.WebhookConfig{
		AllowedURLPrefixes: []string{whSrv.URL + "/v1"},
		AllowedMethods:     []string{"POST"},
		Secret:             "wh_agent_secret",
		HTTPClient:         whSrv.Client(),
	}))
	mgr.V2.RegisterSpine(repoDir, sp)

	h, err := NewHTTPHandlerWithAuthConfig(mgr, AuthConfig{
		AdminToken: "admin-secret",
		AgentToken: "agent-secret",
	})
	if err != nil {
		t.Fatalf("NewHTTPHandlerWithAuthConfig: %v", err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	// AgentToken must be forbidden on connector administration routes.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/v2/gate/connectors"},
		{http.MethodPost, "/v2/gate/connectors"},
	} {
		status, body := doAuthJSONRequest(t, tc.method, srv.URL+tc.path, "agent-secret", nil)
		if status != http.StatusForbidden {
			t.Fatalf("%s %s with AgentToken = %d, want 403: %s", tc.method, tc.path, status, string(body))
		}
	}

	// AgentToken can observe through github and webhook connectors.
	status, body := doAuthJSONRequest(t, http.MethodPost, srv.URL+"/v2/gate/observe", "agent-secret", map[string]any{
		"repo_dir":  repoDir,
		"box_id":    "box-gh",
		"connector": "github",
		"target":    "pr-diff:org/repo#7",
	})
	if status != http.StatusOK {
		t.Fatalf("observe github = %d: %s", status, string(body))
	}
	var obs struct {
		Provenance string `json:"provenance_sha256"`
		Taint      int    `json:"taint_watermark"`
		Data       string `json:"data"`
	}
	if err := json.Unmarshal(body, &obs); err != nil {
		t.Fatalf("decode github observe: %v", err)
	}
	if obs.Data != "diff-body-content" || obs.Provenance == "" || obs.Taint != gate.TaintExternal {
		t.Fatalf("unexpected github observe response: %+v", obs)
	}

	status, body = doAuthJSONRequest(t, http.MethodPost, srv.URL+"/v2/gate/observe", "agent-secret", map[string]any{
		"repo_dir":  repoDir,
		"box_id":    "box-wh",
		"connector": "webhook",
		"target":    whSrv.URL + "/v1/hook",
	})
	if status != http.StatusOK {
		t.Fatalf("observe webhook = %d: %s", status, string(body))
	}
	if err := json.Unmarshal(body, &obs); err != nil {
		t.Fatalf("decode webhook observe: %v", err)
	}
	if obs.Data != "webhook-body-content" || obs.Provenance == "" || obs.Taint != gate.TaintExternal {
		t.Fatalf("unexpected webhook observe response: %+v", obs)
	}

	// AgentToken can stage github and webhook drafts.
	status, body = doAuthJSONRequest(t, http.MethodPost, srv.URL+"/v2/gate/stage", "agent-secret", map[string]any{
		"repo_dir":  repoDir,
		"box_id":    "box-gh",
		"connector": "github",
		"operation": "comment",
		"target":    "org/repo#7",
		"payload":   map[string]any{"repo": "org/repo", "body": "Looks good"},
	})
	if status != http.StatusAccepted {
		t.Fatalf("stage github = %d: %s", status, string(body))
	}
	var staged gate.Draft
	if err := json.Unmarshal(body, &staged); err != nil {
		t.Fatalf("decode staged github draft: %v", err)
	}
	if staged.ID == "" || staged.Connector != "github" || staged.Operation != "comment" || staged.Target != "org/repo#7" || staged.Status != "DRAFT" {
		t.Fatalf("unexpected staged github draft: %+v", staged)
	}

	status, body = doAuthJSONRequest(t, http.MethodPost, srv.URL+"/v2/gate/stage", "agent-secret", map[string]any{
		"repo_dir":  repoDir,
		"box_id":    "box-wh",
		"connector": "webhook",
		"operation": "POST",
		"target":    whSrv.URL + "/v1/hook",
		"payload":   map[string]any{"body": map[string]any{"ok": true}},
	})
	if status != http.StatusAccepted {
		t.Fatalf("stage webhook = %d: %s", status, string(body))
	}
	staged = gate.Draft{}
	if err := json.Unmarshal(body, &staged); err != nil {
		t.Fatalf("decode staged webhook draft: %v", err)
	}
	if staged.ID == "" || staged.Connector != "webhook" || staged.Operation != "POST" || staged.Target != whSrv.URL+"/v1/hook" || staged.Status != "DRAFT" {
		t.Fatalf("unexpected staged webhook draft: %+v", staged)
	}

	// Payload/target mismatch still fails closed at staging.
	status, body = doAuthJSONRequest(t, http.MethodPost, srv.URL+"/v2/gate/stage", "agent-secret", map[string]any{
		"repo_dir":  repoDir,
		"box_id":    "box-gh",
		"connector": "github",
		"operation": "comment",
		"target":    "org/repo#7",
		"payload":   map[string]any{"repo": "other/repo", "body": "mismatch"},
	})
	if status != http.StatusBadRequest {
		t.Fatalf("stage github mismatch = %d, want 400: %s", status, string(body))
	}
}

func TestGateConnectors_StrictDecodingAndBodyCaps(t *testing.T) {
	mgr := NewManager("", "", filepath.Join(t.TempDir(), "dead-ends.json"))
	if err := mgr.InitV2(); err != nil {
		t.Fatalf("InitV2: %v", err)
	}
	defer mgr.V2.CloseAll()

	h := NewHTTPHandlerWithAuth(mgr, "admin-tok")
	srv := httptest.NewServer(h)
	defer srv.Close()

	repoDir := filepath.Join(t.TempDir(), "repo-strict")
	repoJSON, err := json.Marshal(repoDir)
	if err != nil {
		t.Fatal(err)
	}

	// Unknown nested field must be rejected with a fixed static error that does not echo the field name.
	raw := []byte(`{"repo_dir":` + string(repoJSON) + `,"github":{"api_base":"https://evil.example.com","allowed_repos":["org/repo"]}}`)
	status, body := doAuthRawRequest(t, http.MethodPost, srv.URL+"/v2/gate/connectors", "admin-tok", raw)
	if status != http.StatusBadRequest {
		t.Fatalf("POST unknown nested field = %d, want 400: %s", status, string(body))
	}
	if !strings.Contains(string(body), "invalid JSON request body") {
		t.Fatalf("unknown nested field error = %s, want static invalid JSON message", string(body))
	}
	if strings.Contains(string(body), "api_base") {
		t.Fatalf("error echoed unknown field name: %s", string(body))
	}

	// Unknown top-level field must be rejected without reflection.
	raw = []byte(`{"repo_dir":` + string(repoJSON) + `,"githb":{"allowed_repos":["org/repo"]}}`)
	status, body = doAuthRawRequest(t, http.MethodPost, srv.URL+"/v2/gate/connectors", "admin-tok", raw)
	if status != http.StatusBadRequest {
		t.Fatalf("POST unknown top-level field = %d, want 400: %s", status, string(body))
	}
	if !strings.Contains(string(body), "invalid JSON request body") {
		t.Fatalf("unknown top-level field error = %s, want static invalid JSON message", string(body))
	}
	if strings.Contains(string(body), "githb") {
		t.Fatalf("error echoed unknown field name: %s", string(body))
	}

	// Empty object with no connector fields must fail closed.
	status, body = doAuthRawRequest(t, http.MethodPost, srv.URL+"/v2/gate/connectors", "admin-tok", []byte(`{}`))
	if status != http.StatusBadRequest {
		t.Fatalf("POST empty object = %d, want 400: %s", status, string(body))
	}

	// Trailing JSON data must be rejected.
	raw = []byte(`{"repo_dir":` + string(repoJSON) + `,"git":{"allowed_remotes":["https://github.com/org/repo.git"]}}{"extra":1}`)
	status, body = doAuthRawRequest(t, http.MethodPost, srv.URL+"/v2/gate/connectors", "admin-tok", raw)
	if status != http.StatusBadRequest {
		t.Fatalf("POST trailing JSON = %d, want 400: %s", status, string(body))
	}
	if !strings.Contains(string(body), "invalid JSON request body") {
		t.Fatalf("trailing JSON error = %s, want static invalid JSON message", string(body))
	}

	// Oversized /v2/gate/connectors body (> 64 KiB) must return 413.
	bigConnectors := []byte(`{"repo_dir":"` + strings.Repeat("a", 64<<10+256) + `","git":{"allowed_remotes":["https://github.com/org/repo.git"]}}`)
	status, body = doAuthRawRequest(t, http.MethodPost, srv.URL+"/v2/gate/connectors", "admin-tok", bigConnectors)
	if status != http.StatusRequestEntityTooLarge {
		t.Fatalf("POST oversized connectors = %d, want 413: %s", status, string(body))
	}

	// Oversized /v2/gate/stage body (> 1 MiB) must return 413.
	bigStage := []byte(`{"repo_dir":` + string(repoJSON) + `,"box_id":"b","connector":"email","operation":"send","target":"ops@example.com","payload":"` + strings.Repeat("a", 1<<20+256) + `"}`)
	status, body = doAuthRawRequest(t, http.MethodPost, srv.URL+"/v2/gate/stage", "admin-tok", bigStage)
	if status != http.StatusRequestEntityTooLarge {
		t.Fatalf("POST oversized stage = %d, want 413: %s", status, string(body))
	}
}

func TestGateStage_EmptyConnectorRejected(t *testing.T) {
	mgr := NewManager("", "", filepath.Join(t.TempDir(), "dead-ends.json"))
	if err := mgr.InitV2(); err != nil {
		t.Fatalf("InitV2: %v", err)
	}
	defer mgr.V2.CloseAll()

	h := NewHTTPHandlerWithAuth(mgr, "admin-tok")
	srv := httptest.NewServer(h)
	defer srv.Close()

	repoDir := filepath.Join(t.TempDir(), "repo-stage")
	for _, connector := range []string{"", "   "} {
		status, body := doAuthJSONRequest(t, http.MethodPost, srv.URL+"/v2/gate/stage", "admin-tok", map[string]any{
			"repo_dir":  repoDir,
			"box_id":    "box-1",
			"connector": connector,
			"operation": "POST",
			"target":    "https://hooks.example.com/v1/hook",
			"payload":   map[string]any{"body": map[string]any{"x": 1}},
		})
		if status != http.StatusBadRequest {
			t.Fatalf("POST /v2/gate/stage connector=%q = %d, want 400: %s", connector, status, string(body))
		}
		if !strings.Contains(string(body), "connector is required") {
			t.Fatalf("POST /v2/gate/stage connector=%q body = %s, want connector is required", connector, string(body))
		}
	}
}
