package daemon

import (
	"bytes"
	"context"
	"encoding/base64"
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
	aioslog "github.com/hi-donzy/aionos/internal/log"
	"github.com/hi-donzy/aionos/internal/proxy"
)

func TestGateConnectors_DefaultPolicyEnvExpansionAndRedaction(t *testing.T) {
	mgr := NewManager("", "", filepath.Join(t.TempDir(), "dead-ends.json"))
	if err := mgr.InitV2(); err != nil {
		t.Fatalf("InitV2: %v", err)
	}
	defer mgr.V2.CloseAll()

	// Before any default connectors are set, GET /v2/gate/connectors returns [] (not null).
	h := NewHTTPHandlerWithAuth(mgr, "admin-tok")
	srv := httptest.NewServer(h)
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v2/gate/connectors", nil)
	req.Header.Set("Authorization", "Bearer admin-tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v2/gate/connectors = %d: %s", resp.StatusCode, string(body))
	}
	if !strings.Contains(string(body), `"connectors":[]`) {
		t.Fatalf("expected non-null empty connectors array, got %s", string(body))
	}

	// Set declarative default connectors; they must apply to newly created Spines.
	mgr.V2.SetDefaultConnectors(&proxy.PolicyConnectors{
		Git: &proxy.PolicyGitConnector{
			AllowedRemotes: []string{"https://github.com/org/repo.git"},
			Token:          "ghp_default_policy_secret",
			PublicRepo:     true,
		},
	})

	req2, _ := http.NewRequest(http.MethodGet, srv.URL+"/v2/gate/connectors", nil)
	req2.Header.Set("Authorization", "Bearer admin-tok")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("GET /v2/gate/connectors = %d: %s", resp2.StatusCode, string(body2))
	}
	if strings.Contains(string(body2), "ghp_default_policy_secret") {
		t.Fatalf("GET /v2/gate/connectors leaked secret: %s", string(body2))
	}
	if !strings.Contains(string(body2), `"source":"policy"`) || !strings.Contains(string(body2), `"has_credentials":true`) {
		t.Fatalf("unexpected default connector summary: %s", string(body2))
	}

	// Trigger creation of a new Spine via repoDir query and verify declarative connector survived.
	repoDir := filepath.Join(t.TempDir(), "repo-a")
	req3, _ := http.NewRequest(http.MethodGet, srv.URL+"/v2/gate/connectors?repoDir="+url.QueryEscape(repoDir), nil)
	req3.Header.Set("Authorization", "Bearer admin-tok")
	resp3, err := http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	body3, _ := io.ReadAll(resp3.Body)
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK {
		t.Fatalf("GET /v2/gate/connectors?repoDir=... = %d: %s", resp3.StatusCode, string(body3))
	}
	if strings.Contains(string(body3), "ghp_default_policy_secret") {
		t.Fatalf("GET /v2/gate/connectors?repoDir leaked secret: %s", string(body3))
	}
	if !strings.Contains(string(body3), `"name":"git"`) {
		t.Fatalf("expected git connector on new Spine, got %s", string(body3))
	}

	// POST /v2/gate/connectors must fail closed 400 on unresolved env ref without leaking secrets.
	t.Setenv("K2_PARTIAL_SMTP", "smtp_partial_secret_do_not_leak")
	badPost := map[string]any{
		"repo_dir": repoDir,
		"email": map[string]any{
			"smtp_host":          "smtp.example.com",
			"smtp_port":          587,
			"username":           "mailer",
			"password":           "${K2_PARTIAL_SMTP}-${K2_MISSING_VAR}",
			"from":               "noreply@example.com",
			"allowed_recipients": []string{"ops@example.com"},
		},
	}
	badRaw, _ := json.Marshal(badPost)
	reqBad, _ := http.NewRequest(http.MethodPost, srv.URL+"/v2/gate/connectors", bytes.NewReader(badRaw))
	reqBad.Header.Set("Authorization", "Bearer admin-tok")
	respBad, err := http.DefaultClient.Do(reqBad)
	if err != nil {
		t.Fatal(err)
	}
	badBody, _ := io.ReadAll(respBad.Body)
	respBad.Body.Close()
	if respBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("POST unresolved env = %d, want 400: %s", respBad.StatusCode, string(badBody))
	}
	if strings.Contains(string(badBody), "smtp_partial_secret_do_not_leak") {
		t.Fatalf("POST error leaked resolved secret: %s", string(badBody))
	}

	// POST /v2/gate/connectors with valid env: and ${ENV_VAR} succeeds and redacts on GET.
	t.Setenv("K2_SMTP_PASS", "real_smtp_pass_999")
	t.Setenv("K2_SSH_KEY", "/vault/ssh_id_ed25519")
	goodPost := map[string]any{
		"repo_dir": repoDir,
		"email": map[string]any{
			"smtp_host":          "smtp.example.com",
			"smtp_port":          587,
			"username":           "hidden-smtp-user",
			"password":           "env:K2_SMTP_PASS",
			"from":               "noreply@example.com",
			"allowed_recipients": []string{"ops@example.com"},
		},
		"ssh": map[string]any{
			"identity_file": "${K2_SSH_KEY}",
			"default_user":  "deploy",
			"allowed_hosts": []string{"prod.example.com"},
		},
	}
	goodRaw, _ := json.Marshal(goodPost)
	reqGood, _ := http.NewRequest(http.MethodPost, srv.URL+"/v2/gate/connectors", bytes.NewReader(goodRaw))
	reqGood.Header.Set("Authorization", "Bearer admin-tok")
	respGood, err := http.DefaultClient.Do(reqGood)
	if err != nil {
		t.Fatal(err)
	}
	respGood.Body.Close()
	if respGood.StatusCode != http.StatusOK {
		t.Fatalf("POST valid env = %d, want 200", respGood.StatusCode)
	}

	reqList, _ := http.NewRequest(http.MethodGet, srv.URL+"/v2/gate/connectors?repoDir="+url.QueryEscape(repoDir), nil)
	reqList.Header.Set("Authorization", "Bearer admin-tok")
	respList, err := http.DefaultClient.Do(reqList)
	if err != nil {
		t.Fatal(err)
	}
	listBody, _ := io.ReadAll(respList.Body)
	respList.Body.Close()
	if respList.StatusCode != http.StatusOK {
		t.Fatalf("GET after POST = %d: %s", respList.StatusCode, string(listBody))
	}
	for _, secret := range []string{"real_smtp_pass_999", "/vault/ssh_id_ed25519", "hidden-smtp-user", "ghp_default_policy_secret", "deploy", "default_user"} {
		if strings.Contains(string(listBody), secret) {
			t.Fatalf("GET /v2/gate/connectors leaked %q: %s", secret, string(listBody))
		}
	}
}

func TestGateOutbox_FilterTxPreviewAndAgentAuthForbidden(t *testing.T) {
	mgr := NewManager("", "", filepath.Join(t.TempDir(), "dead-ends.json"))
	if err := mgr.InitV2(); err != nil {
		t.Fatalf("InitV2: %v", err)
	}
	defer mgr.V2.CloseAll()

	repoDir := filepath.Join(t.TempDir(), "repo-outbox")
	workDir := t.TempDir()

	// Pre-seed a committed tx obligation in the Spine ledger so TxForAction resolves tx_id.
	payload1, _ := json.Marshal(gate.EmailPayload{To: "ops@example.com", Subject: "Release Notice", Body: "Ready"})
	ledger, err := aioslog.Open(filepath.Join(workDir, "log", "ledger.jsonl"))
	if err != nil {
		t.Fatalf("aioslog.Open: %v", err)
	}
	if _, err := ledger.Append(aioslog.Entry{
		Kind: aioslog.KindCommitted,
		TxID: "tx-outbox-1",
		Obligations: []aioslog.CommittedObligation{
			{
				ActionID:   "act-committed",
				Connector:  "email",
				Operation:  "send",
				Target:     "ops@example.com",
				PayloadB64: base64.StdEncoding.EncodeToString(payload1),
			},
		},
	}); err != nil {
		t.Fatalf("ledger.Append: %v", err)
	}
	if err := ledger.Close(); err != nil {
		t.Fatalf("ledger.Close: %v", err)
	}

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
	mgr.V2.RegisterSpine(repoDir, sp)

	sp.Gate.RegisterConnector(gate.NewEmailConnector(gate.EmailConfig{
		SMTPHost:          "smtp.example.com",
		SMTPPort:          587,
		From:              "noreply@example.com",
		AllowedRecipients: []string{"ops@example.com"},
	}))

	payload2, _ := json.Marshal(gate.EmailPayload{To: "ops@example.com", Subject: "Draft Notice", Body: "WIP"})
	_, err = sp.Gate.StageDraft(gate.Draft{
		ID:        "act-draft",
		BoxID:     "box-2",
		Connector: "email",
		Operation: "send",
		Target:    "ops@example.com",
		Payload:   payload2,
	})
	if err != nil {
		t.Fatalf("StageDraft 2: %v", err)
	}

	h, err := NewHTTPHandlerWithAuthConfig(mgr, AuthConfig{
		AdminToken: "admin-secret",
		AgentToken: "agent-secret",
	})
	if err != nil {
		t.Fatalf("NewHTTPHandlerWithAuthConfig: %v", err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	// AgentToken must receive 403 Forbidden on GET /v2/gate/connectors, POST /v2/gate/connectors, and GET /v2/gate/outbox.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/v2/gate/connectors"},
		{http.MethodPost, "/v2/gate/connectors"},
		{http.MethodGet, "/v2/gate/outbox?repoDir=" + url.QueryEscape(repoDir)},
	} {
		req, _ := http.NewRequest(tc.method, srv.URL+tc.path, nil)
		req.Header.Set("Authorization", "Bearer agent-secret")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s %s with AgentToken = %d, want 403", tc.method, tc.path, resp.StatusCode)
		}
	}

	// Invalid status filter -> 400.
	reqBad, _ := http.NewRequest(http.MethodGet, srv.URL+"/v2/gate/outbox?repoDir="+url.QueryEscape(repoDir)+"&status=bogus", nil)
	reqBad.Header.Set("Authorization", "Bearer admin-secret")
	respBad, err := http.DefaultClient.Do(reqBad)
	if err != nil {
		t.Fatal(err)
	}
	respBad.Body.Close()
	if respBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid status = %d, want 400", respBad.StatusCode)
	}

	// Filter by case-insensitive status=pending -> returns act-committed with tx_id and preview.
	reqFilt, _ := http.NewRequest(http.MethodGet, srv.URL+"/v2/gate/outbox?repoDir="+url.QueryEscape(repoDir)+"&status=pending", nil)
	reqFilt.Header.Set("Authorization", "Bearer admin-secret")
	respFilt, err := http.DefaultClient.Do(reqFilt)
	if err != nil {
		t.Fatal(err)
	}
	filtBody, _ := io.ReadAll(respFilt.Body)
	respFilt.Body.Close()
	if respFilt.StatusCode != http.StatusOK {
		t.Fatalf("GET /v2/gate/outbox = %d: %s", respFilt.StatusCode, string(filtBody))
	}

	var parsed struct {
		RepoDir string `json:"repo_dir"`
		Items   []struct {
			ID      string `json:"id"`
			BoxID   string `json:"box_id"`
			Status  string `json:"status"`
			TxID    string `json:"tx_id"`
			Preview string `json:"preview"`
		} `json:"items"`
		Counts map[string]int `json:"counts"`
	}
	if err := json.Unmarshal(filtBody, &parsed); err != nil {
		t.Fatalf("decode outbox response: %v", err)
	}
	if len(parsed.Items) != 1 || parsed.Items[0].ID != "act-committed" {
		t.Fatalf("unexpected filtered outbox items: %+v", parsed.Items)
	}
	if parsed.Items[0].TxID != "tx-outbox-1" {
		t.Fatalf("expected tx_id=tx-outbox-1, got %q", parsed.Items[0].TxID)
	}
	if !strings.Contains(parsed.Items[0].Preview, "Release Notice") {
		t.Fatalf("expected preview to contain subject, got %q", parsed.Items[0].Preview)
	}
	if parsed.Counts["pending"] != 1 || parsed.Counts["draft"] != 1 {
		t.Fatalf("expected counts.pending=1, counts.draft=1, got %+v", parsed.Counts)
	}

	// Filter by box_id=box-2 -> returns act-draft.
	reqBox, _ := http.NewRequest(http.MethodGet, srv.URL+"/v2/gate/outbox?repoDir="+url.QueryEscape(repoDir)+"&box_id=box-2", nil)
	reqBox.Header.Set("Authorization", "Bearer admin-secret")
	respBox, err := http.DefaultClient.Do(reqBox)
	if err != nil {
		t.Fatal(err)
	}
	boxBody, _ := io.ReadAll(respBox.Body)
	respBox.Body.Close()
	if respBox.StatusCode != http.StatusOK {
		t.Fatalf("GET /v2/gate/outbox?box_id=box-2 = %d: %s", respBox.StatusCode, string(boxBody))
	}
	if err := json.Unmarshal(boxBody, &parsed); err != nil {
		t.Fatalf("decode box-2 outbox response: %v", err)
	}
	if len(parsed.Items) != 1 || parsed.Items[0].ID != "act-draft" {
		t.Fatalf("unexpected box-2 outbox items: %+v", parsed.Items)
	}
}
