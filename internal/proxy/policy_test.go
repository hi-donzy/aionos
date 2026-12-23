package proxy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveConnectors_GitHubAndWebhookEnvResolution(t *testing.T) {
	t.Setenv("TEST_GH_TOKEN", "ghp_resolved_secret_token")
	t.Setenv("TEST_WH_SECRET", "wh_resolved_secret")
	t.Setenv("TEST_WH_AUTH_TOKEN", "Bearer resolved_auth_token")

	pf := PolicyFile{
		Connectors: &PolicyConnectors{
			GitHub: &PolicyGitHubConnector{
				APIBaseURL:     " https://api.github.com ",
				AllowedRepos:   []string{" org/repo ", "", "  "},
				Token:          "${TEST_GH_TOKEN}",
				DefaultTaint:   1,
				TimeoutSeconds: 5,
			},
			Webhook: &PolicyWebhookConnector{
				AllowedURLPrefixes: []string{" https://hooks.example.com/v1 ", ""},
				AllowedMethods:     []string{" post ", "PUT"},
				Secret:             "env:TEST_WH_SECRET",
				AuthHeader:         " Authorization ",
				AuthToken:          "${TEST_WH_AUTH_TOKEN}",
				DefaultTaint:       2,
				TimeoutSeconds:     7,
			},
		},
	}

	res, err := pf.ResolveConnectors()
	if err != nil {
		t.Fatalf("ResolveConnectors failed: %v", err)
	}
	if res == nil || res.GitHub == nil || res.Webhook == nil {
		t.Fatalf("expected github and webhook resolved, got %+v", res)
	}
	if res.GitHub.APIBaseURL != "https://api.github.com" ||
		res.GitHub.Token != "ghp_resolved_secret_token" ||
		res.GitHub.DefaultTaint != 1 ||
		res.GitHub.TimeoutSeconds != 5 {
		t.Fatalf("unexpected resolved github connector: %+v", res.GitHub)
	}
	if len(res.GitHub.AllowedRepos) != 1 || res.GitHub.AllowedRepos[0] != "org/repo" {
		t.Fatalf("unexpected github allowed repos: %+v", res.GitHub.AllowedRepos)
	}
	if res.Webhook.Secret != "wh_resolved_secret" ||
		res.Webhook.AuthToken != "Bearer resolved_auth_token" ||
		res.Webhook.AuthHeader != "Authorization" ||
		res.Webhook.DefaultTaint != 2 ||
		res.Webhook.TimeoutSeconds != 7 {
		t.Fatalf("unexpected resolved webhook connector: %+v", res.Webhook)
	}
	if len(res.Webhook.AllowedURLPrefixes) != 1 || res.Webhook.AllowedURLPrefixes[0] != "https://hooks.example.com/v1" {
		t.Fatalf("unexpected webhook prefixes: %+v", res.Webhook.AllowedURLPrefixes)
	}
	if len(res.Webhook.AllowedMethods) != 2 || res.Webhook.AllowedMethods[0] != "post" || res.Webhook.AllowedMethods[1] != "PUT" {
		t.Fatalf("unexpected webhook methods: %+v", res.Webhook.AllowedMethods)
	}

	// Mutating resolved copy must not mutate source PolicyFile.
	res.GitHub.AllowedRepos[0] = "mutated/repo"
	res.Webhook.AllowedURLPrefixes[0] = "https://mutated.example.com"
	res.Webhook.AllowedMethods[0] = "DELETE"
	if pf.Connectors.GitHub.AllowedRepos[0] == "mutated/repo" ||
		pf.Connectors.Webhook.AllowedURLPrefixes[0] == "https://mutated.example.com" ||
		pf.Connectors.Webhook.AllowedMethods[0] == "DELETE" {
		t.Fatal("mutating resolved connectors affected source PolicyFile")
	}
}

func TestResolveConnectors_GitHubAndWebhookFailClosed(t *testing.T) {
	t.Setenv("GOOD_SECRET_VAL", "super_secret_value_do_not_leak")

	cases := []struct {
		name string
		conn *PolicyConnectors
	}{
		{
			name: "github empty repos",
			conn: &PolicyConnectors{GitHub: &PolicyGitHubConnector{AllowedRepos: []string{"  "}}},
		},
		{
			name: "github invalid repo",
			conn: &PolicyConnectors{GitHub: &PolicyGitHubConnector{AllowedRepos: []string{"not-a-repo"}}},
		},
		{
			name: "github insecure api_base_url",
			conn: &PolicyConnectors{GitHub: &PolicyGitHubConnector{
				APIBaseURL: "http://api.github.com", AllowedRepos: []string{"org/repo"},
			}},
		},
		{
			name: "github userinfo api_base_url",
			conn: &PolicyConnectors{GitHub: &PolicyGitHubConnector{
				APIBaseURL: "https://user:pass@api.github.com", AllowedRepos: []string{"org/repo"},
			}},
		},
		{
			name: "github query api_base_url",
			conn: &PolicyConnectors{GitHub: &PolicyGitHubConnector{
				APIBaseURL: "https://api.github.com/v3?x=1", AllowedRepos: []string{"org/repo"},
			}},
		},
		{
			name: "github unresolved token with partial resolved secret",
			conn: &PolicyConnectors{GitHub: &PolicyGitHubConnector{
				AllowedRepos: []string{"org/repo"},
				Token:        "${GOOD_SECRET_VAL}-${MISSING_GH_TOKEN}",
			}},
		},
		{
			name: "github negative taint",
			conn: &PolicyConnectors{GitHub: &PolicyGitHubConnector{
				AllowedRepos: []string{"org/repo"}, DefaultTaint: -1,
			}},
		},
		{
			name: "github negative timeout",
			conn: &PolicyConnectors{GitHub: &PolicyGitHubConnector{
				AllowedRepos: []string{"org/repo"}, TimeoutSeconds: -1,
			}},
		},
		{
			name: "webhook empty prefixes",
			conn: &PolicyConnectors{Webhook: &PolicyWebhookConnector{AllowedURLPrefixes: []string{" "}}},
		},
		{
			name: "webhook insecure prefix",
			conn: &PolicyConnectors{Webhook: &PolicyWebhookConnector{
				AllowedURLPrefixes: []string{"http://hooks.example.com/v1"},
			}},
		},
		{
			name: "webhook userinfo prefix",
			conn: &PolicyConnectors{Webhook: &PolicyWebhookConnector{
				AllowedURLPrefixes: []string{"https://user:pass@hooks.example.com/v1"},
			}},
		},
		{
			name: "webhook query prefix",
			conn: &PolicyConnectors{Webhook: &PolicyWebhookConnector{
				AllowedURLPrefixes: []string{"https://hooks.example.com/v1?x=1"},
			}},
		},
		{
			name: "webhook invalid method",
			conn: &PolicyConnectors{Webhook: &PolicyWebhookConnector{
				AllowedURLPrefixes: []string{"https://hooks.example.com/v1"},
				AllowedMethods:     []string{"DELETE"},
			}},
		},
		{
			name: "webhook duplicate method",
			conn: &PolicyConnectors{Webhook: &PolicyWebhookConnector{
				AllowedURLPrefixes: []string{"https://hooks.example.com/v1"},
				AllowedMethods:     []string{"POST", "post"},
			}},
		},
		{
			name: "webhook auth header without token",
			conn: &PolicyConnectors{Webhook: &PolicyWebhookConnector{
				AllowedURLPrefixes: []string{"https://hooks.example.com/v1"},
				AuthHeader:         "Authorization",
			}},
		},
		{
			name: "webhook auth token without header",
			conn: &PolicyConnectors{Webhook: &PolicyWebhookConnector{
				AllowedURLPrefixes: []string{"https://hooks.example.com/v1"},
				AuthToken:          "Bearer token",
			}},
		},
		{
			name: "webhook forbidden auth header",
			conn: &PolicyConnectors{Webhook: &PolicyWebhookConnector{
				AllowedURLPrefixes: []string{"https://hooks.example.com/v1"},
				AuthHeader:         "Host",
				AuthToken:          "token",
			}},
		},
		{
			name: "webhook unresolved secret with partial resolved secret",
			conn: &PolicyConnectors{Webhook: &PolicyWebhookConnector{
				AllowedURLPrefixes: []string{"https://hooks.example.com/v1"},
				Secret:             "${GOOD_SECRET_VAL}-${MISSING_WH_SECRET}",
			}},
		},
		{
			name: "webhook unresolved auth token with partial resolved secret",
			conn: &PolicyConnectors{Webhook: &PolicyWebhookConnector{
				AllowedURLPrefixes: []string{"https://hooks.example.com/v1"},
				AuthHeader:         "Authorization",
				AuthToken:          "${GOOD_SECRET_VAL}-${MISSING_WH_AUTH}",
			}},
		},
		{
			name: "webhook negative taint",
			conn: &PolicyConnectors{Webhook: &PolicyWebhookConnector{
				AllowedURLPrefixes: []string{"https://hooks.example.com/v1"}, DefaultTaint: -1,
			}},
		},
		{
			name: "webhook negative timeout",
			conn: &PolicyConnectors{Webhook: &PolicyWebhookConnector{
				AllowedURLPrefixes: []string{"https://hooks.example.com/v1"}, TimeoutSeconds: -1,
			}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pf := PolicyFile{Connectors: tc.conn}
			_, err := pf.ResolveConnectors()
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if strings.Contains(err.Error(), "super_secret_value_do_not_leak") {
				t.Fatalf("error leaked resolved secret value: %v", err)
			}
		})
	}
}

func TestLoadPolicyFile_WithGitHubAndWebhookConnectors(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "policy.json")
	raw := `{
		"allowHosts": ["api.example.com"],
		"inferenceHosts": ["api.example.com"],
		"secrets": [],
		"connectors": {
			"github": {
				"api_base_url": "https://api.github.com",
				"allowed_repos": ["org/repo"],
				"token": "env:GITHUB_TOKEN"
			},
			"webhook": {
				"allowed_url_prefixes": ["https://hooks.example.com/v1"],
				"allowed_methods": ["POST"],
				"secret": "${WEBHOOK_SECRET}",
				"auth_header": "Authorization",
				"auth_token": "${WEBHOOK_AUTH_TOKEN}"
			}
		}
	}`
	if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	pf, err := LoadPolicyFile(p)
	if err != nil {
		t.Fatalf("LoadPolicyFile failed: %v", err)
	}
	if pf.Connectors == nil || pf.Connectors.GitHub == nil || pf.Connectors.Webhook == nil {
		t.Fatalf("expected github and webhook connectors loaded, got %+v", pf.Connectors)
	}
	if pf.Connectors.GitHub.Token != "env:GITHUB_TOKEN" || pf.Connectors.Webhook.Secret != "${WEBHOOK_SECRET}" {
		t.Fatalf("unexpected raw connector env references: %+v", pf.Connectors)
	}
}
