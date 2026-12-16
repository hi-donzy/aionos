package proxy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveConnectors_NilAndDeepCopy(t *testing.T) {
	var pf PolicyFile
	got, err := pf.ResolveConnectors()
	if err != nil {
		t.Fatalf("ResolveConnectors nil error: %v", err)
	}
	if got != nil {
		t.Fatalf("expected nil connectors, got %+v", got)
	}

	t.Setenv("TEST_GIT_TOKEN", "ghp_super_secret_token_123")
	t.Setenv("TEST_SSH_KEY", "/var/run/secrets/id_ed25519")
	t.Setenv("TEST_SMTP_PASS", "smtp_secret_pass_456")

	pf = PolicyFile{
		Connectors: &PolicyConnectors{
			Git: &PolicyGitConnector{
				AllowedRemotes:  []string{" https://github.com/org/repo.git ", ""},
				AllowedBranches: []string{" main "},
				Token:           "${TEST_GIT_TOKEN}",
				SSHIdentityFile: "env:TEST_SSH_KEY",
				AuthorName:      " Bole ",
				AuthorEmail:     " bole@aionos.local ",
				PublicRepo:      true,
				DefaultTaint:    1,
			},
			SSH: &PolicySSHConnector{
				IdentityFile:     "env:TEST_SSH_KEY",
				DefaultUser:      " deploy ",
				AllowedHosts:     []string{" prod.example.com "},
				ReadOnlyPrefixes: []string{" uname "},
				TimeoutSeconds:   10,
			},
			Email: &PolicyEmailConnector{
				SMTPHost:          " smtp.example.com ",
				SMTPPort:          587,
				Username:          " mailer ",
				Password:          "${TEST_SMTP_PASS}",
				From:              " noreply@example.com ",
				UseTLS:            true,
				AllowedRecipients: []string{" alice@example.com "},
				MailboxDir:        " /var/mail/inbox ",
				SensitiveKeywords: []string{" CONFIDENTIAL "},
			},
		},
	}

	res, err := pf.ResolveConnectors()
	if err != nil {
		t.Fatalf("ResolveConnectors failed: %v", err)
	}
	if res == nil || res.Git == nil || res.SSH == nil || res.Email == nil {
		t.Fatalf("expected all connectors resolved, got %+v", res)
	}
	if res.Git.Token != "ghp_super_secret_token_123" {
		t.Fatalf("unexpected git token: %q", res.Git.Token)
	}
	if res.Git.SSHIdentityFile != "/var/run/secrets/id_ed25519" {
		t.Fatalf("unexpected git ssh_identity_file: %q", res.Git.SSHIdentityFile)
	}
	if res.SSH.IdentityFile != "/var/run/secrets/id_ed25519" {
		t.Fatalf("unexpected ssh identity_file: %q", res.SSH.IdentityFile)
	}
	if res.Email.Password != "smtp_secret_pass_456" {
		t.Fatalf("unexpected email password: %q", res.Email.Password)
	}

	// Mutating resolved copy must not mutate source PolicyFile.
	res.Git.AllowedRemotes[0] = "https://mutated.example.com"
	res.SSH.AllowedHosts[0] = "mutated.example.com"
	res.Email.AllowedRecipients[0] = "mutated@example.com"
	if pf.Connectors.Git.AllowedRemotes[0] == "https://mutated.example.com" ||
		pf.Connectors.SSH.AllowedHosts[0] == "mutated.example.com" ||
		pf.Connectors.Email.AllowedRecipients[0] == "mutated@example.com" {
		t.Fatal("mutating resolved connectors affected source PolicyFile")
	}
}

func TestResolveConnectors_FailClosedAndNoSecretLeak(t *testing.T) {
	t.Setenv("GOOD_SECRET_VAL", "super_secret_value_do_not_leak")

	cases := []struct {
		name string
		conn *PolicyConnectors
	}{
		{
			name: "git empty remotes",
			conn: &PolicyConnectors{Git: &PolicyGitConnector{AllowedRemotes: []string{"  "}}},
		},
		{
			name: "git negative taint",
			conn: &PolicyConnectors{Git: &PolicyGitConnector{AllowedRemotes: []string{"https://example.com/r.git"}, DefaultTaint: -1}},
		},
		{
			name: "git unresolved token",
			conn: &PolicyConnectors{Git: &PolicyGitConnector{AllowedRemotes: []string{"https://example.com/r.git"}, Token: "${MISSING_GIT_TOK}"}},
		},
		{
			name: "git unresolved ssh key",
			conn: &PolicyConnectors{Git: &PolicyGitConnector{AllowedRemotes: []string{"https://example.com/r.git"}, SSHIdentityFile: "env:MISSING_SSH_KEY"}},
		},
		{
			name: "ssh empty hosts",
			conn: &PolicyConnectors{SSH: &PolicySSHConnector{AllowedHosts: nil}},
		},
		{
			name: "ssh negative timeout",
			conn: &PolicyConnectors{SSH: &PolicySSHConnector{AllowedHosts: []string{"h1"}, TimeoutSeconds: -5}},
		},
		{
			name: "ssh unresolved identity",
			conn: &PolicyConnectors{SSH: &PolicySSHConnector{AllowedHosts: []string{"h1"}, IdentityFile: "${MISSING_SSH_ID}"}},
		},
		{
			name: "email empty smtp host",
			conn: &PolicyConnectors{Email: &PolicyEmailConnector{SMTPPort: 587, From: "a@b.c", AllowedRecipients: []string{"x@y.z"}}},
		},
		{
			name: "email invalid smtp port",
			conn: &PolicyConnectors{Email: &PolicyEmailConnector{SMTPHost: "smtp.local", SMTPPort: 70000, From: "a@b.c", AllowedRecipients: []string{"x@y.z"}}},
		},
		{
			name: "email empty from",
			conn: &PolicyConnectors{Email: &PolicyEmailConnector{SMTPHost: "smtp.local", SMTPPort: 587, AllowedRecipients: []string{"x@y.z"}}},
		},
		{
			name: "email empty recipients",
			conn: &PolicyConnectors{Email: &PolicyEmailConnector{SMTPHost: "smtp.local", SMTPPort: 587, From: "a@b.c"}},
		},
		{
			name: "email unresolved password with partial resolved secret",
			conn: &PolicyConnectors{Email: &PolicyEmailConnector{
				SMTPHost:          "smtp.local",
				SMTPPort:          587,
				From:              "a@b.c",
				AllowedRecipients: []string{"x@y.z"},
				Password:          "${GOOD_SECRET_VAL}-${MISSING_SMTP_PASS}",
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

func TestLoadPolicyFile_WithConnectors(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "policy.json")
	raw := `{
		"allowHosts": ["api.example.com"],
		"inferenceHosts": ["api.example.com"],
		"secrets": [],
		"connectors": {
			"git": {
				"allowed_remotes": ["https://github.com/org/repo.git"],
				"token": "env:GIT_TOK"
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
	if pf.Connectors == nil || pf.Connectors.Git == nil {
		t.Fatalf("expected connectors.git loaded, got %+v", pf.Connectors)
	}
}
