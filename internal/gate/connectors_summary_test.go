package gate

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestConnectorSummaries_RedactedAndDefensiveCopy(t *testing.T) {
	g, err := New(nil, t.TempDir())
	if err != nil {
		t.Fatalf("gate.New: %v", err)
	}

	g.RegisterConnector(NewGitConnector(GitConfig{
		AllowedRemotes:  []string{"https://github.com/org/repo.git"},
		AllowedBranches: []string{"main"},
		Token:           "ghp_secret_git_token",
		SSHIdentityFile: "/secret/git_id_ed25519",
		AuthorName:      "Bole",
		AuthorEmail:     "bole@aionos.local",
		PublicRepo:      true,
		DefaultTaint:    TaintPublic,
	}))
	g.RegisterConnector(NewSSHConnector(SSHConfig{
		IdentityFile:     "/secret/ssh_id_ed25519",
		DefaultUser:      "deploy",
		AllowedHosts:     []string{"prod.example.com"},
		ReadOnlyPrefixes: []string{"uname", "uptime"},
	}, nil))
	g.RegisterConnector(NewEmailConnector(EmailConfig{
		SMTPHost:          "smtp.example.com",
		SMTPPort:          587,
		Username:          "secret-smtp-username",
		Password:          "secret-smtp-password",
		From:              "noreply@example.com",
		AllowedRecipients: []string{"ops@example.com"},
	}))

	sums := g.ListConnectors()
	if len(sums) != 3 {
		t.Fatalf("expected 3 summaries, got %d", len(sums))
	}
	// Sorted by Name: email, git, ssh.
	if sums[0].Name != "email" || sums[1].Name != "git" || sums[2].Name != "ssh" {
		t.Fatalf("unexpected sort order: %+v", sums)
	}

	rawJSON, err := json.Marshal(sums)
	if err != nil {
		t.Fatalf("marshal summaries: %v", err)
	}
	text := string(rawJSON)
	for _, secret := range []string{
		"ghp_secret_git_token",
		"/secret/git_id_ed25519",
		"/secret/ssh_id_ed25519",
		"secret-smtp-username",
		"secret-smtp-password",
		"deploy",
		"default_user",
	} {
		if strings.Contains(text, secret) {
			t.Fatalf("ConnectorSummary JSON leaked secret %q: %s", secret, text)
		}
	}
	for _, s := range sums {
		if !s.HasCredentials {
			t.Fatalf("expected HasCredentials=true for %s", s.Name)
		}
	}

	// Mutating returned slices must not affect subsequent calls.
	sums[1].AllowedTargets[0] = "mutated"
	again := g.ListConnectors()
	if again[1].AllowedTargets[0] == "mutated" {
		t.Fatal("mutating ConnectorSummary affected internal connector config")
	}
}

func TestAirlock_ListDraftsAndPreviewDraft(t *testing.T) {
	g, err := New(nil, t.TempDir())
	if err != nil {
		t.Fatalf("gate.New: %v", err)
	}
	g.RegisterConnector(NewEmailConnector(EmailConfig{
		SMTPHost:          "smtp.example.com",
		SMTPPort:          587,
		From:              "noreply@example.com",
		AllowedRecipients: []string{"ops@example.com"},
	}))

	p1, _ := json.Marshal(EmailPayload{To: "ops@example.com", Subject: "Hello", Body: "World"})
	d1, err := g.StageDraft(Draft{
		ID:        "act-1",
		BoxID:     "box-a",
		Connector: "email",
		Operation: "send",
		Target:    "ops@example.com",
		Payload:   p1,
	})
	if err != nil {
		t.Fatalf("StageDraft 1: %v", err)
	}
	d2, err := g.StageDraft(Draft{
		ID:        "act-2",
		BoxID:     "box-b",
		Connector: "unknown-conn",
		Operation: "send",
		Target:    "t2",
		Payload:   []byte(`{"x":1}`),
	})
	if err != nil {
		t.Fatalf("StageDraft 2: %v", err)
	}
	g.PromoteCommitted([]string{d1.ID})

	all := g.ListDrafts("", "")
	if len(all) != 2 || all[0].ID != d1.ID || all[1].ID != d2.ID {
		t.Fatalf("unexpected ListDrafts all: %+v", all)
	}
	pending := g.ListDrafts("", "pending")
	if len(pending) != 1 || pending[0].ID != d1.ID {
		t.Fatalf("unexpected ListDrafts pending: %+v", pending)
	}
	boxB := g.ListDrafts("box-b", "DRAFT")
	if len(boxB) != 1 || boxB[0].ID != d2.ID {
		t.Fatalf("unexpected ListDrafts box-b: %+v", boxB)
	}

	if prev := g.PreviewDraft(d1); !strings.Contains(prev, "ops@example.com") || !strings.Contains(prev, "Hello") {
		t.Fatalf("unexpected email PreviewDraft: %q", prev)
	}
	if prev := g.PreviewDraft(d2); prev != "" {
		t.Fatalf("expected empty preview for unregistered connector, got %q", prev)
	}
}
