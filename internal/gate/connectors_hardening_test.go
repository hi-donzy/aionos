package gate

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	aioslog "github.com/hi-donzy/aionos/internal/log"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type failingReadCloser struct{}

func (failingReadCloser) Read([]byte) (int, error) {
	return 0, errors.New("simulated response body read failure")
}

func (failingReadCloser) Close() error { return nil }

func TestConnectorSend_2xxReceiptPreservedOnBodyReadError(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusCreated,
			Status:     "201 Created",
			Header:     make(http.Header),
			Body:       failingReadCloser{},
			Request:    req,
		}, nil
	})}

	gh := NewGitHubConnector(GitHubConfig{
		APIBaseURL:   "https://api.github.com",
		AllowedRepos: []string{"org/repo"},
		HTTPClient:   client,
	})
	commentPayload, err := json.Marshal(GitHubCommentPayload{Repo: "org/repo", Body: "LGTM"})
	if err != nil {
		t.Fatal(err)
	}
	rcpt, err := gh.Send(Draft{
		ID:        "act-gh-2xx",
		Connector: "github",
		Operation: "comment",
		Target:    "org/repo#42",
		Payload:   commentPayload,
	})
	if err != nil {
		t.Fatalf("Send comment with failing body reader returned error: %v", err)
	}
	if !strings.Contains(rcpt, "github:comment:org/repo#42:http=201") {
		t.Fatalf("unexpected github receipt: %q", rcpt)
	}
	if status, got, err := gh.QueryReceipt("act-gh-2xx"); err != nil || status != "ACKED" || got != rcpt {
		t.Fatalf("QueryReceipt = (%q, %q, %v), want ACKED %q", status, got, err, rcpt)
	}

	statusPayload, err := json.Marshal(GitHubStatusPayload{Repo: "org/repo", State: "success"})
	if err != nil {
		t.Fatal(err)
	}
	statusRcpt, err := gh.Send(Draft{
		ID:        "act-gh-status-2xx",
		Connector: "github",
		Operation: "status",
		Target:    "org/repo@" + strings.Repeat("a", 40),
		Payload:   statusPayload,
	})
	if err != nil {
		t.Fatalf("Send status with failing body reader returned error: %v", err)
	}
	if !strings.Contains(statusRcpt, "http=201") {
		t.Fatalf("unexpected github status receipt: %q", statusRcpt)
	}
	if status, got, err := gh.QueryReceipt("act-gh-status-2xx"); err != nil || status != "ACKED" || got != statusRcpt {
		t.Fatalf("QueryReceipt status = (%q, %q, %v), want ACKED %q", status, got, err, statusRcpt)
	}

	wh := NewWebhookConnector(WebhookConfig{
		AllowedURLPrefixes: []string{"https://hooks.example.com/v1"},
		HTTPClient:         client,
	})
	whRcpt, err := wh.Send(Draft{
		ID:        "act-wh-2xx",
		Connector: "webhook",
		Operation: "POST",
		Target:    "https://hooks.example.com/v1/hook",
		Payload:   []byte(`{"body":{"ok":true}}`),
	})
	if err != nil {
		t.Fatalf("webhook Send with failing body reader returned error: %v", err)
	}
	wantWhRcpt := "webhook:POST:https://hooks.example.com/v1/hook:http=201"
	if whRcpt != wantWhRcpt {
		t.Fatalf("webhook receipt = %q, want %q", whRcpt, wantWhRcpt)
	}
	if status, got, err := wh.QueryReceipt("act-wh-2xx"); err != nil || status != "ACKED" || got != whRcpt {
		t.Fatalf("webhook QueryReceipt = (%q, %q, %v), want ACKED %q", status, got, err, whRcpt)
	}
}

func TestSSRFGuard_SpecialPurposeRangesAndScopedZones(t *testing.T) {
	blocked := []string{
		"0.0.0.1",
		"168.63.129.16",
		"192.0.2.1",
		"192.31.196.1",
		"192.52.193.1",
		"192.175.48.1",
		"198.18.0.1",
		"240.0.0.1",
		"64:ff9b::a00:1",
		"2001:db8::1",
		"2002::1",
		"3fff::1",
		"5f00::1",
		"2620:4f:8000::1",
		"fec0::1",
		"2606:4700:4700::1111%eth0",
		"::ffff:8.8.8.8%eth0",
	}
	for _, raw := range blocked {
		addr := netip.MustParseAddr(raw)
		if isPublicUnicastAddr(addr) {
			t.Fatalf("expected %s to be rejected by SSRF guard", raw)
		}
	}
	for _, raw := range []string{
		"93.184.216.34",
		"8.8.8.8",
		"1.1.1.1",
		"2606:4700:4700::1111",
		"2001:4860:4860::8888",
	} {
		addr := netip.MustParseAddr(raw)
		if !isPublicUnicastAddr(addr) {
			t.Fatalf("expected public address %s to be allowed", raw)
		}
	}
}

func TestHTTPSValidation_DoubleEncodingAndEmptyPathSegments(t *testing.T) {
	bad := []string{
		"https://hooks.example.com/v1/%252e%252e/v2",
		"https://hooks.example.com/v1/%252E%252E/v2",
		"https://hooks.example.com/v1/%2500",
		"https://hooks.example.com/v1/%00",
		"https://hooks.example.com//",
		"https://hooks.example.com/v1//hook",
	}
	for _, raw := range bad {
		if _, err := parseStrictTargetURL(raw); err == nil {
			t.Fatalf("parseStrictTargetURL(%q) succeeded, want error", raw)
		}
		if _, err := parseStrictBaseURL(raw); err == nil {
			t.Fatalf("parseStrictBaseURL(%q) succeeded, want error", raw)
		}
	}
	if err := ValidateWebhookConfig(WebhookConfig{
		AllowedURLPrefixes: []string{"https://hooks.example.com//"},
	}); err == nil {
		t.Fatal("ValidateWebhookConfig accepted empty path segment prefix")
	}
	if pathMatchesPrefix("//", "/anything") {
		t.Fatal("pathMatchesPrefix(\"//\", ...) must not collapse to a root match")
	}
}

func TestWebhookForbiddenOverrideHeaders(t *testing.T) {
	conn := NewWebhookConnector(WebhookConfig{
		AllowedURLPrefixes: []string{"https://hooks.example.com/v1"},
	})
	target := "https://hooks.example.com/v1/hook"
	headers := []string{
		"X-HTTP-Method-Override",
		"X-HTTP-Method",
		"X-Method-Override",
		"X-Original-URL",
		"X-Rewrite-URL",
		"X-Forwarded-Host",
		"X-Forwarded-For",
		"X-Forwarded-Proto",
		"X-Forwarded-Prefix",
		"X-Forwarded-Uri",
		"X-Forwarded-Port",
		"Forwarded",
	}
	for _, header := range headers {
		raw, err := json.Marshal(WebhookPayload{
			Headers: map[string]string{header: "spoof"},
			Body:    json.RawMessage(`{"x":1}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Send(Draft{
			ID: "bad-header", Connector: "webhook", Operation: "POST", Target: target, Payload: raw,
		}); err == nil {
			t.Fatalf("webhook Send accepted forbidden header %q", header)
		}
		if err := ValidateDraftTarget(Draft{
			Connector: "webhook", Operation: "POST", Target: target, Payload: raw,
		}); err == nil {
			t.Fatalf("ValidateDraftTarget accepted forbidden header %q", header)
		}
	}
}

func TestValidateDraftTarget_WhitespaceOnlyPayloadURLAndRepo(t *testing.T) {
	lg, err := aioslog.Open(filepath.Join(t.TempDir(), "ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	airlock, err := New(lg, "")
	if err != nil {
		t.Fatal(err)
	}
	sha40 := strings.Repeat("a", 40)
	whTarget := "https://hooks.example.com/v1/hook"

	cases := []struct {
		name  string
		draft Draft
	}{
		{
			name: "webhook whitespace-only payload url",
			draft: Draft{
				Connector: "webhook", Operation: "POST", Target: whTarget,
				Payload: []byte(`{"url":"   ","body":{"x":1}}`),
			},
		},
		{
			name: "github comment whitespace-only payload repo",
			draft: Draft{
				Connector: "github", Operation: "comment", Target: "org/repo#42",
				Payload: []byte(`{"repo":"   ","body":"LGTM"}`),
			},
		},
		{
			name: "github status whitespace-only payload repo",
			draft: Draft{
				Connector: "github", Operation: "status", Target: "org/repo@" + sha40,
				Payload: []byte(`{"repo":"   ","state":"success"}`),
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := airlock.StageDraft(tc.draft); !errors.Is(err, ErrTargetMismatch) {
				t.Fatalf("StageDraft err = %v, want ErrTargetMismatch", err)
			}
			if err := ValidateDraftTarget(tc.draft); !errors.Is(err, ErrTargetMismatch) {
				t.Fatalf("ValidateDraftTarget err = %v, want ErrTargetMismatch", err)
			}
		})
	}
	if drafts := airlock.ListDrafts("", ""); len(drafts) != 0 {
		t.Fatalf("whitespace-only payload drafts stored %d entries, want 0", len(drafts))
	}

	// Connector Send paths must also reject whitespace-only URL/repo with ErrTargetMismatch.
	gh := NewGitHubConnector(GitHubConfig{AllowedRepos: []string{"org/repo"}})
	if _, err := gh.Send(Draft{
		ID: "ws-repo", Connector: "github", Operation: "comment", Target: "org/repo#42",
		Payload: []byte(`{"repo":"   ","body":"LGTM"}`),
	}); !errors.Is(err, ErrTargetMismatch) {
		t.Fatalf("github Send whitespace repo err = %v, want ErrTargetMismatch", err)
	}
	if _, err := gh.Send(Draft{
		ID: "ws-repo-status", Connector: "github", Operation: "status", Target: "org/repo@" + sha40,
		Payload: []byte(`{"repo":"   ","state":"success"}`),
	}); !errors.Is(err, ErrTargetMismatch) {
		t.Fatalf("github Send whitespace status repo err = %v, want ErrTargetMismatch", err)
	}
	wh := NewWebhookConnector(WebhookConfig{AllowedURLPrefixes: []string{"https://hooks.example.com/v1"}})
	if _, err := wh.Send(Draft{
		ID: "ws-url", Connector: "webhook", Operation: "POST", Target: whTarget,
		Payload: []byte(`{"url":"   ","body":{"x":1}}`),
	}); !errors.Is(err, ErrTargetMismatch) {
		t.Fatalf("webhook Send whitespace url err = %v, want ErrTargetMismatch", err)
	}
}

func TestStageDraft_ConnectorPolicyEnforcedBeforePointA(t *testing.T) {
	lg, err := aioslog.Open(filepath.Join(t.TempDir(), "ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	airlock, err := New(lg, "")
	if err != nil {
		t.Fatal(err)
	}
	airlock.RegisterConnector(NewGitHubConnector(GitHubConfig{
		AllowedRepos: []string{"org/repo"},
	}))
	airlock.RegisterConnector(NewWebhookConnector(WebhookConfig{
		AllowedURLPrefixes: []string{"https://hooks.example.com/v1"},
		AllowedMethods:     []string{"POST"},
		AuthHeader:         "X-Webhook-Token",
		AuthToken:          "Bearer host-secret",
	}))

	sha40 := strings.Repeat("a", 40)
	target := "https://hooks.example.com/v1/hook"
	cases := []struct {
		name  string
		draft Draft
		isErr error
	}{
		{
			name: "webhook draft overrides configured auth header",
			draft: Draft{
				Connector: "webhook", Operation: "POST", Target: target,
				Payload: []byte(`{"headers":{"X-Webhook-Token":"evil"},"body":{"x":1}}`),
			},
		},
		{
			name: "webhook draft targets disallowed URL prefix",
			draft: Draft{
				Connector: "webhook", Operation: "POST", Target: "https://evil.example.com/v1/hook",
				Payload: []byte(`{"body":{"x":1}}`),
			},
			isErr: ErrWebhookTargetDenied,
		},
		{
			name: "webhook draft uses disallowed method",
			draft: Draft{
				Connector: "webhook", Operation: "PUT", Target: target,
				Payload: []byte(`{"body":{"x":1}}`),
			},
			isErr: ErrWebhookMethodDenied,
		},
		{
			name: "github draft targets disallowed repo",
			draft: Draft{
				Connector: "github", Operation: "comment", Target: "org/other#7",
				Payload: []byte(`{"repo":"org/other","body":"LGTM"}`),
			},
			isErr: ErrGitHubRepoDenied,
		},
		{
			name: "github status draft targets disallowed repo",
			draft: Draft{
				Connector: "github", Operation: "status", Target: "org/other@" + sha40,
				Payload: []byte(`{"state":"success"}`),
			},
			isErr: ErrGitHubRepoDenied,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := airlock.StageDraft(tc.draft); err == nil {
				t.Fatalf("StageDraft(%s) succeeded, want error", tc.name)
			} else if tc.isErr != nil && !errors.Is(err, tc.isErr) {
				t.Fatalf("StageDraft(%s) err = %v, want %v", tc.name, err, tc.isErr)
			}
			if drafts := airlock.ListDrafts("", ""); len(drafts) != 0 {
				t.Fatalf("rejected draft %s stored %d drafts before Point-A, want 0", tc.name, len(drafts))
			}
		})
	}
	if entries := lg.List(); len(entries) != 0 {
		t.Fatalf("rejected drafts wrote %d ledger entries before Point-A: %+v", len(entries), entries)
	}

	// Valid drafts still stage cleanly under the same connector policy.
	if _, err := airlock.StageDraft(Draft{
		BoxID: "box-1", Connector: "webhook", Operation: "POST", Target: target,
		Payload: []byte(`{"body":{"x":1}}`),
	}); err != nil {
		t.Fatalf("valid webhook draft rejected: %v", err)
	}
	if _, err := airlock.StageDraft(Draft{
		BoxID: "box-1", Connector: "github", Operation: "comment", Target: "org/repo#7",
		Payload: []byte(`{"repo":"org/repo","body":"LGTM"}`),
	}); err != nil {
		t.Fatalf("valid github draft rejected: %v", err)
	}
}

func TestValidateDraftTarget_StrictGitHubAndWebhook(t *testing.T) {
	lg, err := aioslog.Open(filepath.Join(t.TempDir(), "ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	airlock, err := New(lg, "")
	if err != nil {
		t.Fatal(err)
	}
	sha40 := strings.Repeat("a", 40)

	bad := []struct {
		name  string
		draft Draft
	}{
		{
			name: "github malformed JSON",
			draft: Draft{
				Connector: "github", Operation: "comment", Target: "org/repo#42",
				Payload: []byte(`{"body":`),
			},
		},
		{
			name: "github unknown operation",
			draft: Draft{
				Connector: "github", Operation: "delete", Target: "org/repo#42",
				Payload: []byte(`{"body":"x"}`),
			},
		},
		{
			name: "github invalid status state",
			draft: Draft{
				Connector: "github", Operation: "status", Target: "org/repo@" + sha40,
				Payload: []byte(`{"state":"bogus"}`),
			},
		},
		{
			name: "github empty comment body",
			draft: Draft{
				Connector: "github", Operation: "comment", Target: "org/repo#42",
				Payload: []byte(`{"body":"   "}`),
			},
		},
		{
			name: "github unknown payload field",
			draft: Draft{
				Connector: "github", Operation: "comment", Target: "org/repo#42",
				Payload: []byte(`{"body":"x","extra":true}`),
			},
		},
		{
			name: "github insecure status target_url",
			draft: Draft{
				Connector: "github", Operation: "status", Target: "org/repo@" + sha40,
				Payload: []byte(`{"state":"success","target_url":"http://ci.example.com/run"}`),
			},
		},
		{
			name: "webhook null body",
			draft: Draft{
				Connector: "webhook", Operation: "POST", Target: "https://hooks.example.com/v1/hook",
				Payload: []byte(`{"body":null}`),
			},
		},
		{
			name: "webhook malformed JSON",
			draft: Draft{
				Connector: "webhook", Operation: "POST", Target: "https://hooks.example.com/v1/hook",
				Payload: []byte(`{"body":`),
			},
		},
		{
			name: "webhook unsupported operation",
			draft: Draft{
				Connector: "webhook", Operation: "DELETE", Target: "https://hooks.example.com/v1/hook",
				Payload: []byte(`{"body":{"x":1}}`),
			},
		},
		{
			name: "webhook forbidden method override header",
			draft: Draft{
				Connector: "webhook", Operation: "POST", Target: "https://hooks.example.com/v1/hook",
				Payload: []byte(`{"headers":{"X-HTTP-Method-Override":"DELETE"},"body":{"x":1}}`),
			},
		},
		{
			name: "webhook forbidden rewrite header",
			draft: Draft{
				Connector: "webhook", Operation: "POST", Target: "https://hooks.example.com/v1/hook",
				Payload: []byte(`{"headers":{"X-Rewrite-URL":"/admin"},"body":{"x":1}}`),
			},
		},
		{
			name: "webhook unknown payload field",
			draft: Draft{
				Connector: "webhook", Operation: "POST", Target: "https://hooks.example.com/v1/hook",
				Payload: []byte(`{"body":{"x":1},"unknown":true}`),
			},
		},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := airlock.StageDraft(tc.draft); err == nil {
				t.Fatalf("StageDraft(%s) succeeded, want error", tc.name)
			}
		})
	}
	if entries := lg.List(); len(entries) != 0 {
		t.Fatalf("rejected drafts wrote %d ledger entries before Point-A: %+v", len(entries), entries)
	}

	// Valid drafts still stage cleanly.
	valid := []Draft{
		{
			BoxID: "box-1", Connector: "github", Operation: "comment", Target: "org/repo#42",
			Payload: []byte(`{"repo":"org/repo","body":"LGTM"}`),
		},
		{
			BoxID: "box-1", Connector: "github", Operation: "status", Target: "org/repo@" + sha40,
			Payload: []byte(`{"state":"success","target_url":"https://ci.example.com/run"}`),
		},
		{
			BoxID: "box-1", Connector: "webhook", Operation: "SEND", Target: "https://hooks.example.com/v1/hook",
			Payload: []byte(`{"body":{"x":1}}`),
		},
	}
	for i, d := range valid {
		if _, err := airlock.StageDraft(d); err != nil {
			t.Fatalf("valid draft[%d] rejected: %v", i, err)
		}
	}
}

type stubConnector struct {
	name string
}

func (s *stubConnector) Name() string { return s.name }

func (s *stubConnector) Observe(_ string) ([]byte, string, int, error) {
	return []byte("ok"), "prov-sha", TaintExternal, nil
}

func (s *stubConnector) Preview(d Draft) string { return d.Target }

func (s *stubConnector) Send(_ Draft) (string, error) { return "stub-receipt", nil }

func (s *stubConnector) QueryReceipt(_ string) (string, string, error) {
	return "ACKED", "stub-receipt", nil
}

func TestLedgerSummariesRedactURLTargets(t *testing.T) {
	if got := redactTargetForLog("org/repo#42"); got != "org/repo#42" {
		t.Fatalf("redactTargetForLog non-URL target = %q, want unchanged", got)
	}
	lg, err := aioslog.Open(filepath.Join(t.TempDir(), "ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	g, err := New(lg, "")
	if err != nil {
		t.Fatal(err)
	}
	g.RegisterConnector(&stubConnector{name: "webhook"})

	const secretTarget = "https://hooks.example.com/v1/hook?token=TOPSECRET"
	if _, _, err := g.ObserveThroughConnector("box-1", "webhook", secretTarget); err != nil {
		t.Fatalf("ObserveThroughConnector: %v", err)
	}

	dCancel, err := g.StageDraft(Draft{
		BoxID: "box-1", Connector: "webhook", Operation: "POST", Target: secretTarget,
		Payload: []byte(`{"body":{"x":1}}`),
	})
	if err != nil {
		t.Fatalf("StageDraft cancel: %v", err)
	}
	if err := g.CancelPrePointA(dCancel.ID); err != nil {
		t.Fatalf("CancelPrePointA: %v", err)
	}

	dRelease, err := g.StageDraft(Draft{
		BoxID: "box-1", Connector: "webhook", Operation: "POST", Target: secretTarget,
		Payload: []byte(`{"body":{"x":2}}`),
	})
	if err != nil {
		t.Fatalf("StageDraft release: %v", err)
	}
	permit := ReleasePermit{
		ActionID:       dRelease.ID,
		ProposalDigest: "prop-digest",
		JudgeID:        "judge-1",
		ProofSigHex:    "proof-sig",
		RingID:         "ring-1",
		SealSigHex:     "seal-sig",
		PolicyVersion:  "policy-v3.1",
		DisplayDigest:  "display-digest",
	}
	if _, err := g.ReleaseAcrossPointA(dRelease.ID, permit); err != nil {
		t.Fatalf("ReleaseAcrossPointA: %v", err)
	}

	entries := lg.List()
	if len(entries) < 4 {
		t.Fatalf("expected at least 4 ledger entries, got %d", len(entries))
	}
	for _, e := range entries {
		if strings.Contains(e.Summary, "TOPSECRET") {
			t.Fatalf("ledger summary leaked URL query secret: %q", e.Summary)
		}
	}
	foundRedacted := false
	for _, e := range entries {
		if strings.Contains(e.Summary, "https://hooks.example.com/v1/hook") {
			foundRedacted = true
			break
		}
	}
	if !foundRedacted {
		t.Fatalf("ledger entries did not contain redacted target URL: %+v", entries)
	}
}
