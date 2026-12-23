package gate

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSSRFGuard_IPClassificationAndDialer(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"0.0.0.0",
		"224.0.0.1",
		"::1",
		"fc00::1",
		"fe80::1",
		"::",
		"ff02::1",
		"::ffff:127.0.0.1",
		"::ffff:10.0.0.1",
	}
	for _, raw := range blocked {
		addr := netip.MustParseAddr(raw)
		if isPublicUnicastAddr(addr) {
			t.Fatalf("expected %s to be rejected by SSRF guard", raw)
		}
	}

	allowed := []string{
		"93.184.216.34",
		"8.8.8.8",
		"1.1.1.1",
		"2606:4700:4700::1111",
		"2001:4860:4860::8888",
	}
	for _, raw := range allowed {
		addr := netip.MustParseAddr(raw)
		if !isPublicUnicastAddr(addr) {
			t.Fatalf("expected public address %s to be allowed", raw)
		}
	}

	// Loopback literals must be rejected before any connection attempt.
	for _, dialAddr := range []string{"127.0.0.1:443", "[::1]:443"} {
		if _, err := safeDialContext(context.Background(), "tcp", dialAddr); !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("safeDialContext(%s) err = %v, want ErrSSRFBlocked", dialAddr, err)
		}
	}

	client := newSafeHTTPClient(time.Second)
	if err := client.CheckRedirect(nil, nil); !errors.Is(err, ErrRedirectRefused) {
		t.Fatalf("default client CheckRedirect = %v, want ErrRedirectRefused", err)
	}
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("default client transport type = %T", client.Transport)
	}
	if tr.DialContext == nil {
		t.Fatal("default client transport must install safe DialContext")
	}
	if tr.Proxy != nil {
		t.Fatal("default client transport must not honor environment proxies")
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Fatal("default client must enforce TLS >= 1.2")
	}
}

func TestHTTPSValidation_Strict(t *testing.T) {
	badBase := []string{
		"",
		" http://example.com",
		"http://example.com",
		"ftp://example.com",
		"https://user:pass@example.com",
		"https://example.com/v1?x=1",
		"https://example.com/v1?",
		"https://example.com/v1#frag",
		"https://example.com/v1/../v2",
		"https://example.com/v1/%2e%2e/v2",
		"https://example.com/v1/%2E%2E/v2",
		"https://example.com/v1/%2fevil",
		"https://example.com/v1/%5cevil",
		"https://example.com/v1\\evil",
		"https://example.com/v1\r\nX-Inject: 1",
		"https:///path",
		"https://example.com/v1 ",
	}
	for _, raw := range badBase {
		if _, err := parseStrictBaseURL(raw); err == nil {
			t.Fatalf("parseStrictBaseURL(%q) succeeded, want error", raw)
		}
	}
	for _, raw := range []string{
		"https://api.example.com",
		"https://api.example.com/v1",
		"https://api.example.com:443/v1",
	} {
		if _, err := parseStrictBaseURL(raw); err != nil {
			t.Fatalf("parseStrictBaseURL(%q) failed: %v", raw, err)
		}
	}

	badTargets := []string{
		"http://hooks.example.com/v1",
		"https://user:pass@hooks.example.com/v1",
		"https://hooks.example.com/v1#frag",
		"https://hooks.example.com/v1/../v2",
		"https://hooks.example.com/v1/./v2",
		"https://hooks.example.com/v1/%2e%2e/v2",
		"https://hooks.example.com/v1/%2fevil",
		"https://hooks.example.com/v1/%5cevil",
		"https://hooks.example.com/v1\\evil",
		"https://hooks.example.com/v1\r\n",
		"https://hooks.example.com/v1 ",
	}
	for _, raw := range badTargets {
		if _, err := parseStrictTargetURL(raw); err == nil {
			t.Fatalf("parseStrictTargetURL(%q) succeeded, want error", raw)
		}
	}
	if _, err := parseStrictTargetURL("https://hooks.example.com/v1/hook?x=1"); err != nil {
		t.Fatalf("target URL with query should be allowed: %v", err)
	}

	if got := redactURLString("https://user:pass@hooks.example.com/v1/hook?token=secret#frag"); got != "https://hooks.example.com/v1/hook" {
		t.Fatalf("redactURLString = %q", got)
	}
	if got := redactURLString("https://hooks.example.com/v1/hook?token=secret"); got != "https://hooks.example.com/v1/hook" {
		t.Fatalf("redactURLString = %q", got)
	}
}

func TestRedirectRefusal_NeverFollowsOrLeaksAuth(t *testing.T) {
	var evilHits int32
	evil := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&evilHits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer evil.Close()

	var firstHits int32
	var mu sync.Mutex
	var firstAuth string
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&firstHits, 1)
		mu.Lock()
		firstAuth = r.Header.Get("Authorization")
		mu.Unlock()
		w.Header().Set("Location", evil.URL+"/steal")
		w.WriteHeader(http.StatusFound)
	}))
	defer target.Close()

	wh := NewWebhookConnector(WebhookConfig{
		AllowedURLPrefixes: []string{target.URL},
		AuthHeader:         "Authorization",
		AuthToken:          "Bearer top-secret-token",
		HTTPClient:         target.Client(),
	})
	_, _, _, err := wh.Observe(target.URL + "/hook")
	if !errors.Is(err, ErrRedirectRefused) {
		t.Fatalf("webhook Observe redirect err = %v, want ErrRedirectRefused", err)
	}
	if atomic.LoadInt32(&evilHits) != 0 {
		t.Fatalf("redirect target received %d requests, want 0", atomic.LoadInt32(&evilHits))
	}
	if atomic.LoadInt32(&firstHits) != 1 {
		t.Fatalf("first server received %d requests, want 1", atomic.LoadInt32(&firstHits))
	}
	mu.Lock()
	gotAuth := firstAuth
	mu.Unlock()
	if gotAuth != "Bearer top-secret-token" {
		t.Fatalf("first request auth = %q", gotAuth)
	}
	if strings.Contains(err.Error(), "top-secret-token") {
		t.Fatalf("redirect error leaked auth token: %v", err)
	}

	gh := NewGitHubConnector(GitHubConfig{
		APIBaseURL:   target.URL,
		AllowedRepos: []string{"org/repo"},
		Token:        "ghp_secret_redirect_token",
		HTTPClient:   target.Client(),
	})
	_, _, _, err = gh.Observe("pr:org/repo#1")
	if !errors.Is(err, ErrRedirectRefused) {
		t.Fatalf("github Observe redirect err = %v, want ErrRedirectRefused", err)
	}
	if atomic.LoadInt32(&evilHits) != 0 {
		t.Fatalf("redirect target received %d requests after github observe, want 0", atomic.LoadInt32(&evilHits))
	}
	if strings.Contains(err.Error(), "ghp_secret_redirect_token") {
		t.Fatalf("github redirect error leaked token: %v", err)
	}
}

func TestWebhookPrefixBoundary(t *testing.T) {
	wh := NewWebhookConnector(WebhookConfig{
		AllowedURLPrefixes: []string{"https://hooks.example.com/v1"},
	})

	allowed := []string{
		"https://hooks.example.com/v1",
		"https://hooks.example.com/v1/",
		"https://hooks.example.com/v1/hook",
		"https://hooks.example.com/v1/a/b?x=1",
		"https://hooks.example.com:443/v1/hook",
	}
	for _, raw := range allowed {
		if _, err := wh.matchTarget(raw); err != nil {
			t.Fatalf("matchTarget(%q) failed: %v", raw, err)
		}
	}

	rejected := []string{
		"https://hooks.example.com/v1-evil",
		"https://hooks.example.com/v1/../v2",
		"https://hooks.example.com/v1/%2e%2e/v2",
		"http://hooks.example.com/v1",
		"https://user:pass@hooks.example.com/v1",
		"https://hooks.example.com/v2",
		"https://evil.example.com/v1",
		"https://hooks.example.com/v10",
	}
	for _, raw := range rejected {
		if _, err := wh.matchTarget(raw); err == nil {
			t.Fatalf("matchTarget(%q) succeeded, want error", raw)
		}
	}

	// A host-only prefix matches any path on that host.
	root := NewWebhookConnector(WebhookConfig{AllowedURLPrefixes: []string{"https://hooks.example.com"}})
	if _, err := root.matchTarget("https://hooks.example.com/any/path"); err != nil {
		t.Fatalf("root prefix should match any path: %v", err)
	}
	if _, err := root.matchTarget("https://hooks.example.com.evil.org/any"); err == nil {
		t.Fatal("root prefix must not match different host")
	}
}

func TestGitHubObserve_TaintAndValidation(t *testing.T) {
	var mu sync.Mutex
	seenHeaders := map[string]http.Header{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenHeaders[r.URL.Path] = r.Header.Clone()
		mu.Unlock()
		switch r.URL.Path {
		case "/repos/org/repo/pulls/42":
			if r.Header.Get("Accept") == "application/vnd.github.v3.diff" {
				_, _ = io.WriteString(w, "diff --git a/x b/x\n")
				return
			}
			_, _ = io.WriteString(w, `{"number":42,"title":"PR"}`)
		case "/repos/org/repo/issues/7":
			_, _ = io.WriteString(w, `{"number":7,"title":"Issue"}`)
		case "/repos/org/big/issues/1":
			w.WriteHeader(http.StatusOK)
			chunk := make([]byte, 1024)
			for written := 0; written <= maxConnectorResponseBytes; written += len(chunk) {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"message":"bad credentials"}`)
		}
	}))
	defer srv.Close()

	conn := NewGitHubConnector(GitHubConfig{
		APIBaseURL:   srv.URL,
		AllowedRepos: []string{"org/repo", "org/big"},
		Token:        "ghp_test_secret_token",
		HTTPClient:   srv.Client(),
	})

	airlock, err := New(nil, t.TempDir())
	if err != nil {
		t.Fatalf("gate.New: %v", err)
	}
	airlock.RegisterConnector(conn)

	// pr-diff observe elevates taint to default TaintExternal (2).
	data, prov, err := airlock.ObserveThroughConnector("box-github", "github", "pr-diff:org/repo#42")
	if err != nil {
		t.Fatalf("ObserveThroughConnector pr-diff: %v", err)
	}
	if !strings.Contains(string(data), "diff --git") {
		t.Fatalf("unexpected diff body: %q", string(data))
	}
	sum := sha256.Sum256(data)
	if prov != hex.EncodeToString(sum[:]) {
		t.Fatalf("provenance mismatch: %q", prov)
	}
	if got := airlock.BoxTaint("box-github"); got != TaintExternal {
		t.Fatalf("box taint = %d, want TaintExternal (2)", got)
	}

	// pr observe uses JSON accept header.
	prData, _, taint, err := conn.Observe("pr:org/repo#42")
	if err != nil {
		t.Fatalf("Observe pr: %v", err)
	}
	if !strings.Contains(string(prData), `"number":42`) {
		t.Fatalf("unexpected pr body: %s", string(prData))
	}
	if taint != TaintExternal {
		t.Fatalf("taint = %d, want %d", taint, TaintExternal)
	}
	// issue observe.
	issueData, _, _, err := conn.Observe("issue:org/repo#7")
	if err != nil || !strings.Contains(string(issueData), `"number":7`) {
		t.Fatalf("Observe issue = %q, err=%v", string(issueData), err)
	}

	mu.Lock()
	pullHdr := seenHeaders["/repos/org/repo/pulls/42"]
	issueHdr := seenHeaders["/repos/org/repo/issues/7"]
	mu.Unlock()
	if pullHdr.Get("User-Agent") != "aionos-gate" || pullHdr.Get("X-GitHub-Api-Version") != "2022-11-28" {
		t.Fatalf("missing GitHub headers: %v", pullHdr)
	}
	if pullHdr.Get("Authorization") != "Bearer ghp_test_secret_token" {
		t.Fatalf("missing Authorization header: %v", pullHdr)
	}
	if issueHdr.Get("Accept") != "application/vnd.github+json" {
		t.Fatalf("issue accept header = %q", issueHdr.Get("Accept"))
	}

	// Disallowed repo, invalid target grammar, and overflow numbers fail closed.
	if _, _, _, err := conn.Observe("pr:other/repo#1"); !errors.Is(err, ErrGitHubRepoDenied) {
		t.Fatalf("disallowed repo err = %v, want ErrGitHubRepoDenied", err)
	}
	for _, target := range []string{
		"pr-diff:org/repo#0",
		"pr:org/repo#-1",
		"pr:org/repo#abc",
		"pr:org/repo#99999999999999999999999999",
		"issue:org/repo",
		"push:org/repo#1",
		"pr:bad#1",
		"pr:org/repo#1#2",
	} {
		if _, _, _, err := conn.Observe(target); err == nil {
			t.Fatalf("Observe(%q) succeeded, want error", target)
		}
	}

	// Non-2xx returns a clean error without leaking token.
	_, _, _, err = conn.Observe("issue:org/repo#999")
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected HTTP 401 error, got %v", err)
	}
	if strings.Contains(err.Error(), "ghp_test_secret_token") {
		t.Fatalf("observe error leaked token: %v", err)
	}

	// Oversized > 2 MiB response is rejected fail-closed.
	_, _, _, err = conn.Observe("issue:org/big#1")
	if !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("oversized response err = %v, want ErrResponseTooLarge", err)
	}
}

func TestGitHubSend_CommentStatusReceiptPreviewSummary(t *testing.T) {
	var mu sync.Mutex
	var requests []struct {
		path string
		auth string
		body map[string]any
	}
	sha40 := strings.Repeat("a", 40)
	sha64 := strings.Repeat("B", 64)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var parsed map[string]any
		_ = json.Unmarshal(raw, &parsed)
		mu.Lock()
		requests = append(requests, struct {
			path string
			auth string
			body map[string]any
		}{r.URL.Path, r.Header.Get("Authorization"), parsed})
		mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/comments"):
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id": 123456}`)
		case strings.HasSuffix(r.URL.Path, "/statuses/"+sha40) || strings.HasSuffix(r.URL.Path, "/statuses/"+sha64):
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id": 777}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	conn := NewGitHubConnector(GitHubConfig{
		APIBaseURL:   srv.URL,
		AllowedRepos: []string{"org/repo"},
		Token:        "ghp_send_secret_token",
		HTTPClient:   srv.Client(),
	})
	airlock, err := New(nil, t.TempDir())
	if err != nil {
		t.Fatalf("gate.New: %v", err)
	}
	airlock.RegisterConnector(conn)

	commentPayload, _ := json.Marshal(GitHubCommentPayload{Repo: "org/repo", Body: "LGTM"})
	commentDraft := Draft{
		ID:        "act-comment-1",
		BoxID:     "box-1",
		Connector: "github",
		Operation: "comment",
		Target:    "org/repo#42",
		Payload:   commentPayload,
	}
	rcpt, err := conn.Send(commentDraft)
	if err != nil {
		t.Fatalf("Send comment: %v", err)
	}
	if !strings.Contains(rcpt, "github:comment:org/repo#42:http=201") || !strings.Contains(rcpt, "id=123456") {
		t.Fatalf("unexpected comment receipt: %q", rcpt)
	}
	status, gotRcpt, err := conn.QueryReceipt("act-comment-1")
	if err != nil || status != "ACKED" || gotRcpt != rcpt {
		t.Fatalf("QueryReceipt = (%q, %q, %v), want ACKED %q", status, gotRcpt, err, rcpt)
	}
	if st, r, err := conn.QueryReceipt("missing"); err != nil || st != "UNKNOWN" || r != "" {
		t.Fatalf("QueryReceipt(missing) = (%q, %q, %v)", st, r, err)
	}

	statusPayload, _ := json.Marshal(GitHubStatusPayload{
		Repo:        "org/repo",
		State:       "success",
		Context:     "aionos/gate",
		Description: "clean",
		TargetURL:   "https://ci.example.com/run/1",
	})
	statusDraft := Draft{
		ID:        "act-status-1",
		BoxID:     "box-1",
		Connector: "github",
		Operation: "status",
		Target:    "org/repo@" + sha40,
		Payload:   statusPayload,
	}
	rcpt, err = conn.Send(statusDraft)
	if err != nil {
		t.Fatalf("Send status: %v", err)
	}
	if !strings.Contains(rcpt, "github:status:org/repo@"+sha40+":http=201") || !strings.Contains(rcpt, "id=777") {
		t.Fatalf("unexpected status receipt: %q", rcpt)
	}
	// 64-hex SHA target is also accepted.
	statusDraft.ID = "act-status-2"
	statusDraft.Target = "org/repo@" + sha64
	if _, err := conn.Send(statusDraft); err != nil {
		t.Fatalf("Send status sha64: %v", err)
	}

	mu.Lock()
	if len(requests) != 3 {
		t.Fatalf("expected 3 requests, got %d", len(requests))
	}
	if requests[0].path != "/repos/org/repo/issues/42/comments" || requests[0].auth != "Bearer ghp_send_secret_token" {
		t.Fatalf("unexpected comment request: %+v", requests[0])
	}
	if requests[0].body["body"] != "LGTM" {
		t.Fatalf("unexpected comment body: %+v", requests[0].body)
	}
	if requests[1].path != "/repos/org/repo/statuses/"+sha40 {
		t.Fatalf("unexpected status path: %s", requests[1].path)
	}
	if requests[1].body["state"] != "success" || requests[1].body["context"] != "aionos/gate" || requests[1].body["target_url"] != "https://ci.example.com/run/1" {
		t.Fatalf("unexpected status body: %+v", requests[1].body)
	}
	mu.Unlock()

	// Preview is human-readable and decision-injective.
	if prev := conn.Preview(commentDraft); !strings.Contains(prev, "GitHub comment on org/repo#42: LGTM") {
		t.Fatalf("unexpected comment preview: %q", prev)
	}
	if prev := conn.Preview(statusDraft); !strings.Contains(prev, "GitHub status on org/repo@"+shortHex(sha64)+": state=success context=aionos/gate") {
		t.Fatalf("unexpected status preview: %q", prev)
	}

	// Invalid Send inputs fail closed before issuing any HTTP request.
	mu.Lock()
	before := len(requests)
	mu.Unlock()
	badCases := []struct {
		name  string
		draft Draft
		isErr error
	}{
		{
			name: "invalid sha",
			draft: Draft{
				ID: "bad-1", Connector: "github", Operation: "status", Target: "org/repo@abc123",
				Payload: statusPayload,
			},
		},
		{
			name: "invalid state",
			draft: Draft{
				ID: "bad-2", Connector: "github", Operation: "status", Target: "org/repo@" + sha40,
				Payload: []byte(`{"state":"bogus"}`),
			},
		},
		{
			name: "invalid target_url",
			draft: Draft{
				ID: "bad-3", Connector: "github", Operation: "status", Target: "org/repo@" + sha40,
				Payload: []byte(`{"state":"success","target_url":"http://ci.example.com/run"}`),
			},
		},
		{
			name: "unknown operation",
			draft: Draft{
				ID: "bad-4", Connector: "github", Operation: "delete", Target: "org/repo#42",
				Payload: commentPayload,
			},
		},
		{
			name: "disallowed repo",
			draft: Draft{
				ID: "bad-5", Connector: "github", Operation: "comment", Target: "other/repo#42",
				Payload: commentPayload,
			},
		},
		{
			name: "empty body",
			draft: Draft{
				ID: "bad-6", Connector: "github", Operation: "comment", Target: "org/repo#42",
				Payload: []byte(`{"body":"   "}`),
			},
		},
		{
			name: "repo mismatch",
			draft: Draft{
				ID: "bad-7", Connector: "github", Operation: "comment", Target: "org/repo#42",
				Payload: []byte(`{"repo":"other/repo","body":"x"}`),
			},
			isErr: ErrTargetMismatch,
		},
		{
			name: "strict json unknown field",
			draft: Draft{
				ID: "bad-8", Connector: "github", Operation: "comment", Target: "org/repo#42",
				Payload: []byte(`{"body":"x","extra":true}`),
			},
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := conn.Send(tc.draft)
			if err == nil {
				t.Fatalf("Send(%s) succeeded, want error", tc.name)
			}
			if tc.isErr != nil && !errors.Is(err, tc.isErr) {
				t.Fatalf("Send(%s) err = %v, want %v", tc.name, err, tc.isErr)
			}
			if strings.Contains(err.Error(), "ghp_send_secret_token") {
				t.Fatalf("Send error leaked token: %v", err)
			}
		})
	}
	mu.Lock()
	after := len(requests)
	mu.Unlock()
	if after != before {
		t.Fatalf("invalid sends issued %d HTTP requests, want 0", after-before)
	}

	// ValidateDraftTarget rejects payload repo mismatch at staging time.
	_, err = airlock.StageDraft(Draft{
		BoxID:     "box-1",
		Connector: "github",
		Operation: "comment",
		Target:    "org/repo#42",
		Payload:   []byte(`{"repo":"other/repo","body":"hello"}`),
	})
	if !errors.Is(err, ErrTargetMismatch) {
		t.Fatalf("StageDraft mismatch err = %v, want ErrTargetMismatch", err)
	}
	_, err = airlock.StageDraft(Draft{
		BoxID:     "box-1",
		Connector: "github",
		Operation: "status",
		Target:    "org/repo@" + sha40,
		Payload:   []byte(`{"repo":"other/repo","state":"success"}`),
	})
	if !errors.Is(err, ErrTargetMismatch) {
		t.Fatalf("StageDraft status mismatch err = %v, want ErrTargetMismatch", err)
	}

	// Summary must be redacted and defensive-copied.
	sum := conn.Summary()
	if sum.Name != "github" || sum.APIBaseURL != srv.URL || !sum.HasCredentials || sum.DefaultTaint != TaintExternal {
		t.Fatalf("unexpected github summary: %+v", sum)
	}
	if len(sum.AllowedTargets) != 1 || sum.AllowedTargets[0] != "org/repo" {
		t.Fatalf("unexpected github allowed targets: %+v", sum.AllowedTargets)
	}
	sumJSON, _ := json.Marshal(sum)
	if strings.Contains(string(sumJSON), "ghp_send_secret_token") {
		t.Fatalf("github summary leaked token: %s", string(sumJSON))
	}
	sum.AllowedTargets[0] = "mutated/repo"
	if again := conn.Summary(); again.AllowedTargets[0] != "org/repo" {
		t.Fatal("mutating summary affected connector state")
	}
}

func TestValidateGitHubConfig(t *testing.T) {
	valid := GitHubConfig{
		APIBaseURL:   "https://api.github.com",
		AllowedRepos: []string{"org/repo"},
	}
	if err := ValidateGitHubConfig(valid); err != nil {
		t.Fatalf("valid github config rejected: %v", err)
	}
	if err := ValidateGitHubConfig(GitHubConfig{AllowedRepos: []string{"org/repo"}}); err != nil {
		t.Fatalf("default api_base_url config rejected: %v", err)
	}

	bad := []GitHubConfig{
		{APIBaseURL: "http://api.github.com", AllowedRepos: []string{"org/repo"}},
		{APIBaseURL: "https://user:pass@api.github.com", AllowedRepos: []string{"org/repo"}},
		{APIBaseURL: "https://api.github.com/v3?x=1", AllowedRepos: []string{"org/repo"}},
		{AllowedRepos: nil},
		{AllowedRepos: []string{""}},
		{AllowedRepos: []string{"bad"}},
		{AllowedRepos: []string{"org/repo/extra"}},
		{AllowedRepos: []string{"./repo"}},
		{AllowedRepos: []string{"org/.."}},
		{AllowedRepos: []string{"org/repo"}, DefaultTaint: -1},
		{AllowedRepos: []string{"org/repo"}, Timeout: -time.Second},
		{AllowedRepos: []string{"org/repo"}, TimeoutSeconds: -1},
		{AllowedRepos: []string{"org/repo"}, Token: "ghp_bad\r\nX: 1"},
	}
	for i, cfg := range bad {
		if err := ValidateGitHubConfig(cfg); err == nil {
			t.Fatalf("bad github config[%d] accepted: %+v", i, cfg)
		}
	}
}

func TestWebhookObserveSend_AndSecurity(t *testing.T) {
	type recorded struct {
		method  string
		path    string
		query   string
		headers http.Header
		body    []byte
	}
	var mu sync.Mutex
	var reqs []recorded
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		reqs = append(reqs, recorded{
			method:  r.Method,
			path:    r.URL.Path,
			query:   r.URL.RawQuery,
			headers: r.Header.Clone(),
			body:    body,
		})
		mu.Unlock()
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, "webhook-observed-body")
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer srv.Close()

	const hmacSecret = "hmac_secret_value_do_not_leak"
	const authToken = "Bearer auth_token_do_not_leak"

	conn := NewWebhookConnector(WebhookConfig{
		AllowedURLPrefixes: []string{srv.URL + "/v1"},
		AllowedMethods:     []string{"POST", "PUT"},
		Secret:             hmacSecret,
		AuthHeader:         "Authorization",
		AuthToken:          authToken,
		HTTPClient:         srv.Client(),
	})

	airlock, err := New(nil, t.TempDir())
	if err != nil {
		t.Fatalf("gate.New: %v", err)
	}
	airlock.RegisterConnector(conn)

	// Observe is strictly read-only GET, caps body, and elevates taint.
	obsTarget := srv.URL + "/v1/hook?token=query_secret_value"
	data, prov, err := airlock.ObserveThroughConnector("box-webhook", "webhook", obsTarget)
	if err != nil {
		t.Fatalf("ObserveThroughConnector: %v", err)
	}
	if string(data) != "webhook-observed-body" {
		t.Fatalf("unexpected observe data: %q", string(data))
	}
	sum := sha256.Sum256(data)
	if prov != hex.EncodeToString(sum[:]) {
		t.Fatalf("provenance mismatch: %q", prov)
	}
	if got := airlock.BoxTaint("box-webhook"); got != TaintExternal {
		t.Fatalf("box taint = %d, want TaintExternal (2)", got)
	}
	mu.Lock()
	if len(reqs) != 1 || reqs[0].method != http.MethodGet || reqs[0].path != "/v1/hook" {
		t.Fatalf("unexpected observe request: %+v", reqs)
	}
	if reqs[0].headers.Get("Authorization") != authToken {
		t.Fatalf("observe auth header = %q", reqs[0].headers.Get("Authorization"))
	}
	if reqs[0].headers.Get("User-Agent") != "aionos-gate" {
		t.Fatalf("observe user-agent = %q", reqs[0].headers.Get("User-Agent"))
	}
	mu.Unlock()

	// Send POST with HMAC signature, action ID, idempotency key, auth header, custom header.
	sendTarget := srv.URL + "/v1/hook?token=query_secret_value"
	bodyRaw := `{"event":"deploy"}`
	payload, _ := json.Marshal(WebhookPayload{
		URL:         sendTarget,
		ContentType: "application/json",
		Headers:     map[string]string{"X-Custom": "yes"},
		Body:        json.RawMessage(bodyRaw),
	})
	sendDraft := Draft{
		ID:             "act-webhook-1",
		IdempotencyKey: "idem-1",
		BoxID:          "box-webhook",
		Connector:      "webhook",
		Operation:      "send",
		Target:         sendTarget,
		Payload:        payload,
	}
	rcpt, err := conn.Send(sendDraft)
	if err != nil {
		t.Fatalf("Send webhook: %v", err)
	}
	redactedTarget := srv.URL + "/v1/hook"
	wantRcpt := "webhook:POST:" + redactedTarget + ":http=200"
	if rcpt != wantRcpt {
		t.Fatalf("receipt = %q, want %q", rcpt, wantRcpt)
	}
	if strings.Contains(rcpt, "query_secret_value") {
		t.Fatalf("receipt leaked query: %q", rcpt)
	}
	if st, r, err := conn.QueryReceipt("act-webhook-1"); err != nil || st != "ACKED" || r != wantRcpt {
		t.Fatalf("QueryReceipt = (%q, %q, %v)", st, r, err)
	}

	mac := hmac.New(sha256.New, []byte(hmacSecret))
	mac.Write([]byte(bodyRaw))
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))

	mu.Lock()
	if len(reqs) != 2 {
		t.Fatalf("expected 2 requests, got %d", len(reqs))
	}
	sent := reqs[1]
	mu.Unlock()
	if sent.method != http.MethodPost || sent.path != "/v1/hook" || string(sent.body) != bodyRaw {
		t.Fatalf("unexpected send request: %+v body=%q", sent, string(sent.body))
	}
	if sent.headers.Get("Content-Type") != "application/json" {
		t.Fatalf("content-type = %q", sent.headers.Get("Content-Type"))
	}
	if sent.headers.Get("X-AionOS-Action-ID") != "act-webhook-1" {
		t.Fatalf("action id = %q", sent.headers.Get("X-AionOS-Action-ID"))
	}
	if sent.headers.Get("X-AionOS-Idempotency-Key") != "idem-1" {
		t.Fatalf("idempotency key = %q", sent.headers.Get("X-AionOS-Idempotency-Key"))
	}
	if sent.headers.Get("X-AionOS-Signature-256") != wantSig {
		t.Fatalf("signature = %q, want %q", sent.headers.Get("X-AionOS-Signature-256"), wantSig)
	}
	if sent.headers.Get("Authorization") != authToken {
		t.Fatalf("auth header = %q", sent.headers.Get("Authorization"))
	}
	if sent.headers.Get("X-Custom") != "yes" {
		t.Fatalf("custom header missing: %v", sent.headers)
	}

	// PUT is allowed when configured.
	putDraft := sendDraft
	putDraft.ID = "act-webhook-2"
	putDraft.Operation = "PUT"
	if _, err := conn.Send(putDraft); err != nil {
		t.Fatalf("Send PUT: %v", err)
	}

	mu.Lock()
	before := len(reqs)
	mu.Unlock()

	// Forbidden methods and headers must fail closed without issuing requests.
	if _, err := conn.Send(Draft{
		ID: "bad-method", Connector: "webhook", Operation: "DELETE", Target: sendTarget, Payload: payload,
	}); !errors.Is(err, ErrWebhookMethodDenied) {
		t.Fatalf("DELETE err = %v, want ErrWebhookMethodDenied", err)
	}
	if _, err := conn.Send(Draft{
		ID: "bad-get", Connector: "webhook", Operation: "GET", Target: sendTarget, Payload: payload,
	}); !errors.Is(err, ErrWebhookMethodDenied) {
		t.Fatalf("GET send err = %v, want ErrWebhookMethodDenied", err)
	}
	// GET in AllowedMethods must still not permit Send GET.
	getAllowed := NewWebhookConnector(WebhookConfig{
		AllowedURLPrefixes: []string{srv.URL + "/v1"},
		AllowedMethods:     []string{"GET", "POST"},
		HTTPClient:         srv.Client(),
	})
	if _, err := getAllowed.Send(Draft{
		ID: "bad-get-2", Connector: "webhook", Operation: "GET", Target: sendTarget, Payload: payload,
	}); !errors.Is(err, ErrWebhookMethodDenied) {
		t.Fatalf("GET send with GET allowed err = %v, want ErrWebhookMethodDenied", err)
	}
	// PATCH not in allowed methods.
	if _, err := conn.Send(Draft{
		ID: "bad-patch", Connector: "webhook", Operation: "PATCH", Target: sendTarget, Payload: payload,
	}); !errors.Is(err, ErrWebhookMethodDenied) {
		t.Fatalf("PATCH err = %v, want ErrWebhookMethodDenied", err)
	}

	badPayloads := []struct {
		name    string
		payload WebhookPayload
		isErr   error
	}{
		{
			name:    "url mismatch",
			payload: WebhookPayload{URL: "https://evil.example.com/v1/hook", Body: json.RawMessage(`{"x":1}`)},
			isErr:   ErrTargetMismatch,
		},
		{
			name:    "empty body",
			payload: WebhookPayload{},
		},
		{
			name:    "control char content type",
			payload: WebhookPayload{ContentType: "text/plain\r\nX-Evil: 1", Body: json.RawMessage(`{"x":1}`)},
		},
		{
			name:    "forbidden authorization header",
			payload: WebhookPayload{Headers: map[string]string{"Authorization": "Bearer x"}, Body: json.RawMessage(`{"x":1}`)},
		},
		{
			name:    "forbidden host header",
			payload: WebhookPayload{Headers: map[string]string{"Host": "evil.example.com"}, Body: json.RawMessage(`{"x":1}`)},
		},
		{
			name:    "forbidden signature header",
			payload: WebhookPayload{Headers: map[string]string{"X-AionOS-Signature-256": "sha256=deadbeef"}, Body: json.RawMessage(`{"x":1}`)},
		},
		{
			name:    "forbidden action id header",
			payload: WebhookPayload{Headers: map[string]string{"X-AionOS-Action-ID": "spoof"}, Body: json.RawMessage(`{"x":1}`)},
		},
		{
			name:    "forbidden cookie header",
			payload: WebhookPayload{Headers: map[string]string{"Cookie": "a=b"}, Body: json.RawMessage(`{"x":1}`)},
		},
		{
			name:    "forbidden auth header override",
			payload: WebhookPayload{Headers: map[string]string{"authorization": "Bearer override"}, Body: json.RawMessage(`{"x":1}`)},
		},
		{
			name:    "crlf header value",
			payload: WebhookPayload{Headers: map[string]string{"X-Custom": "ok\r\nX-Inject: 1"}, Body: json.RawMessage(`{"x":1}`)},
		},
		{
			name:    "invalid header name",
			payload: WebhookPayload{Headers: map[string]string{"Bad Header": "x"}, Body: json.RawMessage(`{"x":1}`)},
		},
	}
	for _, tc := range badPayloads {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(tc.payload)
			if err != nil {
				t.Fatal(err)
			}
			_, err = conn.Send(Draft{
				ID: "bad-payload", Connector: "webhook", Operation: "POST", Target: sendTarget, Payload: raw,
			})
			if err == nil {
				t.Fatalf("Send(%s) succeeded, want error", tc.name)
			}
			if tc.isErr != nil && !errors.Is(err, tc.isErr) {
				t.Fatalf("Send(%s) err = %v, want %v", tc.name, err, tc.isErr)
			}
			if strings.Contains(err.Error(), hmacSecret) || strings.Contains(err.Error(), "auth_token_do_not_leak") {
				t.Fatalf("Send(%s) error leaked secret: %v", tc.name, err)
			}
		})
	}
	// Strict JSON rejects unknown payload fields.
	_, err = conn.Send(Draft{
		ID: "bad-strict", Connector: "webhook", Operation: "POST", Target: sendTarget,
		Payload: []byte(`{"body":{"x":1},"unknown":true}`),
	})
	if err == nil {
		t.Fatal("strict JSON unknown field accepted")
	}

	mu.Lock()
	after := len(reqs)
	mu.Unlock()
	if after != before {
		t.Fatalf("invalid sends issued %d HTTP requests, want 0", after-before)
	}

	// Preview redacts query string and reports payload body size.
	prev := conn.Preview(sendDraft)
	if prev != "Webhook POST "+redactedTarget+" (18 bytes)" {
		t.Fatalf("unexpected webhook preview: %q", prev)
	}
	if strings.Contains(prev, "query_secret_value") {
		t.Fatalf("preview leaked query: %q", prev)
	}

	// Summary is redacted and defensive-copied.
	wsum := conn.Summary()
	if wsum.Name != "webhook" || !wsum.HasCredentials || wsum.DefaultTaint != TaintExternal {
		t.Fatalf("unexpected webhook summary: %+v", wsum)
	}
	if len(wsum.AllowedMethods) != 2 || wsum.AllowedMethods[0] != "POST" || wsum.AllowedMethods[1] != "PUT" {
		t.Fatalf("unexpected allowed methods: %+v", wsum.AllowedMethods)
	}
	if len(wsum.AllowedTargets) != 1 || wsum.AllowedTargets[0] != srv.URL+"/v1" {
		t.Fatalf("unexpected allowed targets: %+v", wsum.AllowedTargets)
	}
	wsumJSON, _ := json.Marshal(wsum)
	for _, secret := range []string{hmacSecret, "auth_token_do_not_leak", "query_secret_value"} {
		if strings.Contains(string(wsumJSON), secret) {
			t.Fatalf("webhook summary leaked %q: %s", secret, string(wsumJSON))
		}
	}
	wsum.AllowedTargets[0] = "mutated"
	wsum.AllowedMethods[0] = "DELETE"
	again := conn.Summary()
	if again.AllowedTargets[0] != srv.URL+"/v1" || again.AllowedMethods[0] != "POST" {
		t.Fatal("mutating summary affected webhook connector state")
	}
}

func TestWebhookObserve_ErrorsRedactedAndOversized(t *testing.T) {
	var hits int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		switch r.URL.Path {
		case "/v1/fail":
			w.WriteHeader(http.StatusInternalServerError)
		case "/v1/big":
			w.WriteHeader(http.StatusOK)
			chunk := make([]byte, 1024)
			for written := 0; written <= maxConnectorResponseBytes; written += len(chunk) {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		default:
			_, _ = io.WriteString(w, "ok")
		}
	}))
	defer srv.Close()

	conn := NewWebhookConnector(WebhookConfig{
		AllowedURLPrefixes: []string{srv.URL + "/v1"},
		Secret:             "wh_secret_never_leak",
		AuthHeader:         "X-Api-Key",
		AuthToken:          "api_token_never_leak",
		HTTPClient:         srv.Client(),
	})
	_, _, _, err := conn.Observe(srv.URL + "/v1/fail?token=query_leak")
	if err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("expected HTTP 500 error, got %v", err)
	}
	for _, secret := range []string{"wh_secret_never_leak", "api_token_never_leak", "query_leak"} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("observe error leaked %q: %v", secret, err)
		}
	}
	_, _, _, err = conn.Observe(srv.URL + "/v1/big")
	if !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("oversized webhook observe err = %v, want ErrResponseTooLarge", err)
	}
	if atomic.LoadInt32(&hits) != 2 {
		t.Fatalf("expected 2 server hits, got %d", atomic.LoadInt32(&hits))
	}
}

func TestValidateWebhookConfig(t *testing.T) {
	valid := WebhookConfig{
		AllowedURLPrefixes: []string{"https://hooks.example.com/v1"},
	}
	if err := ValidateWebhookConfig(valid); err != nil {
		t.Fatalf("valid webhook config rejected: %v", err)
	}
	validAuth := WebhookConfig{
		AllowedURLPrefixes: []string{"https://hooks.example.com/v1"},
		AllowedMethods:     []string{"post", "Put"},
		AuthHeader:         "Authorization",
		AuthToken:          "Bearer token",
	}
	if err := ValidateWebhookConfig(validAuth); err != nil {
		t.Fatalf("valid webhook auth config rejected: %v", err)
	}

	bad := []WebhookConfig{
		{AllowedURLPrefixes: nil},
		{AllowedURLPrefixes: []string{""}},
		{AllowedURLPrefixes: []string{"http://hooks.example.com/v1"}},
		{AllowedURLPrefixes: []string{"https://user:pass@hooks.example.com/v1"}},
		{AllowedURLPrefixes: []string{"https://hooks.example.com/v1?x=1"}},
		{AllowedURLPrefixes: []string{"https://hooks.example.com/v1#frag"}},
		{AllowedURLPrefixes: []string{"https://hooks.example.com/v1/%2e%2e/v2"}},
		{AllowedURLPrefixes: []string{"https://hooks.example.com/v1"}, AllowedMethods: []string{"DELETE"}},
		{AllowedURLPrefixes: []string{"https://hooks.example.com/v1"}, AllowedMethods: []string{"POST", "post"}},
		{AllowedURLPrefixes: []string{"https://hooks.example.com/v1"}, AllowedMethods: []string{""}},
		{AllowedURLPrefixes: []string{"https://hooks.example.com/v1"}, AuthHeader: "Authorization"},
		{AllowedURLPrefixes: []string{"https://hooks.example.com/v1"}, AuthToken: "Bearer token"},
		{AllowedURLPrefixes: []string{"https://hooks.example.com/v1"}, AuthHeader: "Host", AuthToken: "x"},
		{AllowedURLPrefixes: []string{"https://hooks.example.com/v1"}, AuthHeader: "X-AionOS-Signature-256", AuthToken: "x"},
		{AllowedURLPrefixes: []string{"https://hooks.example.com/v1"}, AuthHeader: "Bad Header", AuthToken: "x"},
		{AllowedURLPrefixes: []string{"https://hooks.example.com/v1"}, AuthHeader: "Authorization", AuthToken: "bad\r\nvalue"},
		{AllowedURLPrefixes: []string{"https://hooks.example.com/v1"}, DefaultTaint: -1},
		{AllowedURLPrefixes: []string{"https://hooks.example.com/v1"}, Timeout: -time.Second},
		{AllowedURLPrefixes: []string{"https://hooks.example.com/v1"}, TimeoutSeconds: -1},
	}
	for i, cfg := range bad {
		if err := ValidateWebhookConfig(cfg); err == nil {
			t.Fatalf("bad webhook config[%d] accepted: %+v", i, cfg)
		}
	}
}

func TestValidateDraftTarget_Webhook(t *testing.T) {
	airlock, err := New(nil, t.TempDir())
	if err != nil {
		t.Fatalf("gate.New: %v", err)
	}
	target := "https://hooks.example.com/v1/hook"
	_, err = airlock.StageDraft(Draft{
		BoxID: "box-1", Connector: "webhook", Operation: "POST", Target: target,
		Payload: []byte(`{"url":"https://hooks.example.com/v1/other","body":{"x":1}}`),
	})
	if !errors.Is(err, ErrTargetMismatch) {
		t.Fatalf("webhook url mismatch err = %v, want ErrTargetMismatch", err)
	}
	_, err = airlock.StageDraft(Draft{
		BoxID: "box-1", Connector: "webhook", Operation: "POST", Target: "http://hooks.example.com/v1/hook",
		Payload: []byte(`{"body":{"x":1}}`),
	})
	if !errors.Is(err, ErrTargetMismatch) {
		t.Fatalf("insecure webhook target err = %v, want ErrTargetMismatch", err)
	}
	_, err = airlock.StageDraft(Draft{
		BoxID: "box-1", Connector: "webhook", Operation: "POST", Target: target,
		Payload: []byte(`{"url":"https://hooks.example.com/v1/hook","body":{"x":1}}`),
	})
	if err != nil {
		t.Fatalf("valid webhook draft rejected: %v", err)
	}
}
