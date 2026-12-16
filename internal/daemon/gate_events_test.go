package daemon

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/hi-donzy/aionos/internal/proxy"
)

func TestGateEventsEndpointDisabledAndQueryValidation(t *testing.T) {
	tmp := t.TempDir()
	mgr := NewManager("", "", filepath.Join(tmp, "dead-ends.json"))
	defer mgr.ShutdownAll(context.Background())

	const (
		adminTok = "admin-events-token-0123456789"
		agentTok = "agent-events-token-9876543210"
	)
	handler, err := NewHTTPHandlerWithAuthConfig(mgr, AuthConfig{
		AdminToken: adminTok,
		AgentToken: agentTok,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler)
	defer srv.Close()

	doGet := func(path, tok string) (int, []byte) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, raw
	}

	// 1. Auth enforcement: missing -> 401, AgentToken -> 403, AdminToken -> 200.
	if code, _ := doGet("/v2/gate/events", ""); code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /v2/gate/events = %d, want 401", code)
	}
	if code, _ := doGet("/v2/gate/events", agentTok); code != http.StatusForbidden {
		t.Fatalf("AgentToken GET /v2/gate/events = %d, want 403", code)
	}

	// 2. Proxy disabled returns exact 200 OK payload with non-null events: [].
	code, raw := doGet("/v2/gate/events", adminTok)
	if code != http.StatusOK {
		t.Fatalf("AdminToken GET /v2/gate/events (disabled) = %d (%s), want 200", code, string(raw))
	}
	if !strings.Contains(string(raw), `"events":[]`) {
		t.Fatalf("disabled /v2/gate/events must encode empty array [] (not null), got %s", string(raw))
	}
	var disabledResp struct {
		Events       []proxy.GateEvent `json:"events"`
		NextSeq      uint64            `json:"next_seq"`
		Dropped      uint64            `json:"dropped"`
		ProxyEnabled bool              `json:"proxy_enabled"`
	}
	if err := json.Unmarshal(raw, &disabledResp); err != nil {
		t.Fatal(err)
	}
	if disabledResp.ProxyEnabled || disabledResp.NextSeq != 0 || disabledResp.Dropped != 0 || len(disabledResp.Events) != 0 {
		t.Fatalf("unexpected disabled response: %+v", disabledResp)
	}

	// 3. Method enforcement: POST -> 405 Method Not Allowed for AdminToken.
	postReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v2/gate/events", nil)
	postReq.Header.Set("Authorization", "Bearer "+adminTok)
	postResp, err := http.DefaultClient.Do(postReq)
	if err != nil {
		t.Fatal(err)
	}
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("Admin POST /v2/gate/events = %d, want 405", postResp.StatusCode)
	}

	// 4. Invalid query parameters fail closed with 400 Bad Request.
	for _, badPath := range []string{
		"/v2/gate/events?limit=0",
		"/v2/gate/events?limit=-5",
		"/v2/gate/events?limit=abc",
		"/v2/gate/events?limit=",
		"/v2/gate/events?since_seq=-1",
		"/v2/gate/events?since_seq=xyz",
		"/v2/gate/events?since_seq=",
	} {
		if code, body := doGet(badPath, adminTok); code != http.StatusBadRequest {
			t.Fatalf("GET %s = %d (%s), want 400", badPath, code, string(body))
		}
	}
}

func TestGateEventsEndpointFilteringWrapAroundRedactionAndConcurrency(t *testing.T) {
	const (
		adminTok      = "admin-events-live-token-111"
		agentTok      = "agent-events-live-token-222"
		phantomSecret = "PHANTOM_EVENT_KEY"
		realSecret    = "sk-real-event-secret-4242"
		querySecret   = "secret_query_param_xyz"
	)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "OK")
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)

	gw := proxy.NewGateway(
		[]string{upURL.Hostname()},
		nil,
		[]proxy.SecretRule{{
			HeaderName:   "Authorization",
			Placeholder:  phantomSecret,
			RealValue:    realSecret,
			AllowedHosts: map[string]bool{upURL.Hostname(): true},
		}},
	)
	// Use a small ring capacity (5) to test wrap-around and limit capping deterministically.
	gw.Events = proxy.NewEventRing(5)

	tmp := t.TempDir()
	mgr := NewManager("", "", filepath.Join(tmp, "dead-ends.json"))
	mgr.GateEvents = gw.Events
	defer mgr.ShutdownAll(context.Background())

	handler, err := NewHTTPHandlerWithAuthConfig(mgr, AuthConfig{
		AdminToken: adminTok,
		AgentToken: agentTok,
	})
	if err != nil {
		t.Fatal(err)
	}
	apiSrv := httptest.NewServer(handler)
	defer apiSrv.Close()

	// Emit 8 events across box-a and box-b (ring cap=5 -> dropped=3, retained seq=4..8).
	for i := 1; i <= 8; i++ {
		boxID := "box-a"
		if i%2 == 0 {
			boxID = "box-b"
		}
		req, _ := http.NewRequest(http.MethodGet, upstream.URL+"/check?secret="+querySecret, nil)
		if i == 7 {
			req.Header.Set("Authorization", "Bearer "+phantomSecret)
		}
		resp, err := gw.Forward(boxID, req, false)
		if err != nil {
			t.Fatalf("Forward #%d failed: %v", i, err)
		}
		resp.Body.Close()
	}

	queryAPI := func(q string) (int, []byte) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, apiSrv.URL+"/v2/gate/events"+q, nil)
		req.Header.Set("Authorization", "Bearer "+adminTok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, raw
	}

	// Request with limit > ring capacity is capped cleanly to ring capacity (5).
	code, raw := queryAPI("?limit=999")
	if code != http.StatusOK {
		t.Fatalf("GET /v2/gate/events?limit=999 = %d (%s), want 200", code, string(raw))
	}
	if strings.Contains(string(raw), phantomSecret) || strings.Contains(string(raw), realSecret) || strings.Contains(string(raw), querySecret) {
		t.Fatalf("/v2/gate/events leaked secret or query string: %s", string(raw))
	}
	var respAll struct {
		Events       []proxy.GateEvent `json:"events"`
		NextSeq      uint64            `json:"next_seq"`
		Dropped      uint64            `json:"dropped"`
		ProxyEnabled bool              `json:"proxy_enabled"`
	}
	if err := json.Unmarshal(raw, &respAll); err != nil {
		t.Fatal(err)
	}
	if !respAll.ProxyEnabled || respAll.Dropped != 3 || respAll.NextSeq != 8 || len(respAll.Events) != 5 {
		t.Fatalf("unexpected wrap-around response: %+v", respAll)
	}
	if respAll.Events[0].Seq != 4 || respAll.Events[4].Seq != 8 {
		t.Fatalf("expected retained seqs 4..8, got %d..%d", respAll.Events[0].Seq, respAll.Events[4].Seq)
	}
	// Event seq=7 had phantom token swapped -> PHANTOM_INJECT.
	if respAll.Events[3].Seq != 7 || respAll.Events[3].Decision != proxy.DecisionPhantomInject {
		t.Fatalf("expected seq=7 PHANTOM_INJECT, got %+v", respAll.Events[3])
	}

	// Filter by box_id=box-a & since_seq=5 & limit=1 -> returns seq=7 only, next_seq=7.
	code, rawFiltered := queryAPI("?box_id=box-a&since_seq=5&limit=1")
	if code != http.StatusOK {
		t.Fatalf("filtered query = %d (%s), want 200", code, string(rawFiltered))
	}
	var respFiltered struct {
		Events       []proxy.GateEvent `json:"events"`
		NextSeq      uint64            `json:"next_seq"`
		Dropped      uint64            `json:"dropped"`
		ProxyEnabled bool              `json:"proxy_enabled"`
	}
	if err := json.Unmarshal(rawFiltered, &respFiltered); err != nil {
		t.Fatal(err)
	}
	if len(respFiltered.Events) != 1 || respFiltered.Events[0].Seq != 7 || respFiltered.Events[0].BoxID != "box-a" || respFiltered.NextSeq != 7 {
		t.Fatalf("unexpected filtered response: %+v", respFiltered)
	}

	// Filter matching no boxes returns non-null events: [].
	code, rawEmpty := queryAPI("?box_id=nonexistent")
	if code != http.StatusOK || !strings.Contains(string(rawEmpty), `"events":[]`) {
		t.Fatalf("empty filter = %d (%s), want 200 with events:[]", code, string(rawEmpty))
	}

	// Concurrent Gateway writes + HTTP /v2/gate/events reads pass under -race.
	var wg sync.WaitGroup
	for w := 0; w < 3; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				req, _ := http.NewRequest(http.MethodGet, upstream.URL+"/concurrent", nil)
				resp, err := gw.Forward("box-concurrent", req, false)
				if err != nil {
					t.Errorf("concurrent Forward failed: %v", err)
					return
				}
				resp.Body.Close()
			}
		}()
	}
	for r := 0; r < 3; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				c, _ := queryAPI("?limit=5")
				if c != http.StatusOK {
					t.Errorf("concurrent GET /v2/gate/events = %d, want 200", c)
					return
				}
			}
		}()
	}
	wg.Wait()
}
