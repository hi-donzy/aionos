package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"testing"
	"time"
)

func TestApprovalBroker_CancelSession(t *testing.T) {
	broker := NewApprovalBroker(5 * time.Second)

	type result struct {
		allow bool
		err   error
	}
	resA1 := make(chan result, 1)
	resA2 := make(chan result, 1)
	resB := make(chan result, 1)

	go func() {
		allow, err := broker.Request(context.Background(), "session-a", http.MethodGet, "a1.example.com", "/one", "not allowlisted")
		resA1 <- result{allow, err}
	}()
	go func() {
		allow, err := broker.Request(context.Background(), "session-a", http.MethodGet, "a2.example.com", "/two", "not allowlisted")
		resA2 <- result{allow, err}
	}()
	go func() {
		allow, err := broker.Request(context.Background(), "session-b", http.MethodGet, "b.example.com", "/three", "not allowlisted")
		resB <- result{allow, err}
	}()

	deadline := time.Now().Add(2 * time.Second)
	for len(broker.Pending()) < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := len(broker.Pending()); got != 3 {
		t.Fatalf("pending = %d, want 3", got)
	}

	if canceled := broker.CancelSession("missing-session"); canceled != 0 {
		t.Fatalf("CancelSession(missing) = %d, want 0", canceled)
	}
	if canceled := broker.CancelSession("session-a"); canceled != 2 {
		t.Fatalf("CancelSession(session-a) = %d, want 2", canceled)
	}

	for name, ch := range map[string]chan result{"a1": resA1, "a2": resA2} {
		select {
		case r := <-ch:
			if r.allow || !errors.Is(r.err, ErrApprovalDenied) {
				t.Fatalf("%s = (%v, %v), want (false, ErrApprovalDenied)", name, r.allow, r.err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s did not unblock after CancelSession", name)
		}
	}

	pending := broker.Pending()
	if len(pending) != 1 || pending[0].SessionID != "session-b" {
		t.Fatalf("remaining pending = %+v, want only session-b", pending)
	}
	if err := broker.Decide(pending[0].ID, true); err != nil {
		t.Fatalf("Decide(session-b): %v", err)
	}
	select {
	case r := <-resB:
		if !r.allow || r.err != nil {
			t.Fatalf("session-b = (%v, %v), want (true, nil)", r.allow, r.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("session-b did not unblock after Decide")
	}
}

func TestGateway_PendingOutboxAndCancelOutboxAction(t *testing.T) {
	gw := NewGateway([]string{"api.example.com"}, nil, nil)

	stageWrite := func(outboxKey, boxID, path, body string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, "https://api.example.com"+path, bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Sensitive-Header", "super-secret-value")
		resp, err := gw.forwardWithTaint(outboxKey, boxID, req, false, nil)
		if err != nil {
			t.Fatalf("forwardWithTaint(%s, %s): %v", outboxKey, boxID, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("status = %d, want 202", resp.StatusCode)
		}
	}

	stageWrite("sess-1", "box-a", "/first", `{"secret":"one"}`)
	time.Sleep(2 * time.Millisecond)
	stageWrite("sess-2", "box-b", "/second", `{"secret":"two"}`)
	time.Sleep(2 * time.Millisecond)
	stageWrite("sess-1", "box-c", "/third", `{"secret":"three"}`)

	all := gw.PendingOutbox(nil, "")
	if len(all) != 3 {
		t.Fatalf("PendingOutbox(nil, \"\") len = %d, want 3", len(all))
	}
	if all[0].TargetPath != "/first" || all[1].TargetPath != "/second" || all[2].TargetPath != "/third" {
		t.Fatalf("unexpected ordering: %+v", all)
	}
	wantSum := sha256.Sum256([]byte(`{"secret":"one"}`))
	if all[0].PayloadSHA256 != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("PayloadSHA256 = %q, want %q", all[0].PayloadSHA256, hex.EncodeToString(wantSum[:]))
	}
	if all[0].BoxID != "box-a" || all[0].SessionKey != "sess-1" {
		t.Fatalf("unexpected metadata on first item: %+v", all[0])
	}

	// Session scoping must isolate sess-1 from sess-2.
	scoped := gw.PendingOutbox(map[string]bool{"sess-1": true}, "")
	if len(scoped) != 2 {
		t.Fatalf("scoped len = %d, want 2", len(scoped))
	}
	for _, it := range scoped {
		if it.SessionKey != "sess-1" {
			t.Fatalf("leaked item from other session: %+v", it)
		}
	}

	// BoxID filter within session scope.
	byBox := gw.PendingOutbox(map[string]bool{"sess-1": true}, "box-c")
	if len(byBox) != 1 || byBox[0].TargetPath != "/third" {
		t.Fatalf("byBox = %+v, want only /third", byBox)
	}

	// Empty match must return non-nil empty slice.
	empty := gw.PendingOutbox(map[string]bool{"sess-unknown": true}, "")
	if empty == nil || len(empty) != 0 {
		t.Fatalf("empty = %#v, want non-nil empty slice", empty)
	}

	// CancelOutboxAction must enforce sessionKeys scope.
	sess1FirstID := scoped[0].ID
	if gw.CancelOutboxAction(map[string]bool{"sess-2": true}, sess1FirstID) {
		t.Fatalf("CancelOutboxAction should not cancel item outside sessionKeys")
	}
	if !gw.CancelOutboxAction(map[string]bool{"sess-1": true}, sess1FirstID) {
		t.Fatalf("CancelOutboxAction should cancel item within sessionKeys")
	}
	if gw.CancelOutboxAction(map[string]bool{"sess-1": true}, sess1FirstID) {
		t.Fatalf("CancelOutboxAction should return false when already canceled")
	}

	// Cancel remaining item in sess-2 and verify empty map entry cleanup.
	sess2ID := all[1].ID
	if !gw.CancelOutboxAction(map[string]bool{"sess-2": true}, sess2ID) {
		t.Fatalf("CancelOutboxAction(sess-2) failed")
	}
	gw.mu.Lock()
	_, sess2Exists := gw.staged["sess-2"]
	gw.mu.Unlock()
	if sess2Exists {
		t.Fatalf("expected empty staged map entry for sess-2 to be deleted")
	}
}

func TestApprovalBroker_RequestWithScopeAndPreCanceledCtx(t *testing.T) {
	broker := NewApprovalBroker(30 * time.Second)

	// Pre-canceled context must return immediately without inserting into pending.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	allowed, err := broker.RequestWithScope(canceledCtx, "scope-canceled", "branch-a", http.MethodGet, "example.org", "/pre", "test")
	if allowed || !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled RequestWithScope = (%v, %v), want (false, context.Canceled)", allowed, err)
	}
	if len(broker.Pending()) != 0 {
		t.Fatalf("expected 0 pending after pre-canceled RequestWithScope, got %d", len(broker.Pending()))
	}

	// Two holds sharing the same human-readable sessionID ("branch-a") with distinct scopeKeys.
	errA := make(chan error, 1)
	errB := make(chan error, 1)
	go func() {
		_, e := broker.RequestWithScope(context.Background(), "scope-a", "branch-a", http.MethodGet, "a.example.org", "/a", "hold-a")
		errA <- e
	}()
	go func() {
		_, e := broker.RequestWithScope(context.Background(), "scope-b", "branch-a", http.MethodGet, "b.example.org", "/b", "hold-b")
		errB <- e
	}()

	deadline := time.Now().Add(2 * time.Second)
	for len(broker.Pending()) < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	pending := broker.Pending()
	if len(pending) != 2 {
		t.Fatalf("expected 2 pending approvals, got %d", len(pending))
	}
	for _, p := range pending {
		if p.SessionID != "branch-a" {
			t.Fatalf("ApprovalRequest.SessionID = %q, want %q", p.SessionID, "branch-a")
		}
	}

	// CancelScope("scope-a") must cancel ONLY scope-a, leaving scope-b intact.
	if n := broker.CancelScope("scope-a"); n != 1 {
		t.Fatalf("CancelScope(scope-a) = %d, want 1", n)
	}
	select {
	case e := <-errA:
		if !errors.Is(e, ErrApprovalDenied) {
			t.Fatalf("scope-a err = %v, want ErrApprovalDenied", e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("scope-a did not unblock after CancelScope")
	}
	if got := broker.Pending(); len(got) != 1 || got[0].TargetHost != "b.example.org" {
		t.Fatalf("remaining pending after CancelScope(scope-a) = %+v, want only b.example.org", got)
	}

	// CancelScope("scope-b") clears the remaining hold.
	if n := broker.CancelScope("scope-b"); n != 1 {
		t.Fatalf("CancelScope(scope-b) = %d, want 1", n)
	}
	select {
	case e := <-errB:
		if !errors.Is(e, ErrApprovalDenied) {
			t.Fatalf("scope-b err = %v, want ErrApprovalDenied", e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("scope-b did not unblock after CancelScope")
	}
	if len(broker.Pending()) != 0 {
		t.Fatalf("expected 0 pending after both scopes canceled, got %d", len(broker.Pending()))
	}
}
