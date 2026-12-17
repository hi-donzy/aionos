package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/proxy"
)

type mockProxyOutboxVMDriver struct {
	mu    sync.Mutex
	items []proxy.StagedOutboxItem
}

func (m *mockProxyOutboxVMDriver) Kind() box.Kind { return box.KindMicroVM }
func (m *mockProxyOutboxVMDriver) Exec(context.Context, box.Spec, string, io.Writer) error {
	return nil
}
func (m *mockProxyOutboxVMDriver) Freeze(context.Context, string, string) error  { return nil }
func (m *mockProxyOutboxVMDriver) Wake(context.Context, string, string) error    { return nil }
func (m *mockProxyOutboxVMDriver) Destroy(context.Context, string) error         { return nil }

func (m *mockProxyOutboxVMDriver) PendingProxyOutbox(boxID string) []proxy.StagedOutboxItem {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]proxy.StagedOutboxItem, 0, len(m.items))
	for _, it := range m.items {
		if boxID != "" && it.BoxID != boxID {
			continue
		}
		it.Driver = "microvm"
		out = append(out, it)
	}
	return out
}

func (m *mockProxyOutboxVMDriver) CancelProxyOutbox(actionID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, it := range m.items {
		if it.ID == actionID {
			m.items = append(m.items[:i], m.items[i+1:]...)
			return true
		}
	}
	return false
}

func TestUnifiedGateOutboxAndCancel_ContainerAndMicroVM(t *testing.T) {
	mgr := NewManager("", "", filepath.Join(t.TempDir(), "dead-ends.json"))
	if err := mgr.InitV2(); err != nil {
		t.Fatalf("InitV2: %v", err)
	}
	defer mgr.V2.CloseAll()

	gw := proxy.NewGateway([]string{"api.example.com"}, nil, nil)
	gw.SessionResolver = mgr.V2.ResolveProxySession
	gw.Broker = mgr.Approvals
	mgr.V2.SetGateGateway(gw)
	mgr.V2.SetGateEvents(gw.Events)
	mgr.V2.SetOnSessionRevoke(gw.Drop)

	repoA := filepath.Join(t.TempDir(), "repo-a")
	repoB := filepath.Join(t.TempDir(), "repo-b")
	spA, err := mgr.V2.spineFor(repoA)
	if err != nil {
		t.Fatalf("spineFor(repoA): %v", err)
	}
	if _, err := mgr.V2.spineFor(repoB); err != nil {
		t.Fatalf("spineFor(repoB): %v", err)
	}

	tokA, err := mgr.V2.IssueProxySession(repoA, "box-a")
	if err != nil {
		t.Fatalf("IssueProxySession(A): %v", err)
	}
	tokB, err := mgr.V2.IssueProxySession(repoB, "box-b")
	if err != nil {
		t.Fatalf("IssueProxySession(B): %v", err)
	}

	// Stage one container HTTP write on repoA and one on repoB via the loopback proxy gateway.
	gwSrv := httptest.NewServer(gw.HTTPHandler(""))
	defer gwSrv.Close()

	stageViaProxy := func(tok, path, body string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, gwSrv.URL+"/https/api.example.com"+path, strings.NewReader(body))
		req.Header.Set("Proxy-Authorization", "Bearer "+tok)
		req.Header.Set("Authorization", "Bearer top-secret-do-not-expose")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("proxy POST %s: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("proxy POST %s = %d, want 202", path, resp.StatusCode)
		}
	}

	stageViaProxy(tokA, "/repo-a-write", `{"secret":"repo-a-body"}`)
	time.Sleep(2 * time.Millisecond)
	stageViaProxy(tokB, "/repo-b-write", `{"secret":"repo-b-body"}`)

	// Attach a mock MicroVMDriver with one staged item older than container items to verify oldest-first merge.
	vmCreatedAt := time.Now().UTC().Add(-10 * time.Second)
	spA.VMDriver = &mockProxyOutboxVMDriver{
		items: []proxy.StagedOutboxItem{
			{
				ID:            "outbox-vm-1",
				BoxID:         "vm-box-a",
				SessionKey:    "vm-box-a",
				Method:        http.MethodPut,
				TargetHost:    "api.example.com",
				TargetPath:    "/vm-write",
				PayloadSHA256: "deadbeef",
				CreatedAt:     vmCreatedAt,
			},
		},
	}

	apiSrv := httptest.NewServer(NewHTTPHandlerWithAuth(mgr, "admin-tok"))
	defer apiSrv.Close()

	getOutbox := func(repoDir, boxID string) (string, []proxy.StagedOutboxItem) {
		t.Helper()
		q := url.Values{}
		q.Set("repoDir", repoDir)
		if boxID != "" {
			q.Set("box_id", boxID)
		}
		req, _ := http.NewRequest(http.MethodGet, apiSrv.URL+"/v2/gate/outbox?"+q.Encode(), nil)
		req.Header.Set("Authorization", "Bearer admin-tok")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /v2/gate/outbox = %d: %s", resp.StatusCode, string(raw))
		}
		var parsed struct {
			ProxyStaged []proxy.StagedOutboxItem `json:"proxy_staged"`
		}
		if err := json.Unmarshal(raw, &parsed); err != nil {
			t.Fatalf("decode outbox: %v (%s)", err, string(raw))
		}
		return string(raw), parsed.ProxyStaged
	}

	// Verify repoA sees ONLY repoA's container item + repoA's microvm item (no repoB leak, no secret leak).
	rawA, stagedA := getOutbox(repoA, "")
	if strings.Contains(rawA, "top-secret-do-not-expose") || strings.Contains(rawA, "repo-a-body") {
		t.Fatalf("GET /v2/gate/outbox leaked raw headers or body: %s", rawA)
	}
	if len(stagedA) != 2 {
		t.Fatalf("repoA proxy_staged len = %d, want 2: %+v", len(stagedA), stagedA)
	}
	if stagedA[0].Driver != "microvm" || stagedA[0].ID != "outbox-vm-1" {
		t.Fatalf("expected oldest item to be microvm outbox-vm-1, got %+v", stagedA[0])
	}
	if stagedA[1].Driver != "container" || stagedA[1].BoxID != "box-a" || stagedA[1].TargetPath != "/repo-a-write" {
		t.Fatalf("expected second item to be container box-a, got %+v", stagedA[1])
	}

	// Verify box_id filter.
	_, stagedABox := getOutbox(repoA, "vm-box-a")
	if len(stagedABox) != 1 || stagedABox[0].ID != "outbox-vm-1" {
		t.Fatalf("box_id filter = %+v, want only outbox-vm-1", stagedABox)
	}

	// Verify repoB sees ONLY repoB's container item.
	_, stagedB := getOutbox(repoB, "")
	if len(stagedB) != 1 || stagedB[0].BoxID != "box-b" || stagedB[0].Driver != "container" {
		t.Fatalf("repoB proxy_staged = %+v, want only box-b container item", stagedB)
	}

	postCancel := func(repoDir, actionID string) (int, string) {
		t.Helper()
		payload, _ := json.Marshal(map[string]string{"repo_dir": repoDir, "action_id": actionID})
		req, _ := http.NewRequest(http.MethodPost, apiSrv.URL+"/v2/gate/cancel", bytes.NewReader(payload))
		req.Header.Set("Authorization", "Bearer admin-tok")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode, string(raw)
	}

	// Cross-repo cancel MUST fail closed with 409 Conflict.
	if code, body := postCancel(repoA, stagedB[0].ID); code != http.StatusConflict {
		t.Fatalf("cross-repo cancel = %d (%s), want 409", code, body)
	}

	// Cancel repoA container staged item.
	if code, body := postCancel(repoA, stagedA[1].ID); code != http.StatusOK || !strings.Contains(body, `"source":"proxy_staged"`) {
		t.Fatalf("cancel repoA container = %d (%s), want 200 with source=proxy_staged", code, body)
	}

	// Cancel repoA microvm staged item.
	if code, body := postCancel(repoA, "outbox-vm-1"); code != http.StatusOK || !strings.Contains(body, `"source":"proxy_staged"`) {
		t.Fatalf("cancel repoA microvm = %d (%s), want 200 with source=proxy_staged", code, body)
	}

	// repoA proxy_staged is now non-null [].
	rawAAfter, stagedAAfter := getOutbox(repoA, "")
	if len(stagedAAfter) != 0 || !strings.Contains(rawAAfter, `"proxy_staged":[]`) {
		t.Fatalf("repoA after cancels = %s, want empty non-null proxy_staged", rawAAfter)
	}

	// repoB item remains untouched.
	_, stagedBAfter := getOutbox(repoB, "")
	if len(stagedBAfter) != 1 || stagedBAfter[0].ID != stagedB[0].ID {
		t.Fatalf("repoB after repoA cancels = %+v, want untouched item", stagedBAfter)
	}
}

func TestRevokeProxySession_CancelsApprovalHoldWithoutAffectingSiblingRepo(t *testing.T) {
	mgr := NewManager("", "", filepath.Join(t.TempDir(), "dead-ends.json"))
	if err := mgr.InitV2(); err != nil {
		t.Fatalf("InitV2: %v", err)
	}
	defer mgr.V2.CloseAll()

	repoA := filepath.Join(t.TempDir(), "repo-a")
	repoB := filepath.Join(t.TempDir(), "repo-b")
	if _, err := mgr.V2.spineFor(repoA); err != nil {
		t.Fatalf("spineFor(repoA): %v", err)
	}
	if _, err := mgr.V2.spineFor(repoB); err != nil {
		t.Fatalf("spineFor(repoB): %v", err)
	}

	tokA, err := mgr.V2.IssueProxySession(repoA, "branch-shared")
	if err != nil {
		t.Fatalf("IssueProxySession(A): %v", err)
	}
	tokB, err := mgr.V2.IssueProxySession(repoB, "branch-shared")
	if err != nil {
		t.Fatalf("IssueProxySession(B): %v", err)
	}

	errCh := make(chan error, 1)
	go func() {
		_, reqErr := mgr.Approvals.Request(context.Background(), "branch-shared", http.MethodGet, "unknown.example.org", "/p", "hold")
		errCh <- reqErr
	}()

	deadline := time.Now().Add(2 * time.Second)
	for len(mgr.Approvals.Pending()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if len(mgr.Approvals.Pending()) != 1 {
		t.Fatalf("expected 1 pending approval, got %d", len(mgr.Approvals.Pending()))
	}

	// Revoking repoA's session must NOT cancel the hold while repoB still has an active session with the same boxID.
	mgr.V2.RevokeProxySession(tokA)
	if len(mgr.Approvals.Pending()) != 1 {
		t.Fatalf("expected hold to remain pending while sibling repo shares boxID, got %d", len(mgr.Approvals.Pending()))
	}

	// Revoking repoB's session clears the last holder of branch-shared and immediately cancels the approval hold.
	mgr.V2.RevokeProxySession(tokB)
	select {
	case reqErr := <-errCh:
		if !errors.Is(reqErr, proxy.ErrApprovalDenied) {
			t.Fatalf("approval err = %v, want ErrApprovalDenied", reqErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("approval hold did not unblock after last session revoked")
	}
	if len(mgr.Approvals.Pending()) != 0 {
		t.Fatalf("expected 0 pending approvals, got %d", len(mgr.Approvals.Pending()))
	}
}
