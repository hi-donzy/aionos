package daemon

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hi-donzy/aionos/internal/gate"
	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/ring"
)

func TestVerifyLiveBranchAfterStage(t *testing.T) {
	mgr := NewManager("", "", filepath.Join(t.TempDir(), "dead-ends.json"))
	if err := mgr.InitV2(); err != nil {
		t.Fatal(err)
	}
	defer mgr.V2.CloseAll()
	repo := t.TempDir()
	sp, dev := newTestDispatchSpine(t, repo, t.TempDir())
	conn := &dispatchStubConnector{name: "email"}
	sp.Gate.RegisterConnector(conn)
	mgr.V2.RegisterSpine(repo, sp)

	const agent, admin, branch = "agent", "admin", "b-verify-1"
	h, err := NewHTTPHandlerWithAuthConfig(mgr, AuthConfig{AgentToken: agent, AdminToken: admin})
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, token string, body any, want int, out any) {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(method, path, bytes.NewReader(raw))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s = %d, want %d: %s", method, path, w.Code, want, w.Body)
		}
		if out != nil {
			if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
				t.Fatal(err)
			}
		}
	}

	request("POST", "/v2/evolve", agent, map[string]any{
		"repo_dir": repo, "branch_id": branch, "command": "echo v2 > calc.txt",
		"goal": ring.Goal{ID: "g-verify", Objective: "update calc", IssuedByRing: dev.RingID,
			Rules: judge.RuleSuite{ID: "r-verify", Command: "grep -q v2 calc.txt"}},
	}, 200, nil)
	var draft gate.Draft
	request("POST", "/v2/gate/stage", agent, map[string]any{
		"repo_dir": repo, "box_id": branch, "connector": "email", "operation": "send",
		"target": "ops@example.com", "slot_key": "verify", "payload": map[string]string{"subject": "hello"},
	}, 202, &draft)

	var result struct {
		Status   string
		BranchID string `json:"branch_id"`
		Proof    judge.Proof
	}
	verify := func(id string, want int) {
		t.Helper()
		request("POST", "/v2/verify", agent, map[string]string{"repo_dir": repo, "branch_id": id}, want, &result)
	}
	verify(branch, 200)
	p := result.Proof
	if result.Status != "verified" || result.BranchID != branch || p.GoalDigest == "" || p.RuleSuiteDigest == "" || p.EvidenceDigest == "" {
		t.Fatalf("unexpected verification: %+v", result)
	}
	if previews := p.Brief.DraftPreviews; len(previews) != 1 || !strings.Contains(previews[0], "ops@example.com (slot=verify ") {
		t.Fatalf("unexpected previews: %v", previews)
	}
	verify("missing", 404)
	verify("", 400)
	request("GET", "/v2/verify", admin, nil, 405, nil)
	if conn.sends.Load() != 0 {
		t.Fatal("draft dispatched before collapse")
	}
	request("POST", "/v2/collapse", admin, map[string]any{
		"repo_dir": repo, "branch_id": branch, "tx_id": "tx-verify", "seal": dev.SignSeal(p),
	}, 200, nil)
	if d, ok := sp.Gate.GetDraft(draft.ID); !ok || d.Status != "ACKED" || conn.sends.Load() != 1 {
		t.Fatalf("draft %s status=%q sends=%d", draft.ID, d.Status, conn.sends.Load())
	}
}

func TestVerifyStaleBranchReturnsConflict(t *testing.T) {
	mgr := NewManager("", "", filepath.Join(t.TempDir(), "dead-ends.json"))
	if err := mgr.InitV2(); err != nil {
		t.Fatal(err)
	}
	defer mgr.V2.CloseAll()
	repo := t.TempDir()
	sp, dev := newTestDispatchSpine(t, repo, t.TempDir())
	mgr.V2.RegisterSpine(repo, sp)

	const agent, admin = "agent", "admin"
	h, err := NewHTTPHandlerWithAuthConfig(mgr, AuthConfig{AgentToken: agent, AdminToken: admin})
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, token string, body any, want int, out any) {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(method, path, bytes.NewReader(raw))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s = %d, want %d: %s", method, path, w.Code, want, w.Body)
		}
		if out != nil {
			if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
				t.Fatal(err)
			}
		}
	}

	g1 := ring.Goal{ID: "g-c1", Objective: "add f1", IssuedByRing: dev.RingID, Rules: judge.RuleSuite{ID: "r1", Command: "test -f f1.txt"}}
	g2 := ring.Goal{ID: "g-c2", Objective: "add f2", IssuedByRing: dev.RingID, Rules: judge.RuleSuite{ID: "r2", Command: "test -f f2.txt"}}
	if err := sp.Bind(g1); err != nil {
		t.Fatal(err)
	}
	if err := sp.Bind(g2); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.ForkBox(g1.ID, "b-stale-1", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.ForkBox(g2.ID, "b-stale-2", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.StepBox(t.Context(), "b-stale-1", "echo 1 > f1.txt", 10, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := sp.StepBox(t.Context(), "b-stale-2", "echo 2 > f2.txt", 10, 1); err != nil {
		t.Fatal(err)
	}
	p1, scar1, err := sp.VerifyBranch(t.Context(), "b-stale-1")
	if err != nil || scar1 != nil || p1 == nil {
		t.Fatalf("VerifyBranch(b-stale-1) failed: proof=%v scar=%v err=%v", p1, scar1, err)
	}
	request("POST", "/v2/collapse", admin, map[string]any{
		"repo_dir": repo, "branch_id": "b-stale-1", "tx_id": "tx-stale-1", "seal": dev.SignSeal(*p1),
	}, 200, nil)
	request("POST", "/v2/verify", agent, map[string]string{
		"repo_dir": repo, "branch_id": "b-stale-2",
	}, 409, nil)
}

func TestEvolveJSONRoundTrip_ProtectedAndPinnedRules(t *testing.T) {
	mgr := NewManager("", "", filepath.Join(t.TempDir(), "dead-ends.json"))
	if err := mgr.InitV2(); err != nil {
		t.Fatal(err)
	}
	defer mgr.V2.CloseAll()
	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "scripts", "verify.sh"), []byte("#!/bin/sh\ntest -f out.txt && echo OK\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	sp, dev := newTestDispatchSpine(t, repo, t.TempDir())
	mgr.V2.RegisterSpine(repo, sp)

	h, err := NewHTTPHandlerWithAuthConfig(mgr, AuthConfig{AgentToken: "agent", AdminToken: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	postEvolve := func(body any) (int, map[string]any) {
		t.Helper()
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest("POST", "/v2/evolve", bytes.NewReader(raw))
		r.Header.Set("Authorization", "Bearer agent")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode response (%d): %v raw=%s", w.Code, err, w.Body)
		}
		return w.Code, out
	}

	code, okResp := postEvolve(map[string]any{
		"repo_dir": repo, "branch_id": "b-pin-ok", "command": "echo hi > out.txt",
		"goal": map[string]any{
			"id": "g-pin-ok", "objective": "write out.txt", "issued_by_ring": dev.RingID,
			"rules": map[string]any{
				"id": "r-pin", "command": "./scripts/verify.sh",
				"protected_paths":   []string{"Makefile"},
				"pinned_base_paths": []string{"scripts/verify.sh"},
			},
		},
	})
	if code != 200 || okResp["status"] != "verified" {
		t.Fatalf("evolve ok = (%d, %+v)", code, okResp)
	}

	code, badResp := postEvolve(map[string]any{
		"repo_dir": repo, "branch_id": "b-pin-bad", "command": "echo evil > scripts/verify.sh",
		"goal": map[string]any{
			"id": "g-pin-bad", "objective": "tamper verifier", "issued_by_ring": dev.RingID,
			"rules": map[string]any{
				"id": "r-pin", "command": "./scripts/verify.sh",
				"protected_paths":   []string{"Makefile"},
				"pinned_base_paths": []string{"scripts/verify.sh"},
			},
		},
	})
	if code != 200 || badResp["status"] != "pruned" {
		t.Fatalf("evolve tamper = (%d, %+v), want pruned", code, badResp)
	}
}

func TestVerifyBranchHTTPStatusMapping(t *testing.T) {
	mgr := NewManager("", "", filepath.Join(t.TempDir(), "dead-ends.json"))
	if err := mgr.InitV2(); err != nil {
		t.Fatal(err)
	}
	defer mgr.V2.CloseAll()
	repo := t.TempDir()
	sp, dev := newTestDispatchSpine(t, repo, t.TempDir())
	mgr.V2.RegisterSpine(repo, sp)

	h, err := NewHTTPHandlerWithAuthConfig(mgr, AuthConfig{AgentToken: "agent", AdminToken: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	post := func(path string, body any) int {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("POST", path, bytes.NewReader(raw))
		r.Header.Set("Authorization", "Bearer agent")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}

	// 1. ErrInvalidPinnedRule -> 400 on /v2/evolve, /v2/verify, and /v2/handoff.
	gBadPin := ring.Goal{
		ID:           "g-bad-pin",
		Objective:    "invalid pinned path",
		IssuedByRing: dev.RingID,
		Rules: judge.RuleSuite{
			ID:              "r-bad-pin",
			ExplicitNA:      true,
			PinnedBasePaths: []string{"../escape"},
		},
	}
	if code := post("/v2/evolve", map[string]any{
		"repo_dir": repo, "branch_id": "b-bad-pin-e", "command": "true", "goal": gBadPin,
	}); code != 400 {
		t.Fatalf("/v2/evolve ErrInvalidPinnedRule status = %d, want 400", code)
	}
	if code := post("/v2/verify", map[string]any{
		"repo_dir": repo, "branch_id": "b-bad-pin-e",
	}); code != 400 {
		t.Fatalf("/v2/verify ErrInvalidPinnedRule status = %d, want 400", code)
	}
	if code := post("/v2/handoff", map[string]any{
		"repo_dir": repo, "goal_id": gBadPin.ID, "to_agent": "b", "to_clearance": 5,
		"new_branch_id": "b-bad-pin-h", "command": "true",
	}); code != 400 {
		t.Fatalf("/v2/handoff ErrInvalidPinnedRule status = %d, want 400", code)
	}

	// 2. ErrInconclusiveRule -> 422 on /v2/evolve, /v2/verify, and /v2/handoff.
	gInc := ring.Goal{
		ID:           "g-inc",
		Objective:    "missing command without ExplicitNA",
		IssuedByRing: dev.RingID,
		Rules:        judge.RuleSuite{ID: "r-inc"},
	}
	if code := post("/v2/evolve", map[string]any{
		"repo_dir": repo, "branch_id": "b-inc-e", "command": "true", "goal": gInc,
	}); code != 422 {
		t.Fatalf("/v2/evolve ErrInconclusiveRule status = %d, want 422", code)
	}
	if code := post("/v2/verify", map[string]any{
		"repo_dir": repo, "branch_id": "b-inc-e",
	}); code != 422 {
		t.Fatalf("/v2/verify ErrInconclusiveRule status = %d, want 422", code)
	}
	if code := post("/v2/handoff", map[string]any{
		"repo_dir": repo, "goal_id": gInc.ID, "to_agent": "b", "to_clearance": 5,
		"new_branch_id": "b-inc-h", "command": "true",
	}); code != 422 {
		t.Fatalf("/v2/handoff ErrInconclusiveRule status = %d, want 422", code)
	}

	// 3. ErrUnsafeDiffPath -> 422 on /v2/evolve, /v2/verify, and /v2/handoff.
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	gUnsafe := ring.Goal{
		ID:           "g-unsafe",
		Objective:    "create symlink",
		IssuedByRing: dev.RingID,
		Rules:        judge.RuleSuite{ID: "r-unsafe", ExplicitNA: true},
	}
	symCmd := "ln -s " + outside + " badlink"
	if code := post("/v2/evolve", map[string]any{
		"repo_dir": repo, "branch_id": "b-unsafe-e", "command": symCmd, "goal": gUnsafe,
	}); code != 422 {
		t.Fatalf("/v2/evolve ErrUnsafeDiffPath status = %d, want 422", code)
	}
	if code := post("/v2/verify", map[string]any{
		"repo_dir": repo, "branch_id": "b-unsafe-e",
	}); code != 422 {
		t.Fatalf("/v2/verify ErrUnsafeDiffPath status = %d, want 422", code)
	}
	if code := post("/v2/handoff", map[string]any{
		"repo_dir": repo, "goal_id": gUnsafe.ID, "to_agent": "b", "to_clearance": 5,
		"new_branch_id": "b-unsafe-h", "command": symCmd,
	}); code != 422 {
		t.Fatalf("/v2/handoff ErrUnsafeDiffPath status = %d, want 422", code)
	}
}
