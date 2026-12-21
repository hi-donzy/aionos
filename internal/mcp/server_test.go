package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/core"
	"github.com/hi-donzy/aionos/internal/daemon"
	"github.com/hi-donzy/aionos/internal/gate"
	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/proxy"
	"github.com/hi-donzy/aionos/internal/remote"
	"github.com/hi-donzy/aionos/internal/ring"
)

type mcpToolCallResp struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id"`
	Result  struct {
		IsError bool `json:"isError"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	} `json:"result"`
	Error *rpcError `json:"error"`
}

func runMCPBatch(t *testing.T, srv *Server, lines ...string) []string {
	t.Helper()
	input := strings.Join(lines, "\n") + "\n"
	var out bytes.Buffer
	if err := srv.ServeStdio(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatalf("ServeStdio error: %v", err)
	}
	trimmed := strings.TrimSpace(out.String())
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "\n")
}

func callMCPTool(t *testing.T, srv *Server, id int, name string, argsJSON string) (string, bool) {
	t.Helper()
	req := `{"jsonrpc":"2.0","id":` + strconvItoa(id) + `,"method":"tools/call","params":{"name":` + mustJSON(t, name) + `,"arguments":` + argsJSON + `}}`
	lines := runMCPBatch(t, srv, req)
	if len(lines) != 1 {
		t.Fatalf("tool %s: expected 1 response line, got %d: %v", name, len(lines), lines)
	}
	var resp mcpToolCallResp
	if err := json.Unmarshal([]byte(lines[0]), &resp); err != nil {
		t.Fatalf("tool %s: unmarshal response: %v (raw=%s)", name, err, lines[0])
	}
	if resp.Error != nil {
		t.Fatalf("tool %s: unexpected JSON-RPC protocol error: %+v", name, resp.Error)
	}
	if len(resp.Result.Content) != 1 {
		t.Fatalf("tool %s: expected 1 content block, got %d", name, len(resp.Result.Content))
	}
	return resp.Result.Content[0].Text, resp.Result.IsError
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return string(b)
}

func strconvItoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func setupTestSpineDaemon(t *testing.T) (string, *httptest.Server, *ring.Device) {
	t.Helper()
	tmp := t.TempDir()
	repoDir := filepath.Join(tmp, "repo")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "hello.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	sp, err := core.New(core.Config{
		BaseDir:         repoDir,
		WorkDir:         workDir,
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sp.Close() })

	mgr := daemon.NewManager("", "", filepath.Join(tmp, "dead-ends.json"))
	mgr.V2 = daemon.NewSpineHub(filepath.Join(tmp, "spines"), nil, "", "", proxy.PolicyFile{}, mgr.Approvals)
	mgr.V2.RegisterSpine(repoDir, sp)

	httpSrv := httptest.NewServer(daemon.NewHTTPHandler(mgr))
	t.Cleanup(httpSrv.Close)

	dev, err := ring.Generate("mcp-test-ring")
	if err != nil {
		t.Fatal(err)
	}
	idBody, _ := json.Marshal(dev.Identity())
	resp, err := http.Post(httpSrv.URL+"/v2/rings", "application/json", bytes.NewReader(idBody))
	if err != nil {
		t.Fatalf("enroll ring: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("enroll ring status = %d, want 201", resp.StatusCode)
	}

	return repoDir, httpSrv, dev
}

func TestMCPStdioInitializeListAndCall(t *testing.T) {
	repoDir, httpSrv, dev := setupTestSpineDaemon(t)
	srv := &Server{Client: remote.NewClient(httpSrv.URL)}

	// 1. Handshake: initialize (bole-mcp 0.1.4), notifications/initialized (ignored), tools/list (10 tools).
	lines := runMCPBatch(t, srv,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"bole_status","arguments":{}}}`,
	)
	if len(lines) != 3 {
		t.Fatalf("expected 3 JSON-RPC responses (notification ignored), got %d: %v", len(lines), lines)
	}

	var initResp struct {
		Result struct {
			ServerInfo struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"serverInfo"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &initResp); err != nil {
		t.Fatalf("unmarshal initialize response: %v", err)
	}
	if initResp.Result.ServerInfo.Name != "bole-mcp" || initResp.Result.ServerInfo.Version != "0.1.4" {
		t.Fatalf("unexpected serverInfo: %+v", initResp.Result.ServerInfo)
	}

	var listResp struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &listResp); err != nil {
		t.Fatalf("unmarshal tools/list response: %v", err)
	}
	if len(listResp.Result.Tools) != 10 {
		t.Fatalf("expected exactly 10 Spine MCP tools, got %d: %+v", len(listResp.Result.Tools), listResp.Result.Tools)
	}

	seen := make(map[string]bool, len(listResp.Result.Tools))
	for _, tool := range listResp.Result.Tools {
		seen[tool.Name] = true
		lower := strings.ToLower(tool.Name)
		if tool.Name == "sandbox_apply" || strings.HasPrefix(tool.Name, "sandbox_") ||
			strings.Contains(lower, "collapse") || strings.Contains(lower, "sign") ||
			strings.Contains(lower, "approve") || strings.Contains(lower, "cancel") ||
			strings.Contains(lower, "dispatch") || strings.Contains(lower, "enroll") {
			t.Fatalf("forbidden tool exposed in MCP tools/list: %s", tool.Name)
		}
	}
	expectedTools := []string{
		"bole_status", "bole_pending", "bole_log", "bole_evolve",
		"bole_race", "bole_handoff", "bole_compose", "bole_discard",
		"bole_gate_observe", "bole_gate_stage",
	}
	for _, want := range expectedTools {
		if !seen[want] {
			t.Fatalf("expected tool %q in tools/list, got %+v", want, listResp.Result.Tools)
		}
	}

	var statusResp mcpToolCallResp
	if err := json.Unmarshal([]byte(lines[2]), &statusResp); err != nil {
		t.Fatalf("unmarshal bole_status response: %v (raw=%s)", err, lines[2])
	}
	if statusResp.Result.IsError || len(statusResp.Result.Content) != 1 {
		t.Fatalf("unexpected bole_status tool result: %+v", statusResp)
	}
	if !strings.Contains(statusResp.Result.Content[0].Text, `"os":"AionOS"`) ||
		!strings.Contains(statusResp.Result.Content[0].Text, `"pairedRings":1`) {
		t.Fatalf("unexpected bole_status payload: %s", statusResp.Result.Content[0].Text)
	}

	// 2. bole_evolve creates a Judge-verified candidate visible in bole_pending while Base remains untouched.
	evText, evErr := callMCPTool(t, srv, 10, "bole_evolve", mustJSON(t, map[string]any{
		"repoDir":  repoDir,
		"branchID": "b-mcp-1",
		"command":  "printf 'v2\\n' > hello.txt",
		"ruleCmd":  "grep -q v2 hello.txt",
	}))
	if evErr {
		t.Fatalf("bole_evolve failed: %s", evText)
	}
	var evRes struct {
		Status   string       `json:"status"`
		BranchID string       `json:"branch_id"`
		Proof    *judge.Proof `json:"proof"`
	}
	if err := json.Unmarshal([]byte(evText), &evRes); err != nil {
		t.Fatalf("unmarshal bole_evolve payload: %v (raw=%s)", err, evText)
	}
	if evRes.Status != "verified" || evRes.BranchID != "b-mcp-1" || evRes.Proof == nil {
		t.Fatalf("unexpected bole_evolve result: %+v", evRes)
	}

	// Base on disk MUST remain unmodified before out-of-band Ring Seal.
	gotDisk, err := os.ReadFile(filepath.Join(repoDir, "hello.txt"))
	if err != nil || string(gotDisk) != "v1\n" {
		t.Fatalf("Base modified prematurely after bole_evolve: got %q (err=%v), want v1\\n", string(gotDisk), err)
	}

	// Verify candidate is visible in bole_pending.
	pendText, pendErr := callMCPTool(t, srv, 11, "bole_pending", mustJSON(t, map[string]any{
		"repoDir": repoDir,
	}))
	if pendErr {
		t.Fatalf("bole_pending failed: %s", pendText)
	}
	var pend1 struct {
		Revision   string                  `json:"revision"`
		Base       string                  `json:"base"`
		Candidates []core.CandidateSummary `json:"candidates"`
	}
	if err := json.Unmarshal([]byte(pendText), &pend1); err != nil {
		t.Fatalf("unmarshal bole_pending payload: %v", err)
	}
	if pend1.Revision != "r0" || len(pend1.Candidates) != 1 || pend1.Candidates[0].BranchID != "b-mcp-1" {
		t.Fatalf("unexpected bole_pending before collapse: %+v", pend1)
	}

	// 3. Sovereign boundary: calling bole_collapse or sandbox_apply over MCP fails closed and leaves Base unmodified.
	for i, forbidden := range []string{"bole_collapse", "sandbox_apply", "bole_gate_dispatch", "bole_gate_cancel"} {
		txt, isErr := callMCPTool(t, srv, 20+i, forbidden, mustJSON(t, map[string]any{
			"repoDir":  repoDir,
			"branchID": "b-mcp-1",
		}))
		if !isErr {
			t.Fatalf("expected isError=true calling %s over MCP, got success: %s", forbidden, txt)
		}
		if !strings.Contains(txt, "unknown tool") {
			t.Fatalf("expected unknown tool error for %s, got: %s", forbidden, txt)
		}
	}
	gotDisk, err = os.ReadFile(filepath.Join(repoDir, "hello.txt"))
	if err != nil || string(gotDisk) != "v1\n" {
		t.Fatalf("Base modified after rejected MCP collapse/apply attempts: got %q (err=%v)", string(gotDisk), err)
	}

	// 4. Out-of-band Ring Seal + POST /v2/collapse advances Base to r1, clears bole_pending, records COMMITTED in bole_log.
	seal := dev.SignSeal(pend1.Candidates[0].Proof)
	colBody, _ := json.Marshal(map[string]any{
		"repo_dir":  repoDir,
		"tx_id":     "tx-mcp-1",
		"branch_id": "b-mcp-1",
		"seal":      seal,
	})
	colResp, err := http.Post(httpSrv.URL+"/v2/collapse", "application/json", bytes.NewReader(colBody))
	if err != nil {
		t.Fatalf("POST /v2/collapse: %v", err)
	}
	colResp.Body.Close()
	if colResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v2/collapse status = %d, want 200", colResp.StatusCode)
	}

	gotDisk, err = os.ReadFile(filepath.Join(repoDir, "hello.txt"))
	if err != nil || string(gotDisk) != "v2\n" {
		t.Fatalf("Base not updated after out-of-band Ring collapse: got %q (err=%v), want v2\\n", string(gotDisk), err)
	}

	pendAfterText, pendAfterErr := callMCPTool(t, srv, 30, "bole_pending", mustJSON(t, map[string]any{
		"repoDir": repoDir,
	}))
	if pendAfterErr {
		t.Fatalf("bole_pending after collapse failed: %s", pendAfterText)
	}
	var pend2 struct {
		Revision   string                  `json:"revision"`
		Base       string                  `json:"base"`
		Candidates []core.CandidateSummary `json:"candidates"`
	}
	if err := json.Unmarshal([]byte(pendAfterText), &pend2); err != nil {
		t.Fatalf("unmarshal bole_pending after collapse: %v", err)
	}
	if pend2.Revision != "r1" || len(pend2.Candidates) != 0 || pend2.Base == pend1.Base {
		t.Fatalf("unexpected bole_pending after collapse: %+v", pend2)
	}

	logText, logErr := callMCPTool(t, srv, 31, "bole_log", mustJSON(t, map[string]any{
		"repoDir": repoDir,
	}))
	if logErr {
		t.Fatalf("bole_log failed: %s", logText)
	}
	if !strings.Contains(logText, "COMMITTED") {
		t.Fatalf("expected COMMITTED entry in bole_log, got: %s", logText)
	}

	// 5. bole_race + bole_compose (tri-state readSet fail-closed vs disjoint explicit readSets).
	raceText, raceErr := callMCPTool(t, srv, 40, "bole_race", mustJSON(t, map[string]any{
		"repoDir":          repoDir,
		"commands":         []string{"printf 'alpha\\n' > a.txt", "printf 'beta\\n' > b.txt"},
		"ruleCmd":          "grep -q v2 hello.txt",
		"keepAllSurvivors": true,
	}))
	if raceErr {
		t.Fatalf("bole_race failed: %s", raceText)
	}
	var raceRes core.RaceResult
	if err := json.Unmarshal([]byte(raceText), &raceRes); err != nil {
		t.Fatalf("unmarshal bole_race payload: %v (raw=%s)", err, raceText)
	}
	if len(raceRes.Survivors) != 2 {
		t.Fatalf("expected 2 survivors from bole_race, got %d (%+v)", len(raceRes.Survivors), raceRes)
	}
	b1 := raceRes.Survivors[0].BranchID
	b2 := raceRes.Survivors[1].BranchID

	// 5a. Missing readSet2 MUST fail closed (nil *[]string -> ErrUnknownFootprint).
	missingArgs := `{"repoDir":` + mustJSON(t, repoDir) + `,"branch1":` + mustJSON(t, b1) + `,"branch2":` + mustJSON(t, b2) + `,"readSet1":["a.txt"]}`
	missText, missErr := callMCPTool(t, srv, 41, "bole_compose", missingArgs)
	if !missErr {
		t.Fatalf("expected isError=true when readSet2 is omitted, got: %s", missText)
	}
	if !strings.Contains(strings.ToLower(missText), "footprint") {
		t.Fatalf("expected ErrUnknownFootprint error when readSet2 omitted, got: %s", missText)
	}

	// 5b. Explicit null readSet2 MUST also fail closed.
	nullArgs := `{"repoDir":` + mustJSON(t, repoDir) + `,"branch1":` + mustJSON(t, b1) + `,"branch2":` + mustJSON(t, b2) + `,"readSet1":["a.txt"],"readSet2":null}`
	nullText, nullErr := callMCPTool(t, srv, 42, "bole_compose", nullArgs)
	if !nullErr {
		t.Fatalf("expected isError=true when readSet2 is null, got: %s", nullText)
	}
	if !strings.Contains(strings.ToLower(nullText), "footprint") {
		t.Fatalf("expected ErrUnknownFootprint error when readSet2 is null, got: %s", nullText)
	}

	// 5c. Explicit empty []string{} vs explicit disjoint readSets both succeed and produce verified composite candidates.
	emptyArgs := `{"repoDir":` + mustJSON(t, repoDir) + `,"branch1":` + mustJSON(t, b1) + `,"branch2":` + mustJSON(t, b2) + `,"mergedBranchID":"compose-empty-rs","readSet1":[],"readSet2":[]}`
	emptyText, emptyErr := callMCPTool(t, srv, 43, "bole_compose", emptyArgs)
	if emptyErr {
		t.Fatalf("expected empty [] readSets to succeed as Known-empty, got error: %s", emptyText)
	}
	if !strings.Contains(emptyText, `"status":"verified"`) || !strings.Contains(emptyText, `"compose-empty-rs"`) {
		t.Fatalf("unexpected bole_compose response with empty readSets: %s", emptyText)
	}

	compText, compErr := callMCPTool(t, srv, 44, "bole_compose", mustJSON(t, map[string]any{
		"repoDir":        repoDir,
		"branch1":        b1,
		"branch2":        b2,
		"mergedBranchID": "compose-ab",
		"readSet1":       []string{"a.txt"},
		"readSet2":       []string{"b.txt"},
	}))
	if compErr {
		t.Fatalf("bole_compose with disjoint readSets failed: %s", compText)
	}
	var compRes struct {
		Status   string       `json:"status"`
		BranchID string       `json:"branch_id"`
		Proof    *judge.Proof `json:"proof"`
	}
	if err := json.Unmarshal([]byte(compText), &compRes); err != nil {
		t.Fatalf("unmarshal bole_compose payload: %v", err)
	}
	if compRes.Status != "verified" || compRes.BranchID != "compose-ab" || compRes.Proof == nil {
		t.Fatalf("unexpected bole_compose result: %+v", compRes)
	}
	if len(compRes.Proof.Brief.FilesChanged) != 2 {
		t.Fatalf("expected 2 merged files in composite proof, got %v", compRes.Proof.Brief.FilesChanged)
	}

	// 6. bole_handoff transfers goal ownership and verifies a new candidate branch.
	hoText, hoErr := callMCPTool(t, srv, 49, "bole_handoff", mustJSON(t, map[string]any{
		"repoDir":     repoDir,
		"goalID":      raceRes.GoalID,
		"fromAgent":   "agent-a",
		"toAgent":     "agent-b",
		"toClearance": 1,
		"newBranchID": "b-handoff-1",
		"command":     "printf 'handed\\n' > handoff.txt",
	}))
	if hoErr {
		t.Fatalf("bole_handoff failed: %s", hoText)
	}
	if !strings.Contains(hoText, `"status":"verified"`) || !strings.Contains(hoText, `"b-handoff-1"`) {
		t.Fatalf("unexpected bole_handoff response: %s", hoText)
	}

	// 7. bole_discard removes a pending candidate branch cleanly and records its Scar reason.
	discText, discErr := callMCPTool(t, srv, 50, "bole_discard", mustJSON(t, map[string]any{
		"repoDir":  repoDir,
		"branchID": "b-handoff-1",
		"reason":   "superseded by compose-ab",
	}))
	if discErr {
		t.Fatalf("bole_discard failed: %s", discText)
	}
	if !strings.Contains(discText, `"status":"discarded"`) {
		t.Fatalf("unexpected bole_discard response: %s", discText)
	}
	pendFinalText, pendFinalErr := callMCPTool(t, srv, 51, "bole_pending", mustJSON(t, map[string]any{
		"repoDir": repoDir,
	}))
	if pendFinalErr {
		t.Fatalf("bole_pending after discard failed: %s", pendFinalText)
	}
	if strings.Contains(pendFinalText, `"b-handoff-1"`) {
		t.Fatalf("discarded branch b-handoff-1 still present in bole_pending: %s", pendFinalText)
	}

	// 8. bole_race single-command replication defaults count to 2 when omitted.
	repText, repErr := callMCPTool(t, srv, 52, "bole_race", mustJSON(t, map[string]any{
		"repoDir": repoDir,
		"command": "printf 'rep\\n' > rep.txt",
		"ruleCmd": "grep -q rep rep.txt",
	}))
	if repErr {
		t.Fatalf("bole_race single-command replication failed: %s", repText)
	}
	var repRes core.RaceResult
	if err := json.Unmarshal([]byte(repText), &repRes); err != nil {
		t.Fatalf("unmarshal replicated bole_race payload: %v", err)
	}
	if len(repRes.Outcomes) != 2 || repRes.WinnerBranchID == "" {
		t.Fatalf("expected 2 replicated race outcomes with a winner, got %+v", repRes)
	}
}

func TestMCPRingAutoResolutionFailClosed(t *testing.T) {
	tmp := t.TempDir()
	repoDir := filepath.Join(tmp, "repo")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "hello.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	sp, err := core.New(core.Config{
		BaseDir:         repoDir,
		WorkDir:         workDir,
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()

	mgr := daemon.NewManager("", "", filepath.Join(tmp, "dead-ends.json"))
	mgr.V2 = daemon.NewSpineHub(filepath.Join(tmp, "spines"), nil, "", "", proxy.PolicyFile{}, mgr.Approvals)
	mgr.V2.RegisterSpine(repoDir, sp)

	httpSrv := httptest.NewServer(daemon.NewHTTPHandler(mgr))
	defer httpSrv.Close()

	srv := &Server{Client: remote.NewClient(httpSrv.URL)}

	// 0 enrolled Rings -> fail closed when ringID is omitted.
	txt, isErr := callMCPTool(t, srv, 1, "bole_evolve", mustJSON(t, map[string]any{
		"repoDir":    repoDir,
		"command":    "printf 'v2\\n' > hello.txt",
		"explicitNA": true,
	}))
	if !isErr || !strings.Contains(txt, "no Ring enrolled") {
		t.Fatalf("expected fail-closed error with 0 rings, got isErr=%v text=%s", isErr, txt)
	}

	// Enroll 2 Rings -> fail closed when ringID is omitted, succeed when ringID is explicit.
	var ringIDs []string
	for _, label := range []string{"ring-a", "ring-b"} {
		dev, err := ring.Generate(label)
		if err != nil {
			t.Fatal(err)
		}
		ringIDs = append(ringIDs, dev.RingID)
		raw, _ := json.Marshal(dev.Identity())
		resp, err := http.Post(httpSrv.URL+"/v2/rings", "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("enroll %s status = %d", label, resp.StatusCode)
		}
	}

	txt, isErr = callMCPTool(t, srv, 2, "bole_evolve", mustJSON(t, map[string]any{
		"repoDir":    repoDir,
		"command":    "printf 'v2\\n' > hello.txt",
		"explicitNA": true,
	}))
	if !isErr || !strings.Contains(txt, "multiple Rings enrolled") {
		t.Fatalf("expected fail-closed error with 2 rings, got isErr=%v text=%s", isErr, txt)
	}

	// Explicit ringID resolves cleanly even when 2 Rings are enrolled.
	txt, isErr = callMCPTool(t, srv, 3, "bole_evolve", mustJSON(t, map[string]any{
		"repoDir":    repoDir,
		"ringID":     ringIDs[0],
		"branchID":   "b-explicit-ring",
		"command":    "printf 'v2\\n' > hello.txt",
		"explicitNA": true,
	}))
	if isErr || !strings.Contains(txt, `"status":"verified"`) {
		t.Fatalf("expected verified proposal with explicit ringID, got isErr=%v text=%s", isErr, txt)
	}
}

func TestMCPComposeAutoWithTrackedReads(t *testing.T) {
	tmp := t.TempDir()
	repoDir := filepath.Join(tmp, "repo")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"a.txt":      "alpha\n",
		"b.txt":      "beta\n",
		"shared.txt": "orig\n",
	} {
		if err := os.WriteFile(filepath.Join(repoDir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	sp, err := core.New(core.Config{
		BaseDir:         repoDir,
		WorkDir:         workDir,
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true, TrackReads: true},
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()

	mgr := daemon.NewManager("", "", filepath.Join(tmp, "dead-ends.json"))
	mgr.V2 = daemon.NewSpineHub(filepath.Join(tmp, "spines"), nil, "", "", proxy.PolicyFile{}, mgr.Approvals)
	mgr.V2.RegisterSpine(repoDir, sp)

	httpSrv := httptest.NewServer(daemon.NewHTTPHandler(mgr))
	defer httpSrv.Close()

	dev, err := ring.Generate("mcp-auto-compose-ring")
	if err != nil {
		t.Fatal(err)
	}
	idBody, _ := json.Marshal(dev.Identity())
	resp, err := http.Post(httpSrv.URL+"/v2/rings", "application/json", bytes.NewReader(idBody))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("enroll status = %d", resp.StatusCode)
	}

	srv := &Server{Client: remote.NewClient(httpSrv.URL)}

	// Verify bole_compose schema requires only repoDir, branch1, branch2.
	lines := runMCPBatch(t, srv, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if len(lines) != 1 {
		t.Fatalf("expected 1 tools/list response, got %d", len(lines))
	}
	var listResp struct {
		Result struct {
			Tools []struct {
				Name        string `json:"name"`
				InputSchema struct {
					Required []string `json:"required"`
				} `json:"inputSchema"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &listResp); err != nil {
		t.Fatalf("unmarshal tools/list: %v", err)
	}
	var composeReq []string
	for _, tool := range listResp.Result.Tools {
		if tool.Name == "bole_compose" {
			composeReq = tool.InputSchema.Required
		}
	}
	wantReq := []string{"repoDir", "branch1", "branch2"}
	if !slices.Equal(composeReq, wantReq) {
		t.Fatalf("bole_compose required = %v, want %v", composeReq, wantReq)
	}

	if runtime.GOOS != "linux" {
		t.Skip("Linux inotify read-footprint tracking requires linux")
	}

	// Evolve two disjoint branches with TrackReads=true.
	for i, tc := range []struct{ id, cmd string }{
		{"b-auto-1", "cat a.txt > out1.txt"},
		{"b-auto-2", "cat b.txt > out2.txt"},
	} {
		txt, isErr := callMCPTool(t, srv, 10+i, "bole_evolve", mustJSON(t, map[string]any{
			"repoDir":    repoDir,
			"branchID":   tc.id,
			"command":    tc.cmd,
			"explicitNA": true,
		}))
		if isErr || !strings.Contains(txt, `"status":"verified"`) {
			t.Fatalf("bole_evolve %s failed: isErr=%v text=%s", tc.id, isErr, txt)
		}
	}

	// Verify bole_pending exposes read_set_known=true.
	pendText, pendErr := callMCPTool(t, srv, 15, "bole_pending", mustJSON(t, map[string]any{"repoDir": repoDir}))
	if pendErr {
		t.Fatalf("bole_pending failed: %s", pendText)
	}
	var pend struct {
		Candidates []core.CandidateSummary `json:"candidates"`
	}
	if err := json.Unmarshal([]byte(pendText), &pend); err != nil {
		t.Fatalf("unmarshal pending: %v", err)
	}
	if len(pend.Candidates) != 2 || !pend.Candidates[0].ReadSetKnown || !pend.Candidates[1].ReadSetKnown {
		t.Fatalf("expected read_set_known=true on both candidates, got %+v", pend.Candidates)
	}

	// bole_compose succeeds with readSet1 and readSet2 omitted!
	compText, compErr := callMCPTool(t, srv, 20, "bole_compose", mustJSON(t, map[string]any{
		"repoDir":        repoDir,
		"branch1":        "b-auto-1",
		"branch2":        "b-auto-2",
		"mergedBranchID": "compose-auto-12",
	}))
	if compErr {
		t.Fatalf("expected bole_compose with omitted readSets to succeed when tracked, got error: %s", compText)
	}
	var compRes struct {
		Status   string       `json:"status"`
		BranchID string       `json:"branch_id"`
		Proof    *judge.Proof `json:"proof"`
	}
	if err := json.Unmarshal([]byte(compText), &compRes); err != nil {
		t.Fatalf("unmarshal bole_compose: %v", err)
	}
	if compRes.Status != "verified" || compRes.BranchID != "compose-auto-12" || compRes.Proof == nil || len(compRes.Proof.Brief.FilesChanged) != 2 {
		t.Fatalf("unexpected bole_compose result: %+v", compRes)
	}

	// Conflicting write-read branches MUST fail closed with omitted readSets AND with explicit empty [].
	for i, tc := range []struct{ id, cmd string }{
		{"b-rd", "cat shared.txt > r.txt"},
		{"b-wr", "printf 'updated\\n' > shared.txt"},
	} {
		txt, isErr := callMCPTool(t, srv, 30+i, "bole_evolve", mustJSON(t, map[string]any{
			"repoDir":    repoDir,
			"branchID":   tc.id,
			"command":    tc.cmd,
			"explicitNA": true,
		}))
		if isErr || !strings.Contains(txt, `"status":"verified"`) {
			t.Fatalf("bole_evolve %s failed: isErr=%v text=%s", tc.id, isErr, txt)
		}
	}
	if txt, isErr := callMCPTool(t, srv, 32, "bole_compose", mustJSON(t, map[string]any{
		"repoDir": repoDir,
		"branch1": "b-rd",
		"branch2": "b-wr",
	})); !isErr {
		t.Fatalf("expected write-read conflict with omitted readSets, got success: %s", txt)
	}
	if txt, isErr := callMCPTool(t, srv, 33, "bole_compose", mustJSON(t, map[string]any{
		"repoDir":  repoDir,
		"branch1":  "b-rd",
		"branch2":  "b-wr",
		"readSet1": []string{},
		"readSet2": []string{},
	})); !isErr {
		t.Fatalf("expected write-read conflict even when caller passes empty readSets, got success: %s", txt)
	}
}

type stubGateConnector struct {
	name      string
	sendCalls int
}

func (s *stubGateConnector) Name() string { return s.name }

func (s *stubGateConnector) Observe(target string) ([]byte, string, int, error) {
	return []byte("observed:" + target), "sha256-stub-obs", 2, nil
}

func (s *stubGateConnector) Preview(d gate.Draft) string {
	return d.Operation + ":" + d.Target
}

func (s *stubGateConnector) Send(d gate.Draft) (string, error) {
	s.sendCalls++
	return "sent-stub", nil
}

func (s *stubGateConnector) QueryReceipt(actionID string) (string, string, error) {
	return "pending", "", nil
}

func TestMCPGateObserveAndStage(t *testing.T) {
	var (
		gotCalls  int
		gotMethod string
		gotPath   string
		gotBody   map[string]any
	)
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCalls++
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotBody = nil
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v2/gate/observe":
			_, _ = w.Write([]byte(`{"provenance_sha256":"abc123","taint_watermark":2,"data":"hello"}`))
		case "/v2/gate/stage":
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"action_id":"act-1","status":"staged"}`))
		default:
			http.Error(w, "unexpected path", http.StatusNotFound)
		}
	}))
	defer mockSrv.Close()

	srv := &Server{Client: remote.NewClient(mockSrv.URL)}

	// 1. Happy path: bole_gate_observe forwards exact snake_case keys and returns daemon JSON.
	obsText, obsErr := callMCPTool(t, srv, 1, "bole_gate_observe", mustJSON(t, map[string]any{
		"repoDir":   "/repos/demo",
		"boxID":     "box-1",
		"connector": "email",
		"target":    "inbox/42",
	}))
	if obsErr {
		t.Fatalf("bole_gate_observe failed: %s", obsText)
	}
	if gotCalls != 1 || gotMethod != http.MethodPost || gotPath != "/v2/gate/observe" {
		t.Fatalf("unexpected observe request: calls=%d method=%s path=%s", gotCalls, gotMethod, gotPath)
	}
	if gotBody["repo_dir"] != "/repos/demo" || gotBody["box_id"] != "box-1" ||
		gotBody["connector"] != "email" || gotBody["target"] != "inbox/42" || len(gotBody) != 4 {
		t.Fatalf("unexpected observe body: %#v", gotBody)
	}
	if !strings.Contains(obsText, `"provenance_sha256":"abc123"`) || !strings.Contains(obsText, `"taint_watermark":2`) {
		t.Fatalf("unexpected observe response: %s", obsText)
	}

	// 2. Happy path: bole_gate_stage forwards exact snake_case keys and returns daemon JSON.
	stgText, stgErr := callMCPTool(t, srv, 2, "bole_gate_stage", mustJSON(t, map[string]any{
		"repoDir":   "/repos/demo",
		"boxID":     "box-1",
		"connector": "email",
		"operation": "send",
		"target":    "ops@example.com",
		"slotKey":   "slot-1",
		"payload":   map[string]any{"subject": "hi", "body": "ok"},
	}))
	if stgErr {
		t.Fatalf("bole_gate_stage failed: %s", stgText)
	}
	if gotCalls != 2 || gotMethod != http.MethodPost || gotPath != "/v2/gate/stage" {
		t.Fatalf("unexpected stage request: calls=%d method=%s path=%s", gotCalls, gotMethod, gotPath)
	}
	if gotBody["repo_dir"] != "/repos/demo" || gotBody["box_id"] != "box-1" ||
		gotBody["connector"] != "email" || gotBody["operation"] != "send" ||
		gotBody["target"] != "ops@example.com" || gotBody["slot_key"] != "slot-1" || len(gotBody) != 7 {
		t.Fatalf("unexpected stage body: %#v", gotBody)
	}
	payloadMap, ok := gotBody["payload"].(map[string]any)
	if !ok || payloadMap["subject"] != "hi" || payloadMap["body"] != "ok" {
		t.Fatalf("unexpected stage payload: %#v", gotBody["payload"])
	}
	if !strings.Contains(stgText, `"action_id":"act-1"`) || !strings.Contains(stgText, `"status":"staged"`) {
		t.Fatalf("unexpected stage response: %s", stgText)
	}

	// 3. Validation failures must fail closed before contacting the daemon.
	prevCalls := gotCalls
	invalidObserveCases := []map[string]any{
		{"boxID": "box-1", "connector": "email", "target": "inbox/42"},
		{"repoDir": "/repos/demo", "boxID": "   ", "connector": "email", "target": "inbox/42"},
		{"repoDir": "/repos/demo", "boxID": "box-1", "connector": "", "target": "inbox/42"},
		{"repoDir": "/repos/demo", "boxID": "box-1", "connector": "email", "target": "\t"},
	}
	for i, tc := range invalidObserveCases {
		txt, isErr := callMCPTool(t, srv, 10+i, "bole_gate_observe", mustJSON(t, tc))
		if !isErr {
			t.Fatalf("observe case %d: expected isError=true, got: %s", i, txt)
		}
	}

	invalidStageCases := []string{
		mustJSON(t, map[string]any{"boxID": "b", "connector": "email", "operation": "send", "target": "t", "payload": map[string]any{"a": 1}}),
		mustJSON(t, map[string]any{"repoDir": "/r", "boxID": " ", "connector": "email", "operation": "send", "target": "t", "payload": map[string]any{"a": 1}}),
		mustJSON(t, map[string]any{"repoDir": "/r", "boxID": "b", "connector": "", "operation": "send", "target": "t", "payload": map[string]any{"a": 1}}),
		mustJSON(t, map[string]any{"repoDir": "/r", "boxID": "b", "connector": "email", "operation": "  ", "target": "t", "payload": map[string]any{"a": 1}}),
		mustJSON(t, map[string]any{"repoDir": "/r", "boxID": "b", "connector": "email", "operation": "send", "target": "", "payload": map[string]any{"a": 1}}),
		mustJSON(t, map[string]any{"repoDir": "/r", "boxID": "b", "connector": "email", "operation": "send", "target": "t"}),
		`{"repoDir":"/r","boxID":"b","connector":"email","operation":"send","target":"t","payload":null}`,
	}
	for i, argsJSON := range invalidStageCases {
		txt, isErr := callMCPTool(t, srv, 30+i, "bole_gate_stage", argsJSON)
		if !isErr {
			t.Fatalf("stage case %d: expected isError=true, got: %s", i, txt)
		}
	}
	if txt, isErr := srv.callTool(context.Background(), "bole_gate_stage", json.RawMessage(`{"repoDir":"/r","boxID":"b","connector":"email","operation":"send","target":"t","payload":invalid}`)); !isErr {
		t.Fatalf("stage invalid JSON payload: expected isError=true, got: %s", txt)
	}
	if gotCalls != prevCalls {
		t.Fatalf("validation failures must not invoke HTTP backend: got %d calls, want %d", gotCalls, prevCalls)
	}
}

func TestMCPGateSplitAgentTokenCompatibility(t *testing.T) {
	tmp := t.TempDir()
	repoDir := filepath.Join(tmp, "repo")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "hello.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	sp, err := core.New(core.Config{
		BaseDir:         repoDir,
		WorkDir:         workDir,
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()

	stub := &stubGateConnector{name: "stub-email"}
	sp.Gate.RegisterConnector(stub)

	mgr := daemon.NewManager("", "", filepath.Join(tmp, "dead-ends.json"))
	mgr.V2 = daemon.NewSpineHub(filepath.Join(tmp, "spines"), nil, "", "", proxy.PolicyFile{}, mgr.Approvals)
	mgr.V2.RegisterSpine(repoDir, sp)

	const (
		adminTok = "admin-tok-mcp-gate"
		agentTok = "agent-tok-mcp-gate"
	)
	handler, err := daemon.NewHTTPHandlerWithAuthConfig(mgr, daemon.AuthConfig{
		AdminToken: adminTok,
		AgentToken: agentTok,
	})
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := httptest.NewServer(handler)
	defer httpSrv.Close()

	client := remote.NewClient(httpSrv.URL)
	client.Token = agentTok
	srv := &Server{Client: client}

	obsText, obsErr := callMCPTool(t, srv, 1, "bole_gate_observe", mustJSON(t, map[string]any{
		"repoDir":   repoDir,
		"boxID":     "box-agent-1",
		"connector": "stub-email",
		"target":    "msg-99",
	}))
	if obsErr {
		t.Fatalf("bole_gate_observe with AgentToken failed: %s", obsText)
	}
	var obsRes struct {
		ProvenanceSHA256 string `json:"provenance_sha256"`
		TaintWatermark   int    `json:"taint_watermark"`
		Data             string `json:"data"`
	}
	if err := json.Unmarshal([]byte(obsText), &obsRes); err != nil {
		t.Fatalf("unmarshal observe response: %v (raw=%s)", err, obsText)
	}
	if obsRes.ProvenanceSHA256 != "sha256-stub-obs" || obsRes.TaintWatermark < 2 || obsRes.Data != "observed:msg-99" {
		t.Fatalf("unexpected observe result: %+v", obsRes)
	}

	stgText, stgErr := callMCPTool(t, srv, 2, "bole_gate_stage", mustJSON(t, map[string]any{
		"repoDir":   repoDir,
		"boxID":     "box-agent-1",
		"connector": "stub-email",
		"operation": "send",
		"target":    "team@example.com",
		"slotKey":   "slot-agent-1",
		"payload":   map[string]any{"body": "proposal"},
	}))
	if stgErr {
		t.Fatalf("bole_gate_stage with AgentToken failed: %s", stgText)
	}
	if !strings.Contains(stgText, `"connector":"stub-email"`) || !strings.Contains(stgText, `"target":"team@example.com"`) {
		t.Fatalf("unexpected stage response: %s", stgText)
	}
	if stub.sendCalls != 0 {
		t.Fatalf("proposal-only staging must not execute Point-A Send, got %d calls", stub.sendCalls)
	}

	// Admin-only Gate dispatch remains forbidden for AgentToken.
	req, err := http.NewRequest(http.MethodPost, httpSrv.URL+"/v2/gate/dispatch", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+agentTok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST /v2/gate/dispatch with AgentToken = %d, want 403", resp.StatusCode)
	}
}

func TestMCPEvolveAndRaceForwardRuleConstraints(t *testing.T) {
	var (
		capturedEvolve struct {
			Goal ring.Goal `json:"goal"`
		}
		capturedRace struct {
			Race core.RaceRequest `json:"race"`
		}
	)
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/rings":
			_ = json.NewEncoder(w).Encode([]ring.PublicIdentity{{RingID: "ring-test"}})
		case "/v2/evolve":
			if err := json.NewDecoder(r.Body).Decode(&capturedEvolve); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "verified"})
		case "/v2/race":
			if err := json.NewDecoder(r.Body).Decode(&capturedRace); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "verified"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer httpSrv.Close()

	srv := &Server{Client: remote.NewClient(httpSrv.URL)}

	// Verify tool schemas advertise the rule constraint fields.
	listLines := runMCPBatch(t, srv, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if len(listLines) != 1 {
		t.Fatalf("tools/list lines = %d, want 1", len(listLines))
	}
	for _, field := range []string{`"protectedPaths"`, `"pinnedBasePaths"`, `"allowedPrefixes"`} {
		if !strings.Contains(listLines[0], field) {
			t.Fatalf("tools/list missing %s", field)
		}
	}

	evText, evErr := callMCPTool(t, srv, 2, "bole_evolve", mustJSON(t, map[string]any{
		"repoDir":         "/repo",
		"command":         "echo hi > src/a.txt",
		"ruleCmd":         "./scripts/verify.sh",
		"protectedPaths":  []string{"Makefile", ".github/workflows/*"},
		"pinnedBasePaths": []string{"scripts/verify.sh"},
		"allowedPrefixes": []string{"src/"},
	}))
	if evErr {
		t.Fatalf("bole_evolve failed: %s", evText)
	}
	if !slices.Equal(capturedEvolve.Goal.Rules.ProtectedPaths, []string{"Makefile", ".github/workflows/*"}) ||
		!slices.Equal(capturedEvolve.Goal.Rules.PinnedBasePaths, []string{"scripts/verify.sh"}) ||
		!slices.Equal(capturedEvolve.Goal.Rules.AllowedPrefixes, []string{"src/"}) {
		t.Fatalf("bole_evolve did not forward rules cleanly: %+v", capturedEvolve.Goal.Rules)
	}

	raceText, raceErr := callMCPTool(t, srv, 3, "bole_race", mustJSON(t, map[string]any{
		"repoDir":         "/repo",
		"commands":        []string{"echo 1 > src/a.txt", "echo 2 > src/a.txt"},
		"ruleCmd":         "./scripts/verify.sh",
		"protectedPaths":  []string{"*_test.go"},
		"pinnedBasePaths": []string{"scripts/verify.sh"},
		"allowedPrefixes": []string{"src/"},
	}))
	if raceErr {
		t.Fatalf("bole_race failed: %s", raceText)
	}
	if !slices.Equal(capturedRace.Race.Goal.Rules.ProtectedPaths, []string{"*_test.go"}) ||
		!slices.Equal(capturedRace.Race.Goal.Rules.PinnedBasePaths, []string{"scripts/verify.sh"}) ||
		!slices.Equal(capturedRace.Race.Goal.Rules.AllowedPrefixes, []string{"src/"}) {
		t.Fatalf("bole_race did not forward rules cleanly: %+v", capturedRace.Race.Goal.Rules)
	}
}
