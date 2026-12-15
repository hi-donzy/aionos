package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/core"
	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/proxy"
	"github.com/hi-donzy/aionos/internal/ring"
)

type gatedDriver struct {
	mu          sync.Mutex
	inner       box.Driver
	gateBranch  string
	execEntered chan string
	execRelease chan struct{}
}

func (d *gatedDriver) Kind() box.Kind { return box.KindContainer }

func (d *gatedDriver) Exec(ctx context.Context, spec box.Spec, command string, out io.Writer) error {
	d.mu.Lock()
	target := d.gateBranch
	entered := d.execEntered
	release := d.execRelease
	d.mu.Unlock()
	if target != "" && (target == "*" || target == spec.ID) {
		entered <- spec.ID
		<-release
	}
	return d.inner.Exec(ctx, spec, command, out)
}

func (d *gatedDriver) Freeze(ctx context.Context, boxID, snapDir string) error {
	return d.inner.Freeze(ctx, boxID, snapDir)
}

func (d *gatedDriver) Wake(ctx context.Context, boxID, snapDir string) error {
	return d.inner.Wake(ctx, boxID, snapDir)
}

func (d *gatedDriver) Destroy(ctx context.Context, boxID string) error {
	return d.inner.Destroy(ctx, boxID)
}

func TestV2BranchesLiveVisibilityAndLifecycle(t *testing.T) {
	tmp := t.TempDir()
	repoDir := filepath.Join(tmp, "repo")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "seed.txt"), []byte("seed\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	drv := &gatedDriver{
		inner:       &box.ContainerDriver{AllowHostFS: true},
		gateBranch:  "br-live-evolve",
		execEntered: make(chan string, 4),
		execRelease: make(chan struct{}),
	}

	sp, err := core.New(core.Config{
		BaseDir:         repoDir,
		WorkDir:         workDir,
		GateURL:         "http://127.0.0.1:18080",
		ContainerDriver: drv,
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatal(err)
	}

	mgr := NewManager("", "", filepath.Join(tmp, "dead-ends.json"))
	mgr.V2 = NewSpineHub(filepath.Join(tmp, "spines"), nil, "", "", proxy.PolicyFile{}, mgr.Approvals)
	mgr.V2.RegisterSpine(repoDir, sp)
	defer mgr.ShutdownAll(context.Background())

	srv := httptest.NewServer(NewHTTPHandler(mgr))
	defer srv.Close()

	dev, err := ring.Generate("ring-branches-api")
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.V2.EnrollRing(dev.Identity()); err != nil {
		t.Fatal(err)
	}

	type branchesResp struct {
		Revision string                `json:"revision"`
		Base     string                `json:"base"`
		GateURL  string                `json:"gate_url"`
		Branches []core.BranchProgress `json:"branches"`
	}

	fetchBranches := func() branchesResp {
		t.Helper()
		resp, err := http.Get(srv.URL + "/v2/branches?repoDir=" + url.QueryEscape(repoDir))
		if err != nil {
			t.Fatalf("GET /v2/branches: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			raw, _ := io.ReadAll(resp.Body)
			t.Fatalf("GET /v2/branches status = %d (%s), want 200", resp.StatusCode, string(raw))
		}
		var out branchesResp
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode /v2/branches: %v", err)
		}
		return out
	}

	// 1. Non-GET returns 405 Method Not Allowed.
	postResp, err := http.Post(srv.URL+"/v2/branches", "application/json", bytes.NewReader([]byte(`{}`)))
	if err != nil {
		t.Fatal(err)
	}
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /v2/branches status = %d, want 405", postResp.StatusCode)
	}

	// 2. Initial empty response includes revision, base, gate_url, and empty array [].
	rawResp, err := http.Get(srv.URL + "/v2/branches?repoDir=" + url.QueryEscape(repoDir))
	if err != nil {
		t.Fatal(err)
	}
	rawBody, _ := io.ReadAll(rawResp.Body)
	rawResp.Body.Close()
	if !bytes.Contains(rawBody, []byte(`"branches":[]`)) {
		t.Fatalf("expected non-null empty branches array in %s", string(rawBody))
	}
	initSnap := fetchBranches()
	if initSnap.Revision != "r0" || initSnap.Base == "" || initSnap.GateURL != "http://127.0.0.1:18080" {
		t.Fatalf("unexpected initial /v2/branches response: %+v", initSnap)
	}

	// GET /v2/architecture includes gate_url key.
	archResp, err := http.Get(srv.URL + "/v2/architecture")
	if err != nil {
		t.Fatal(err)
	}
	var archMap map[string]any
	if err := json.NewDecoder(archResp.Body).Decode(&archMap); err != nil {
		t.Fatal(err)
	}
	archResp.Body.Close()
	if _, exists := archMap["gate_url"]; !exists {
		t.Fatalf("GET /v2/architecture missing gate_url key: %+v", archMap)
	}

	// 3. In-flight POST /v2/evolve is observable concurrently in "running" phase via GET /v2/branches.
	evolvePayload, _ := json.Marshal(map[string]any{
		"repo_dir":  repoDir,
		"branch_id": "br-live-evolve",
		"command":   "printf 'hello\n' > hello.txt",
		"goal": ring.Goal{
			ID:           "goal-live",
			Objective:    "observe running branch",
			IssuedByRing: dev.RingID,
			Quota:        box.DefaultQuota(),
			Rules:        judge.RuleSuite{ID: "r-ok", Command: "true"},
		},
	})
	type evolveResult struct {
		status int
		proof  judge.Proof
		err    error
	}
	evolveDone := make(chan evolveResult, 1)
	go func() {
		resp, err := http.Post(srv.URL+"/v2/evolve", "application/json", bytes.NewReader(evolvePayload))
		if err != nil {
			evolveDone <- evolveResult{err: err}
			return
		}
		defer resp.Body.Close()
		var body struct {
			Proof judge.Proof `json:"proof"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&body)
		evolveDone <- evolveResult{status: resp.StatusCode, proof: body.Proof}
	}()

	if gotID := <-drv.execEntered; gotID != "br-live-evolve" {
		t.Fatalf("exec entered = %q, want br-live-evolve", gotID)
	}
	liveSnap := fetchBranches()
	var sawRunning bool
	for _, bp := range liveSnap.Branches {
		if bp.BranchID == "br-live-evolve" && bp.Phase == core.PhaseRunning {
			sawRunning = true
		}
	}
	if !sawRunning {
		t.Fatalf("expected br-live-evolve in running phase while in-flight, got %+v", liveSnap.Branches)
	}

	close(drv.execRelease)
	evRes := <-evolveDone
	if evRes.err != nil || evRes.status != http.StatusOK {
		t.Fatalf("POST /v2/evolve failed: status=%d err=%v", evRes.status, evRes.err)
	}

	afterEvolve := fetchBranches()
	var evBP core.BranchProgress
	for _, bp := range afterEvolve.Branches {
		if bp.BranchID == "br-live-evolve" {
			evBP = bp
		}
	}
	if evBP.Phase != core.PhaseVerified || evBP.FilesChanged != 1 {
		t.Fatalf("after evolve: %+v, want phase=verified files_changed=1", evBP)
	}

	// 4. Race with KeepAllSurvivors + FreezeWinner: observe running -> frozen + pruned.
	drv.mu.Lock()
	drv.gateBranch = "br-race-pass"
	drv.execRelease = make(chan struct{})
	drv.mu.Unlock()

	racePayload, _ := json.Marshal(map[string]any{
		"repo_dir": repoDir,
		"race": core.RaceRequest{
			Goal: ring.Goal{
				ID:           "goal-race-live",
				Objective:    "race branches",
				IssuedByRing: dev.RingID,
				Quota:        box.DefaultQuota(),
				Rules:        judge.RuleSuite{ID: "r-race", Command: "test -f ok.txt"},
			},
			Candidates: []core.RaceCandidate{
				{BranchID: "br-race-pass", ImageName: "dev-alpine", Command: "printf 'ok\n' > ok.txt"},
				{BranchID: "br-race-fail", ImageName: "dev-alpine", Command: "printf 'nope\n' > nope.txt"},
			},
			KeepAllSurvivors: true,
			FreezeWinner:     true,
		},
	})
	raceDone := make(chan int, 1)
	go func() {
		resp, err := http.Post(srv.URL+"/v2/race", "application/json", bytes.NewReader(racePayload))
		if err != nil {
			raceDone <- 0
			return
		}
		resp.Body.Close()
		raceDone <- resp.StatusCode
	}()

	if gotID := <-drv.execEntered; gotID != "br-race-pass" {
		t.Fatalf("race entered = %q, want br-race-pass", gotID)
	}
	raceLive := fetchBranches()
	sawRaceRunning := false
	for _, bp := range raceLive.Branches {
		if bp.BranchID == "br-race-pass" && bp.Phase == core.PhaseRunning {
			sawRaceRunning = true
		}
	}
	if !sawRaceRunning {
		t.Fatalf("expected br-race-pass in running phase during race, got %+v", raceLive.Branches)
	}
	drv.mu.Lock()
	close(drv.execRelease)
	drv.gateBranch = ""
	drv.mu.Unlock()

	if status := <-raceDone; status != http.StatusOK {
		t.Fatalf("POST /v2/race status = %d, want 200", status)
	}

	afterRace := fetchBranches()
	phaseByID := make(map[string]core.BranchProgress)
	for _, bp := range afterRace.Branches {
		phaseByID[bp.BranchID] = bp
	}
	if phaseByID["br-race-pass"].Phase != core.PhaseFrozen {
		t.Fatalf("br-race-pass phase = %q, want frozen", phaseByID["br-race-pass"].Phase)
	}
	if phaseByID["br-race-fail"].Phase != core.PhasePruned || phaseByID["br-race-fail"].ScarReason == "" {
		t.Fatalf("br-race-fail = %+v, want pruned with scar_reason", phaseByID["br-race-fail"])
	}

	// 5. Discard br-race-pass -> "discarded"; Collapse br-live-evolve -> "collapsed".
	discardBody, _ := json.Marshal(map[string]any{
		"repo_dir":  repoDir,
		"branch_id": "br-race-pass",
		"reason":    "not needed",
	})
	discResp, err := http.Post(srv.URL+"/v2/discard", "application/json", bytes.NewReader(discardBody))
	if err != nil {
		t.Fatal(err)
	}
	discResp.Body.Close()
	if discResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v2/discard = %d, want 200", discResp.StatusCode)
	}

	collapseBody, _ := json.Marshal(map[string]any{
		"repo_dir":  repoDir,
		"branch_id": "br-live-evolve",
		"seal":      dev.SignSeal(evRes.proof),
	})
	colResp, err := http.Post(srv.URL+"/v2/collapse", "application/json", bytes.NewReader(collapseBody))
	if err != nil {
		t.Fatal(err)
	}
	colResp.Body.Close()
	if colResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v2/collapse = %d, want 200", colResp.StatusCode)
	}

	finalSnap := fetchBranches()
	phaseByID = make(map[string]core.BranchProgress)
	for _, bp := range finalSnap.Branches {
		phaseByID[bp.BranchID] = bp
	}
	if phaseByID["br-race-pass"].Phase != core.PhaseDiscarded {
		t.Fatalf("br-race-pass phase = %q, want discarded", phaseByID["br-race-pass"].Phase)
	}
	if phaseByID["br-live-evolve"].Phase != core.PhaseCollapsed {
		t.Fatalf("br-live-evolve phase = %q, want collapsed", phaseByID["br-live-evolve"].Phase)
	}
}
