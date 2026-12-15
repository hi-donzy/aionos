package daemon

import (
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
	"github.com/hi-donzy/aionos/internal/gate"
	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/ring"
)

type captureSpecDriver struct {
	mu    sync.Mutex
	specs []box.Spec
}

func (d *captureSpecDriver) Kind() box.Kind { return box.KindContainer }

func (d *captureSpecDriver) Exec(_ context.Context, spec box.Spec, _ string, _ io.Writer) error {
	d.mu.Lock()
	d.specs = append(d.specs, spec)
	d.mu.Unlock()
	return nil
}

func (d *captureSpecDriver) Freeze(_ context.Context, _, _ string) error { return nil }
func (d *captureSpecDriver) Wake(_ context.Context, _, _ string) error   { return nil }
func (d *captureSpecDriver) Destroy(_ context.Context, _ string) error   { return nil }

func TestGateURLPropagatesManagerToSpineAndBoxSpec(t *testing.T) {
	tmp := t.TempDir()
	repoDir := filepath.Join(tmp, "repo")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}

	const wantGateURL = "http://127.0.0.1:42424"

	// 1. Manager -> SpineHub -> auto-created Spine receives GateURL and exposes it in /v2/branches and /v2/architecture.
	mgr := NewManager("", "", filepath.Join(tmp, "dead-ends.json"))
	mgr.GateURL = wantGateURL
	if err := mgr.InitV2(); err != nil {
		t.Fatal(err)
	}
	defer mgr.ShutdownAll(context.Background())

	spAuto, err := mgr.V2.spineFor(repoDir)
	if err != nil {
		t.Fatal(err)
	}
	if spAuto.GateURL != wantGateURL {
		t.Fatalf("auto-created Spine.GateURL = %q, want %q", spAuto.GateURL, wantGateURL)
	}

	srv := httptest.NewServer(NewHTTPHandler(mgr))
	defer srv.Close()

	respBranches, err := http.Get(srv.URL + "/v2/branches?repoDir=" + url.QueryEscape(repoDir))
	if err != nil {
		t.Fatal(err)
	}
	var branchesPayload struct {
		GateURL string `json:"gate_url"`
	}
	if err := json.NewDecoder(respBranches.Body).Decode(&branchesPayload); err != nil {
		t.Fatal(err)
	}
	respBranches.Body.Close()
	if branchesPayload.GateURL != wantGateURL {
		t.Fatalf("GET /v2/branches gate_url = %q, want %q", branchesPayload.GateURL, wantGateURL)
	}

	respArch, err := http.Get(srv.URL + "/v2/architecture")
	if err != nil {
		t.Fatal(err)
	}
	var archPayload struct {
		GateURL string `json:"gate_url"`
	}
	if err := json.NewDecoder(respArch.Body).Decode(&archPayload); err != nil {
		t.Fatal(err)
	}
	respArch.Body.Close()
	if archPayload.GateURL != wantGateURL {
		t.Fatalf("GET /v2/architecture gate_url = %q, want %q", archPayload.GateURL, wantGateURL)
	}

	// 2. Spine.GateURL reaches box.Spec.GateURL in both ForkBox and Handoff.
	drv := &captureSpecDriver{}
	sp, err := core.New(core.Config{
		BaseDir:         repoDir,
		WorkDir:         workDir,
		GateURL:         wantGateURL,
		ContainerDriver: drv,
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()

	dev, err := ring.Generate("ring-gate-url")
	if err != nil {
		t.Fatal(err)
	}
	sp.EnrollRing(dev.Identity())

	goal := ring.Goal{
		ID:           "goal-gate-url",
		Objective:    "verify gate url in box spec",
		IssuedByRing: dev.RingID,
		Quota:        box.DefaultQuota(),
		Rules:        judge.RuleSuite{ID: "r-ok", Command: "true"},
	}
	if err := sp.Bind(goal); err != nil {
		t.Fatal(err)
	}
	inst, err := sp.ForkBox(goal.ID, "br-fork-gate", "dev-alpine")
	if err != nil {
		t.Fatal(err)
	}
	if inst.Spec.GateURL != wantGateURL {
		t.Fatalf("ForkBox inst.Spec.GateURL = %q, want %q", inst.Spec.GateURL, wantGateURL)
	}
	if _, err := sp.StepBox(context.Background(), "br-fork-gate", "true", 10, 1); err != nil {
		t.Fatal(err)
	}

	_, hoInst, err := sp.Handoff(core.HandoffRequest{
		GoalID:      goal.ID,
		FromAgent:   "agent-a",
		ToAgent:     "agent-b",
		ToClearance: 2,
		NewBranchID: "br-handoff-gate",
		ImageName:   "dev-alpine",
	})
	if err != nil {
		t.Fatal(err)
	}
	if hoInst.Spec.GateURL != wantGateURL {
		t.Fatalf("Handoff inst.Spec.GateURL = %q, want %q", hoInst.Spec.GateURL, wantGateURL)
	}
	if _, err := sp.StepBox(context.Background(), "br-handoff-gate", "true", 10, 1); err != nil {
		t.Fatal(err)
	}

	drv.mu.Lock()
	defer drv.mu.Unlock()
	if len(drv.specs) != 2 {
		t.Fatalf("captured %d specs, want 2", len(drv.specs))
	}
	for i, spec := range drv.specs {
		if spec.GateURL != wantGateURL {
			t.Fatalf("driver Exec spec[%d].GateURL = %q, want %q", i, spec.GateURL, wantGateURL)
		}
	}

	// 3. SpineHub.MaxLiveTaint reflects live Gate Box taint across registered Spines.
	if got := mgr.V2.MaxLiveTaint(); got != gate.TaintPublic {
		t.Fatalf("initial SpineHub.MaxLiveTaint() = %d, want 0", got)
	}
	spAuto.Gate.RaiseTaint("box-tainted-1", gate.TaintConfidential)
	if got := mgr.V2.MaxLiveTaint(); got != gate.TaintConfidential {
		t.Fatalf("tainted SpineHub.MaxLiveTaint() = %d, want %d", got, gate.TaintConfidential)
	}
}
