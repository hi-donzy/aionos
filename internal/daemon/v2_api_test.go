package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/core"
	"github.com/hi-donzy/aionos/internal/gate"
	"github.com/hi-donzy/aionos/internal/judge"
	aioslog "github.com/hi-donzy/aionos/internal/log"
	"github.com/hi-donzy/aionos/internal/proxy"
	"github.com/hi-donzy/aionos/internal/ring"
)

func TestV2PendingCandidatesLifecycle(t *testing.T) {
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

	mgr := NewManager("", "", filepath.Join(tmp, "dead-ends.json"))
	mgr.V2 = NewSpineHub(filepath.Join(tmp, "spines"), nil, "", "", proxy.PolicyFile{}, mgr.Approvals)
	mgr.V2.RegisterSpine(repoDir, sp)

	srv := httptest.NewServer(NewHTTPHandler(mgr))
	defer srv.Close()

	dev, err := ring.Generate("test-ring")
	if err != nil {
		t.Fatal(err)
	}
	doPost := func(path string, body any) *http.Response {
		t.Helper()
		raw, _ := json.Marshal(body)
		resp, err := http.Post(srv.URL+path, "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		return resp
	}

	resp := doPost("/v2/rings", dev.Identity())
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("enroll status = %d", resp.StatusCode)
	}

	// 1. Evolve branch -> verified candidate appears in GET /v2/pending.
	evResp := doPost("/v2/evolve", map[string]any{
		"repo_dir":  repoDir,
		"branch_id": "b-pending-1",
		"command":   "printf 'v2\n' > hello.txt",
		"goal": ring.Goal{
			ID:           "g-pending-1",
			Objective:    "update hello.txt",
			IssuedByRing: dev.RingID,
			Quota:        box.Quota{MaxSteps: 4, MaxTokens: 1000, MaxCostMicros: 1000, MaxWallTime: 30 * time.Second, MaxDiskBytes: 4 << 20},
			Rules:        judge.RuleSuite{ID: "r-hello", Command: "grep -q v2 hello.txt"},
		},
	})
	defer evResp.Body.Close()
	if evResp.StatusCode != http.StatusOK {
		t.Fatalf("evolve status = %d", evResp.StatusCode)
	}

	getPending := func() struct {
		Revision    string                  `json:"revision"`
		Base        string                  `json:"base"`
		Candidates  []core.CandidateSummary `json:"candidates"`
		Obligations []gate.Draft            `json:"obligations"`
	} {
		t.Helper()
		r, err := http.Get(srv.URL + "/v2/pending?repoDir=" + url.QueryEscape(repoDir))
		if err != nil {
			t.Fatalf("GET /v2/pending: %v", err)
		}
		defer r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("pending status = %d", r.StatusCode)
		}
		var out struct {
			Revision    string                  `json:"revision"`
			Base        string                  `json:"base"`
			Candidates  []core.CandidateSummary `json:"candidates"`
			Obligations []gate.Draft            `json:"obligations"`
		}
		if err := json.NewDecoder(r.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	p1 := getPending()
	if p1.Revision != "r0" || len(p1.Candidates) != 1 || p1.Candidates[0].BranchID != "b-pending-1" {
		t.Fatalf("unexpected pending before collapse: %+v", p1)
	}

	// 2. Sign proof from /v2/pending and collapse -> revision advances to r1 and candidates clear.
	seal := dev.SignSeal(p1.Candidates[0].Proof)
	colResp := doPost("/v2/collapse", map[string]any{
		"repo_dir":  repoDir,
		"tx_id":     "tx-pending-1",
		"branch_id": "b-pending-1",
		"seal":      seal,
	})
	colResp.Body.Close()
	if colResp.StatusCode != http.StatusOK {
		t.Fatalf("collapse status = %d", colResp.StatusCode)
	}

	p2 := getPending()
	if p2.Revision != "r1" || len(p2.Candidates) != 0 || p2.Base == p1.Base {
		t.Fatalf("unexpected pending after collapse: %+v", p2)
	}
}

func TestContainerRootFSResolution(t *testing.T) {
	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BOLE_CONTAINER_ROOTFS", tmp)
	hub := NewSpineHub(filepath.Join(tmp, "spines"), nil, "", "", proxy.PolicyFile{}, nil)
	if got := hub.containerRootFS(); got != tmp {
		t.Fatalf("containerRootFS() = %q, want %q", got, tmp)
	}
}

func TestHasMicroVMRequiresKVMDeviceAndHypervisorBinary(t *testing.T) {
	tmp := t.TempDir()
	kernelPath := filepath.Join(tmp, "vmlinux")
	rootfsPath := filepath.Join(tmp, "dev-rootfs.img")
	kvmPath := filepath.Join(tmp, "kvm")
	binDir := filepath.Join(tmp, "bin")

	if err := os.WriteFile(kernelPath, []byte("kernel"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rootfsPath, []byte("rootfs"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kvmPath, []byte{}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	const fakeVMM = "fake-cloud-hypervisor"
	if err := os.WriteFile(filepath.Join(binDir, fakeVMM), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)

	hub := NewSpineHub(filepath.Join(tmp, "spines"), nil, kernelPath, rootfsPath, proxy.PolicyFile{}, nil)

	// Missing /dev/kvm must return false even when kernel, rootfs, and hypervisor binary exist.
	hub.kvmPath = filepath.Join(tmp, "missing-kvm")
	hub.vmmBin = fakeVMM
	if hub.hasMicroVM() {
		t.Fatal("hasMicroVM() = true with missing kvm device, want false")
	}

	// Missing hypervisor binary on PATH must return false even when kernel, rootfs, and kvm exist.
	hub.kvmPath = kvmPath
	hub.vmmBin = "missing-cloud-hypervisor"
	if hub.hasMicroVM() {
		t.Fatal("hasMicroVM() = true with missing hypervisor binary, want false")
	}

	// Missing kernel or rootfs must return false even when kvm and hypervisor binary exist.
	hub.vmmBin = fakeVMM
	hub.kernelPath = filepath.Join(tmp, "missing-vmlinux")
	if hub.hasMicroVM() {
		t.Fatal("hasMicroVM() = true with missing kernel, want false")
	}
	hub.kernelPath = kernelPath
	hub.rootfsPath = filepath.Join(tmp, "missing-rootfs.img")
	if hub.hasMicroVM() {
		t.Fatal("hasMicroVM() = true with missing rootfs, want false")
	}

	// All four present -> true.
	hub.rootfsPath = rootfsPath
	if !hub.hasMicroVM() {
		t.Fatal("hasMicroVM() = false with kernel, rootfs, kvm, and hypervisor binary present, want true")
	}
}

func TestManagerShutdownAllClosesSpineLedgers(t *testing.T) {
	tmp := t.TempDir()
	repoDir := filepath.Join(tmp, "repo")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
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
	mgr := NewManager("", "", filepath.Join(tmp, "dead-ends.json"))
	mgr.V2 = NewSpineHub(filepath.Join(tmp, "spines"), nil, "", "", proxy.PolicyFile{}, mgr.Approvals)
	mgr.V2.RegisterSpine(repoDir, sp)

	mgr.ShutdownAll(context.Background())

	// Reopening the exact same WorkDir must succeed cleanly once ShutdownAll releases the ledger flock.
	sp2, err := core.New(core.Config{
		BaseDir:         repoDir,
		WorkDir:         workDir,
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatalf("reopen after ShutdownAll failed (ledger lock leaked?): %v", err)
	}
	_ = sp2.Close()
}

func TestApprovalsApproveAndDenyRoutes(t *testing.T) {
	tmp := t.TempDir()
	mgr := NewManager("", "", filepath.Join(tmp, "dead-ends.json"))
	srv := httptest.NewServer(NewHTTPHandler(mgr))
	defer srv.Close()

	runCase := func(action string, wantAllowed bool) {
		t.Helper()
		resCh := make(chan bool, 1)
		errCh := make(chan error, 1)
		go func() {
			allowed, err := mgr.Approvals.Request(context.Background(), "box-1", "GET", "example.com", "/data", "test")
			if err != nil {
				errCh <- err
				return
			}
			resCh <- allowed
		}()

		var aprID string
		for range 50 {
			resp, err := http.Get(srv.URL + "/approvals")
			if err != nil {
				t.Fatal(err)
			}
			var pending []proxy.ApprovalRequest
			_ = json.NewDecoder(resp.Body).Decode(&pending)
			resp.Body.Close()
			if len(pending) == 1 {
				aprID = pending[0].ID
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if aprID == "" {
			t.Fatalf("expected pending approval for action %s", action)
		}
		resp, err := http.Post(srv.URL+"/approvals/"+aprID+"/"+action, "application/json", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST /approvals/%s/%s status = %d", aprID, action, resp.StatusCode)
		}
		select {
		case err := <-errCh:
			if wantAllowed || err == nil {
				t.Fatalf("unexpected err for %s: %v", action, err)
			}
		case got := <-resCh:
			if got != wantAllowed {
				t.Fatalf("action %s allowed = %v, want %v", action, got, wantAllowed)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timeout waiting for approval result on %s", action)
		}
	}

	runCase("approve", true)
	runCase("deny", false)
}

func TestSpineHubCloseAllRacesWithConcurrentRequests(t *testing.T) {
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

	mgr := NewManager("", "", filepath.Join(tmp, "dead-ends.json"))
	mgr.V2 = NewSpineHub(filepath.Join(tmp, "spines"), nil, "", "", proxy.PolicyFile{}, mgr.Approvals)
	mgr.V2.RegisterSpine(repoDir, sp)

	srv := httptest.NewServer(NewHTTPHandler(mgr))
	defer srv.Close()

	// Seed scheduler before concurrent race.
	resp, err := http.Get(srv.URL + "/v2/schedules?repoDir=" + url.QueryEscape(repoDir))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("initial /v2/schedules status = %d, want 200", resp.StatusCode)
	}

	stopWorkers := make(chan struct{})
	var wg sync.WaitGroup
	for _, endpoint := range []string{
		"/v2/schedules?repoDir=" + url.QueryEscape(repoDir),
		"/v2/pending?repoDir=" + url.QueryEscape(repoDir),
		"/v2/schedules?repoDir=" + url.QueryEscape(repoDir),
		"/v2/pending?repoDir=" + url.QueryEscape(repoDir),
	} {
		ep := endpoint
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stopWorkers:
					return
				default:
				}
				r, err := http.Get(srv.URL + ep)
				if err != nil {
					continue
				}
				r.Body.Close()
				if r.StatusCode != http.StatusOK && r.StatusCode != http.StatusServiceUnavailable {
					t.Errorf("GET %s unexpected status %d", ep, r.StatusCode)
				}
			}
		}()
	}

	time.Sleep(25 * time.Millisecond)
	mgr.ShutdownAll(context.Background())
	time.Sleep(25 * time.Millisecond)
	close(stopWorkers)
	wg.Wait()

	// After ShutdownAll, all hub endpoints must fail closed with 503 Service Unavailable.
	for _, ep := range []string{
		"/v2/pending?repoDir=" + url.QueryEscape(repoDir),
		"/v2/schedules?repoDir=" + url.QueryEscape(repoDir),
		"/v2/architecture",
	} {
		r, err := http.Get(srv.URL + ep)
		if err != nil {
			t.Fatalf("GET %s after close: %v", ep, err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("GET %s after close status = %d, want 503", ep, r.StatusCode)
		}
	}

	// Verify no scheduler or spine was re-registered after CloseAll.
	mgr.V2.mu.Lock()
	schedLen := len(mgr.V2.schedulers)
	spineLen := len(mgr.V2.spines)
	closed := mgr.V2.closed
	mgr.V2.mu.Unlock()
	if !closed || schedLen != 0 || spineLen != 0 {
		t.Fatalf("post-close hub state dirty: closed=%v schedulers=%d spines=%d", closed, schedLen, spineLen)
	}

	// Ledger must reopen cleanly with intact hash chain and released exclusive lock.
	sp2, err := core.New(core.Config{
		BaseDir:         repoDir,
		WorkDir:         workDir,
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatalf("reopen Spine after concurrent ShutdownAll failed: %v", err)
	}
	_ = sp2.Close()
}

func TestV2DiscardComposedCandidateAndUnknownBranch(t *testing.T) {
	tmp := t.TempDir()
	repoDir := filepath.Join(tmp, "repo")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "base.txt"), []byte("init\n"), 0o644); err != nil {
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

	mgr := NewManager("", "", filepath.Join(tmp, "dead-ends.json"))
	mgr.V2 = NewSpineHub(filepath.Join(tmp, "spines"), nil, "", "", proxy.PolicyFile{}, mgr.Approvals)
	mgr.V2.RegisterSpine(repoDir, sp)

	srv := httptest.NewServer(NewHTTPHandler(mgr))
	defer srv.Close()

	dev, err := ring.Generate("discard-compose-ring")
	if err != nil {
		t.Fatal(err)
	}
	doPost := func(path string, body any) *http.Response {
		t.Helper()
		raw, _ := json.Marshal(body)
		resp, err := http.Post(srv.URL+path, "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		return resp
	}

	resp := doPost("/v2/rings", dev.Identity())
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("enroll status = %d", resp.StatusCode)
	}

	const goalID = "g-comp-http"
	for _, tc := range []struct{ id, cmd string }{
		{"b-http-1", "printf 'a\n' > a.txt"},
		{"b-http-2", "printf 'b\n' > b.txt"},
	} {
		ev := doPost("/v2/evolve", map[string]any{
			"repo_dir":  repoDir,
			"branch_id": tc.id,
			"command":   tc.cmd,
			"goal": ring.Goal{
				ID:           goalID,
				Objective:    "parallel edits",
				IssuedByRing: dev.RingID,
				Quota:        box.DefaultQuota(),
				Rules:        judge.RuleSuite{ID: "r-ok", Command: "true"},
			},
		})
		ev.Body.Close()
		if ev.StatusCode != http.StatusOK {
			t.Fatalf("evolve %s status = %d", tc.id, ev.StatusCode)
		}
	}

	comp := doPost("/v2/compose", map[string]any{
		"repo_dir":         repoDir,
		"branch_1":         "b-http-1",
		"branch_2":         "b-http-2",
		"merged_branch_id": "compose-http-1",
		"read_set_1":       []string{},
		"read_set_2":       []string{},
	})
	comp.Body.Close()
	if comp.StatusCode != http.StatusOK {
		t.Fatalf("compose status = %d", comp.StatusCode)
	}

	// Discard virtual composed candidate -> 200 OK.
	disc := doPost("/v2/discard", map[string]any{
		"repo_dir":  repoDir,
		"branch_id": "compose-http-1",
		"reason":    "rejected in ring console",
	})
	disc.Body.Close()
	if disc.StatusCode != http.StatusOK {
		t.Fatalf("discard composed candidate status = %d, want 200", disc.StatusCode)
	}

	// Pending must drop compose-http-1 while keeping b-http-1 and b-http-2 intact.
	pendResp, err := http.Get(srv.URL + "/v2/pending?repoDir=" + url.QueryEscape(repoDir))
	if err != nil {
		t.Fatal(err)
	}
	var pend struct {
		Candidates []core.CandidateSummary `json:"candidates"`
	}
	if err := json.NewDecoder(pendResp.Body).Decode(&pend); err != nil {
		t.Fatal(err)
	}
	pendResp.Body.Close()
	gotIDs := map[string]bool{}
	for _, c := range pend.Candidates {
		gotIDs[c.BranchID] = true
	}
	if gotIDs["compose-http-1"] || !gotIDs["b-http-1"] || !gotIDs["b-http-2"] {
		t.Fatalf("unexpected pending candidates after compose discard: %+v", gotIDs)
	}

	// Log must contain Scar with non-empty task_id == goalID.
	getLog := func() []aioslog.Entry {
		t.Helper()
		r, err := http.Get(srv.URL + "/v2/log?repoDir=" + url.QueryEscape(repoDir))
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		var entries []aioslog.Entry
		if err := json.NewDecoder(r.Body).Decode(&entries); err != nil {
			t.Fatal(err)
		}
		return entries
	}
	entriesBeforeUnknown := getLog()
	foundScar := false
	for _, e := range entriesBeforeUnknown {
		if e.Kind == aioslog.KindScar && strings.Contains(e.Summary, "compose-http-1") {
			foundScar = true
			if e.TaskID != goalID {
				t.Fatalf("scar task_id = %q, want %q", e.TaskID, goalID)
			}
		}
	}
	if !foundScar {
		t.Fatalf("expected scar for compose-http-1 in /v2/log")
	}

	// Discarding genuinely unknown branch -> 404 without appending a phantom Scar.
	unk := doPost("/v2/discard", map[string]any{
		"repo_dir":  repoDir,
		"branch_id": "compose-does-not-exist",
		"reason":    "phantom reason",
	})
	unk.Body.Close()
	if unk.StatusCode != http.StatusNotFound {
		t.Fatalf("discard unknown branch status = %d, want 404", unk.StatusCode)
	}
	if len(getLog()) != len(entriesBeforeUnknown) {
		t.Fatalf("unknown discard appended phantom scar: before=%d after=%d", len(entriesBeforeUnknown), len(getLog()))
	}
}
