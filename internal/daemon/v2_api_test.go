package daemon

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/core"
	"github.com/hi-donzy/aionos/internal/gate"
	"github.com/hi-donzy/aionos/internal/judge"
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
