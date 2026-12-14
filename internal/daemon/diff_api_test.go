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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/core"
	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/proxy"
	"github.com/hi-donzy/aionos/internal/ring"
	"github.com/hi-donzy/aionos/internal/tree"
)

func TestV2DiffEndpoint_WireContractBinaryTruncationAndFailClosed(t *testing.T) {
	tmp := t.TempDir()
	repoDir := filepath.Join(tmp, "repo")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(filepath.Join(repoDir, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "src", "main.go"), []byte("package main\n\nfunc main() {\n\tprintln(\"v1\")\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "delete_me.txt"), []byte("bye1\nbye2\n"), 0o644); err != nil {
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
	defer mgr.ShutdownAll(context.Background())

	srv := httptest.NewServer(NewHTTPHandler(mgr))
	defer srv.Close()

	dev, err := ring.Generate("diff-api-ring")
	if err != nil {
		t.Fatal(err)
	}
	postJSON := func(path string, body any) (int, []byte) {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.Post(srv.URL+path, "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, out
	}
	getRaw := func(path string) (int, []byte) {
		t.Helper()
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, out
	}

	if code, raw := postJSON("/v2/rings", dev.Identity()); code != http.StatusCreated {
		t.Fatalf("enroll ring = %d (%s)", code, string(raw))
	}

	// Evolve branch with add, modify, delete, and binary file.
	evolveCmd := strings.Join([]string{
		"printf 'package main\\n\\nfunc main() {\\n\\tprintln(\"v2\")\\n\\tprintln(\"line2\")\\n}\\n' > src/main.go",
		"printf 'added1\\nadded2\\nadded3\\n' > added.txt",
		"rm -f delete_me.txt",
		"printf 'PNG\\000\\377\\376bin' > logo.bin",
	}, " && ")

	code, evRaw := postJSON("/v2/evolve", map[string]any{
		"repo_dir":  repoDir,
		"branch_id": "branch-1",
		"command":   evolveCmd,
		"goal": ring.Goal{
			ID:           "g-diff-http",
			Objective:    "full diff test",
			IssuedByRing: dev.RingID,
			Quota:        box.Quota{MaxSteps: 8, MaxTokens: 4000, MaxCostMicros: 4000, MaxWallTime: 30 * time.Second, MaxDiskBytes: 8 << 20},
			Rules:        judge.RuleSuite{ID: "r-ok", Command: "true"},
		},
	})
	if code != http.StatusOK {
		t.Fatalf("POST /v2/evolve = %d (%s)", code, string(evRaw))
	}
	var evOut struct {
		Proof judge.Proof `json:"proof"`
	}
	if err := json.Unmarshal(evRaw, &evOut); err != nil {
		t.Fatal(err)
	}

	// 1. Method validation -> 405
	if code, _ := postJSON("/v2/diff", map[string]any{}); code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /v2/diff = %d, want 405", code)
	}

	// 2. Missing / invalid branch & bad maxBytes -> 400
	badQueries := []string{
		"/v2/diff?repoDir=" + url.QueryEscape(repoDir),
		"/v2/diff?repoDir=" + url.QueryEscape(repoDir) + "&branch=../evil",
		"/v2/diff?repoDir=" + url.QueryEscape(repoDir) + "&branch=branch-1&maxBytes=abc",
		"/v2/diff?repoDir=" + url.QueryEscape(repoDir) + "&branch=branch-1&maxBytes=0",
		"/v2/diff?repoDir=" + url.QueryEscape(repoDir) + "&branch=branch-1&maxBytes=-10",
	}
	for _, q := range badQueries {
		if code, raw := getRaw(q); code != http.StatusBadRequest {
			t.Fatalf("GET %s = %d (%s), want 400", q, code, string(raw))
		}
	}

	// 3. Unknown candidate -> 404
	if code, raw := getRaw("/v2/diff?repoDir=" + url.QueryEscape(repoDir) + "&branch=missing-branch"); code != http.StatusNotFound {
		t.Fatalf("GET /v2/diff unknown = %d (%s), want 404", code, string(raw))
	}

	// 4. Valid GET /v2/diff -> 200 with exact wire contract
	code, diffRaw := getRaw("/v2/diff?repoDir=" + url.QueryEscape(repoDir) + "&branch=branch-1")
	if code != http.StatusOK {
		t.Fatalf("GET /v2/diff = %d (%s), want 200", code, string(diffRaw))
	}
	var vd tree.VerifiedDiff
	if err := json.Unmarshal(diffRaw, &vd); err != nil {
		t.Fatalf("decode VerifiedDiff: %v (%s)", err, string(diffRaw))
	}
	if vd.BranchID != "branch-1" || vd.Revision != "r0" || vd.Base != evOut.Proof.Base ||
		vd.DiffDigest != evOut.Proof.DiffDigest || vd.ProposalDigest != evOut.Proof.ProposalDigest {
		t.Fatalf("wire metadata mismatch: %+v", vd)
	}
	if vd.TotalFiles != 4 || vd.TotalAdditions != 5 || vd.TotalDeletions != 3 || vd.Truncated {
		t.Fatalf("unexpected totals: total=%d +%d/-%d trunc=%v", vd.TotalFiles, vd.TotalAdditions, vd.TotalDeletions, vd.Truncated)
	}

	// Check raw JSON contract: binary file must omit "unified", delete file must have "sha256": "".
	var rawObj map[string]any
	if err := json.Unmarshal(diffRaw, &rawObj); err != nil {
		t.Fatal(err)
	}
	rawFiles := rawObj["files"].([]any)
	byPath := make(map[string]map[string]any, len(rawFiles))
	for _, item := range rawFiles {
		m := item.(map[string]any)
		byPath[m["path"].(string)] = m
	}
	if _, hasUnified := byPath["logo.bin"]["unified"]; hasUnified {
		t.Fatalf("binary file must omit unified field: %+v", byPath["logo.bin"])
	}
	if byPath["logo.bin"]["binary"] != true || byPath["logo.bin"]["note"] != "binary file" {
		t.Fatalf("unexpected binary wire entry: %+v", byPath["logo.bin"])
	}
	if shaVal, exists := byPath["delete_me.txt"]["sha256"]; !exists || shaVal != "" {
		t.Fatalf("delete file must include empty sha256 string: %+v", byPath["delete_me.txt"])
	}

	// 5. Bounded truncation via maxBytes preserves all 4 file headers & diff_digest.
	code, truncRaw := getRaw("/v2/diff?repoDir=" + url.QueryEscape(repoDir) + "&branch=branch-1&maxBytes=100")
	if code != http.StatusOK {
		t.Fatalf("GET /v2/diff truncated = %d (%s), want 200", code, string(truncRaw))
	}
	var vdTrunc tree.VerifiedDiff
	if err := json.Unmarshal(truncRaw, &vdTrunc); err != nil {
		t.Fatal(err)
	}
	if !vdTrunc.Truncated || vdTrunc.TotalFiles != 4 || len(vdTrunc.Files) != 4 || vdTrunc.DiffDigest != evOut.Proof.DiffDigest {
		t.Fatalf("unexpected truncated diff: %+v", vdTrunc)
	}
	totalUnifiedBytes := 0
	for _, f := range vdTrunc.Files {
		totalUnifiedBytes += len(f.Unified)
	}
	if totalUnifiedBytes > 100 {
		t.Fatalf("truncated unified length = %d, want <= 100", totalUnifiedBytes)
	}

	// Over-cap maxBytes is capped cleanly to HardMaxDiffBytes and still returns 200.
	if code, raw := getRaw("/v2/diff?repoDir=" + url.QueryEscape(repoDir) + "&branch=branch-1&maxBytes=9999999"); code != http.StatusOK {
		t.Fatalf("GET /v2/diff over-cap maxBytes = %d (%s), want 200", code, string(raw))
	}

	// 6a. Concurrent/separate goal commit advances Base -> stale candidate returns 409 Conflict.
	code, evOtherRaw := postJSON("/v2/evolve", map[string]any{
		"repo_dir":  repoDir,
		"branch_id": "branch-other-goal",
		"command":   "printf 'sibling\n' > sibling.txt",
		"goal": ring.Goal{
			ID:           "g-diff-other",
			Objective:    "advance base on separate goal",
			IssuedByRing: dev.RingID,
			Quota:        box.DefaultQuota(),
			Rules:        judge.RuleSuite{ID: "r-other", Command: "true"},
		},
	})
	if code != http.StatusOK {
		t.Fatalf("POST /v2/evolve sibling = %d (%s)", code, string(evOtherRaw))
	}
	var evOtherOut struct {
		Proof judge.Proof `json:"proof"`
	}
	if err := json.Unmarshal(evOtherRaw, &evOtherOut); err != nil {
		t.Fatal(err)
	}
	if code, raw := postJSON("/v2/collapse", map[string]any{
		"repo_dir":  repoDir,
		"tx_id":     "tx-sibling-advance",
		"branch_id": "branch-other-goal",
		"seal":      dev.SignSeal(evOtherOut.Proof),
	}); code != http.StatusOK {
		t.Fatalf("POST /v2/collapse sibling = %d (%s)", code, string(raw))
	}
	if code, raw := getRaw("/v2/diff?repoDir=" + url.QueryEscape(repoDir) + "&branch=branch-1"); code != http.StatusConflict {
		t.Fatalf("GET /v2/diff after base advanced = %d (%s), want 409", code, string(raw))
	}

	// 6b. Out-of-band edit to baseDir on a fresh candidate -> 409 Conflict.
	code, evFreshRaw := postJSON("/v2/evolve", map[string]any{
		"repo_dir":  repoDir,
		"branch_id": "branch-fresh",
		"command":   "printf 'fresh\n' > fresh.txt",
		"goal": ring.Goal{
			ID:           "g-diff-fresh",
			Objective:    "fresh candidate before out-of-band edit",
			IssuedByRing: dev.RingID,
			Quota:        box.DefaultQuota(),
			Rules:        judge.RuleSuite{ID: "r-fresh", Command: "true"},
		},
	})
	if code != http.StatusOK {
		t.Fatalf("POST /v2/evolve fresh = %d (%s)", code, string(evFreshRaw))
	}
	if err := os.WriteFile(filepath.Join(repoDir, "src", "main.go"), []byte("package main\n// tampered on disk\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, raw := getRaw("/v2/diff?repoDir=" + url.QueryEscape(repoDir) + "&branch=branch-fresh"); code != http.StatusConflict {
		t.Fatalf("GET /v2/diff after out-of-band baseDir edit = %d (%s), want 409", code, string(raw))
	}
}

func TestV2DiffEndpoint_ConcurrentWithCollapseAndDiscard(t *testing.T) {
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
	defer mgr.ShutdownAll(context.Background())

	srv := httptest.NewServer(NewHTTPHandler(mgr))
	defer srv.Close()

	dev, err := ring.Generate("diff-race-ring")
	if err != nil {
		t.Fatal(err)
	}
	postJSON := func(path string, body any) (int, []byte) {
		t.Helper()
		raw, _ := json.Marshal(body)
		resp, err := http.Post(srv.URL+path, "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, out
	}

	if code, _ := postJSON("/v2/rings", dev.Identity()); code != http.StatusCreated {
		t.Fatalf("enroll ring = %d", code)
	}

	evolve := func(branchID, cmd string) judge.Proof {
		t.Helper()
		code, raw := postJSON("/v2/evolve", map[string]any{
			"repo_dir":  repoDir,
			"branch_id": branchID,
			"command":   cmd,
			"goal": ring.Goal{
				ID:           "g-http-race",
				Objective:    "race diff",
				IssuedByRing: dev.RingID,
				Quota:        box.DefaultQuota(),
				Rules:        judge.RuleSuite{ID: "r-ok", Command: "true"},
			},
		})
		if code != http.StatusOK {
			t.Fatalf("evolve %s = %d (%s)", branchID, code, string(raw))
		}
		var out struct {
			Proof judge.Proof `json:"proof"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return out.Proof
	}

	proof1 := evolve("b-http-col", "printf 'v2\n' > hello.txt")
	_ = evolve("b-http-disc", "printf 'd\n' > disc.txt")

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for _, bID := range []string{"b-http-col", "b-http-disc"} {
		ep := srv.URL + "/v2/diff?repoDir=" + url.QueryEscape(repoDir) + "&branch=" + bID
		for w := 0; w < 3; w++ {
			wg.Add(1)
			go func(target string) {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					resp, err := http.Get(target)
					if err != nil {
						continue
					}
					_, _ = io.ReadAll(resp.Body)
					resp.Body.Close()
					if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusConflict {
						t.Errorf("GET %s unexpected status %d", target, resp.StatusCode)
					}
				}
			}(ep)
		}
	}

	time.Sleep(15 * time.Millisecond)
	if code, raw := postJSON("/v2/discard", map[string]any{
		"repo_dir":  repoDir,
		"branch_id": "b-http-disc",
		"reason":    "discard during concurrent diff",
	}); code != http.StatusOK {
		t.Fatalf("POST /v2/discard = %d (%s)", code, string(raw))
	}
	if code, raw := postJSON("/v2/collapse", map[string]any{
		"repo_dir":  repoDir,
		"tx_id":     "tx-http-diff-race",
		"branch_id": "b-http-col",
		"seal":      dev.SignSeal(proof1),
	}); code != http.StatusOK {
		t.Fatalf("POST /v2/collapse = %d (%s)", code, string(raw))
	}
	time.Sleep(15 * time.Millisecond)
	close(stop)
	wg.Wait()
}
