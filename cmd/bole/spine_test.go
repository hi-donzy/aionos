package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/core"
	"github.com/hi-donzy/aionos/internal/daemon"
	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/proxy"
	"github.com/hi-donzy/aionos/internal/ring"
)

func TestBoleSpineCLI_FourStepEvolvePendingSealCollapseAndRace(t *testing.T) {
	tmp := t.TempDir()
	repoDir := filepath.Join(tmp, "repo")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "app.txt"), []byte("v1\n"), 0o644); err != nil {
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

	srv := httptest.NewServer(daemon.NewHTTPHandler(mgr))
	defer srv.Close()

	// Enroll one edge Ring device (private key stays solely in dev, never sent to boled or bole).
	dev, err := ring.Generate("cli-test-ring")
	if err != nil {
		t.Fatal(err)
	}
	idBody, _ := json.Marshal(dev.Identity())
	resp, err := http.Post(srv.URL+"/v2/rings", "application/json", bytes.NewReader(idBody))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("enroll ring status = %d", resp.StatusCode)
	}

	// Step 1: bole evolve (auto-resolves single enrolled Ring, verifies clean-room rule).
	var out, errOut bytes.Buffer
	if err := runEvolve([]string{
		"--remote", srv.URL,
		"--repo", repoDir,
		"--branch", "b-cli-1",
		"--rule", "grep -q v2 app.txt",
		"--", "printf 'v2\n' > app.txt",
	}, &out, &errOut); err != nil {
		t.Fatalf("runEvolve failed: %v (stderr=%s)", err, errOut.String())
	}
	if !strings.Contains(out.String(), "VERIFIED branch=b-cli-1") {
		t.Fatalf("unexpected evolve output: %s", out.String())
	}

	// Step 2: bole pending --proof b-cli-1 emits raw Judge Proof JSON pipeable into bole-ring seal.
	out.Reset()
	errOut.Reset()
	if err := runPending([]string{
		"--remote", srv.URL,
		"--repo", repoDir,
		"--proof", "b-cli-1",
	}, &out, &errOut); err != nil {
		t.Fatalf("runPending --proof failed: %v", err)
	}
	var proof judge.Proof
	if err := json.Unmarshal(out.Bytes(), &proof); err != nil {
		t.Fatalf("parse emitted proof JSON: %v", err)
	}

	// Step 3: Edge Ring signs seal-v3 locally and pipes into bole collapse --seal - --tx tx-cli-1.
	seal := dev.SignSeal(proof)
	sealBytes, _ := json.Marshal(seal)
	out.Reset()
	errOut.Reset()
	if err := runCollapse([]string{
		"--remote", srv.URL,
		"--repo", repoDir,
		"--branch", "b-cli-1",
		"--seal", "-",
		"--tx", "tx-cli-1",
	}, bytes.NewReader(sealBytes), &out, &errOut); err != nil {
		t.Fatalf("runCollapse failed: %v (stderr=%s)", err, errOut.String())
	}
	if !strings.Contains(out.String(), "COMMITTED tx=tx-cli-1 rev=r1") {
		t.Fatalf("unexpected collapse output: %s", out.String())
	}
	gotFile, err := os.ReadFile(filepath.Join(repoDir, "app.txt"))
	if err != nil || string(gotFile) != "v2\n" {
		t.Fatalf("app.txt = %q (err=%v), want v2\n", string(gotFile), err)
	}

	// Idempotent tx replay succeeds with same rev=r1.
	out.Reset()
	if err := runCollapse([]string{
		"--remote", srv.URL,
		"--repo", repoDir,
		"--branch", "b-cli-1",
		"--seal", "-",
		"--tx", "tx-cli-1",
	}, bytes.NewReader(sealBytes), &out, &errOut); err != nil {
		t.Fatalf("idempotent collapse replay failed: %v", err)
	}
	if !strings.Contains(out.String(), "rev=r1") {
		t.Fatalf("expected rev=r1 on replay, got: %s", out.String())
	}

	// Step 4: bole race with one failing and one passing candidate -> prunes bad branch, keeps survivor.
	out.Reset()
	errOut.Reset()
	if err := runRace([]string{
		"--remote", srv.URL,
		"--repo", repoDir,
		"--keep-all",
		"--rule", "grep -q v3 app.txt",
		"--cmd", "printf 'bad\n' > app.txt",
		"--cmd", "printf 'v3\n' > app.txt",
	}, &out, &errOut); err != nil {
		t.Fatalf("runRace failed: %v (stderr=%s)", err, errOut.String())
	}
	if !strings.Contains(out.String(), "pruned=1") || !strings.Contains(out.String(), "Survivor: race-c2") {
		t.Fatalf("unexpected race output: %s", out.String())
	}

	// Step 5: bole status and bole status --log report live daemon & COMMITTED ledger entry.
	out.Reset()
	if err := runStatus([]string{"--remote", srv.URL}, &out, &errOut); err != nil {
		t.Fatalf("runStatus failed: %v", err)
	}
	if !strings.Contains(out.String(), "AionOS / Bole 0.1.0") || !strings.Contains(out.String(), "rings=1") {
		t.Fatalf("unexpected status output: %s", out.String())
	}

	out.Reset()
	if err := runStatus([]string{"--remote", srv.URL, "--repo", repoDir, "--log"}, &out, &errOut); err != nil {
		t.Fatalf("runStatus --log failed: %v", err)
	}
	if !strings.Contains(out.String(), "COMMITTED") {
		t.Fatalf("expected COMMITTED in ledger log, got: %s", out.String())
	}
}

func TestBoleVersionConstant(t *testing.T) {
	if boleVersion != "0.1.0" {
		t.Fatalf("boleVersion = %q, want 0.1.0", boleVersion)
	}
}

func setupBoleSpineServer(t *testing.T, trackReads bool) (string, *httptest.Server, *ring.Device) {
	t.Helper()
	tmp := t.TempDir()
	repoDir := filepath.Join(tmp, "repo")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"a.txt": "alpha\n",
		"b.txt": "beta\n",
	} {
		if err := os.WriteFile(filepath.Join(repoDir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	sp, err := core.New(core.Config{
		BaseDir:         repoDir,
		WorkDir:         workDir,
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true, TrackReads: trackReads},
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sp.Close() })

	mgr := daemon.NewManager("", "", filepath.Join(tmp, "dead-ends.json"))
	mgr.V2 = daemon.NewSpineHub(filepath.Join(tmp, "spines"), nil, "", "", proxy.PolicyFile{}, mgr.Approvals)
	mgr.V2.RegisterSpine(repoDir, sp)

	srv := httptest.NewServer(daemon.NewHTTPHandler(mgr))
	t.Cleanup(srv.Close)

	dev, err := ring.Generate("cli-compose-ring")
	if err != nil {
		t.Fatal(err)
	}
	idBody, _ := json.Marshal(dev.Identity())
	resp, err := http.Post(srv.URL+"/v2/rings", "application/json", bytes.NewReader(idBody))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("enroll ring status = %d", resp.StatusCode)
	}
	return repoDir, srv, dev
}

func TestBoleSpineCLI_ComposeAutoAndExplicit(t *testing.T) {
	// 1. Untracked Spine: pending shows reads=unknown, omitted --read1/--read2 fails closed,
	//    explicit --read1/--read2 succeeds.
	t.Run("UntrackedExplicitReads", func(t *testing.T) {
		repoDir, srv, _ := setupBoleSpineServer(t, false)
		var out, errOut bytes.Buffer
		for _, tc := range []struct{ id, cmd string }{
			{"b-u1", "cat a.txt > out1.txt"},
			{"b-u2", "cat b.txt > out2.txt"},
		} {
			out.Reset()
			errOut.Reset()
			if err := runEvolve([]string{
				"--remote", srv.URL, "--repo", repoDir, "--branch", tc.id, "--explicit-na", "--", tc.cmd,
			}, &out, &errOut); err != nil {
				t.Fatalf("runEvolve %s failed: %v", tc.id, err)
			}
		}

		out.Reset()
		errOut.Reset()
		if err := runPending([]string{"--remote", srv.URL, "--repo", repoDir}, &out, &errOut); err != nil {
			t.Fatalf("runPending failed: %v", err)
		}
		if !strings.Contains(out.String(), "reads=unknown") {
			t.Fatalf("expected reads=unknown in pending output, got:\n%s", out.String())
		}

		// Omitting --read1/--read2 MUST fail closed on untracked branches.
		out.Reset()
		errOut.Reset()
		if err := runCompose([]string{
			"--remote", srv.URL, "--repo", repoDir, "--b1", "b-u1", "--b2", "b-u2", "--into", "m-fail",
		}, &out, &errOut); err == nil {
			t.Fatalf("expected compose without --read1/--read2 to fail closed on untracked spine")
		}

		// Explicit --read1 / --read2 succeeds.
		out.Reset()
		errOut.Reset()
		if err := runCompose([]string{
			"--remote", srv.URL, "--repo", repoDir, "--b1", "b-u1", "--b2", "b-u2", "--into", "m-explicit",
			"--read1", "a.txt", "--read2", "b.txt",
		}, &out, &errOut); err != nil {
			t.Fatalf("runCompose with explicit reads failed: %v (stderr=%s)", err, errOut.String())
		}
		if !strings.Contains(out.String(), "[bole] COMPOSED branch=m-explicit") {
			t.Fatalf("unexpected compose output:\n%s", out.String())
		}
	})

	if runtime.GOOS != "linux" {
		t.Skip("Linux inotify tracked compose CLI test requires linux")
	}

	// 2. Tracked Spine: pending shows reads=known(N), zero-flag compose succeeds and collapses cleanly.
	t.Run("TrackedZeroFlagComposeAndCollapse", func(t *testing.T) {
		repoDir, srv, dev := setupBoleSpineServer(t, true)
		var out, errOut bytes.Buffer
		for _, tc := range []struct{ id, cmd string }{
			{"b-t1", "cat a.txt > out1.txt"},
			{"b-t2", "cat b.txt > out2.txt"},
		} {
			out.Reset()
			errOut.Reset()
			if err := runEvolve([]string{
				"--remote", srv.URL, "--repo", repoDir, "--branch", tc.id, "--explicit-na", "--", tc.cmd,
			}, &out, &errOut); err != nil {
				t.Fatalf("runEvolve %s failed: %v", tc.id, err)
			}
		}

		out.Reset()
		errOut.Reset()
		if err := runPending([]string{"--remote", srv.URL, "--repo", repoDir}, &out, &errOut); err != nil {
			t.Fatalf("runPending failed: %v", err)
		}
		if !strings.Contains(out.String(), "reads=known(") {
			t.Fatalf("expected reads=known(N) in pending output, got:\n%s", out.String())
		}

		// Compose without --read1 or --read2 using kernel-tracked footprints.
		out.Reset()
		errOut.Reset()
		if err := runCompose([]string{
			"--remote", srv.URL, "--repo", repoDir, "--b1", "b-t1", "--b2", "b-t2", "--into", "m-auto",
		}, &out, &errOut); err != nil {
			t.Fatalf("runCompose auto failed: %v (stderr=%s)", err, errOut.String())
		}
		if !strings.Contains(out.String(), "[bole] COMPOSED branch=m-auto") ||
			!strings.Contains(out.String(), "Files (2):") {
			t.Fatalf("unexpected auto compose output:\n%s", out.String())
		}

		// Fetch proof for m-auto, sign on edge Ring, collapse to Base.
		out.Reset()
		errOut.Reset()
		if err := runPending([]string{"--remote", srv.URL, "--repo", repoDir, "--proof", "m-auto"}, &out, &errOut); err != nil {
			t.Fatalf("runPending --proof m-auto failed: %v", err)
		}
		var proof judge.Proof
		if err := json.Unmarshal(out.Bytes(), &proof); err != nil {
			t.Fatalf("unmarshal composed proof: %v", err)
		}

		sealBytes, _ := json.Marshal(dev.SignSeal(proof))
		out.Reset()
		errOut.Reset()
		if err := runCollapse([]string{
			"--remote", srv.URL, "--repo", repoDir, "--branch", "m-auto", "--seal", "-", "--tx", "tx-compose-1",
		}, bytes.NewReader(sealBytes), &out, &errOut); err != nil {
			t.Fatalf("runCollapse m-auto failed: %v (stderr=%s)", err, errOut.String())
		}
		if !strings.Contains(out.String(), "COMMITTED tx=tx-compose-1 rev=r1") {
			t.Fatalf("unexpected collapse output:\n%s", out.String())
		}
		for _, want := range []struct{ file, content string }{
			{"out1.txt", "alpha\n"},
			{"out2.txt", "beta\n"},
		} {
			got, err := os.ReadFile(filepath.Join(repoDir, want.file))
			if err != nil || string(got) != want.content {
				t.Fatalf("%s = %q (err=%v), want %q", want.file, string(got), err, want.content)
			}
		}
	})
}
