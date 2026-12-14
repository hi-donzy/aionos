package daemon

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/core"
	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/proxy"
	"github.com/hi-donzy/aionos/internal/ring"
)

func TestRingsPersistAcrossRestartAndSpineVerification(t *testing.T) {
	tmp := t.TempDir()
	ringsDir := filepath.Join(tmp, "state")
	ringsFile := filepath.Join(ringsDir, "rings.json")
	repoDir := filepath.Join(tmp, "repo")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "note.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	dev1, err := ring.Generate("ring-alpha")
	if err != nil {
		t.Fatal(err)
	}
	dev2, err := ring.Generate("ring-beta")
	if err != nil {
		t.Fatal(err)
	}

	// Instance 1: enroll two rings into a non-existent rings.json path.
	mgr1 := NewManager("", "", filepath.Join(tmp, "dead-ends.json"))
	mgr1.RingsFile = ringsFile
	if err := mgr1.InitV2(); err != nil {
		t.Fatalf("mgr1 InitV2: %v", err)
	}
	srv1 := httptest.NewServer(NewHTTPHandler(mgr1))

	for _, dev := range []*ring.Device{dev1, dev2} {
		raw, _ := json.Marshal(dev.Identity())
		resp, err := http.Post(srv1.URL+"/v2/rings", "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("POST /v2/rings: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("POST /v2/rings status = %d, want 201", resp.StatusCode)
		}
	}

	// Verify file permissions (0600) and parent dir permissions (0700) on Unix.
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(ringsFile)
		if err != nil {
			t.Fatalf("stat ringsFile: %v", err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("rings.json mode = %04o, want 0600", perm)
		}
		di, err := os.Stat(ringsDir)
		if err != nil {
			t.Fatalf("stat ringsDir: %v", err)
		}
		if perm := di.Mode().Perm(); perm != 0o700 {
			t.Fatalf("rings parent dir mode = %04o, want 0700", perm)
		}
	}

	srv1.Close()
	mgr1.ShutdownAll(context.Background())

	// Instance 2: fresh Manager/SpineHub using the same RingsFile (simulating daemon restart).
	mgr2 := NewManager("", "", filepath.Join(tmp, "dead-ends.json"))
	mgr2.RingsFile = ringsFile
	if err := mgr2.InitV2(); err != nil {
		t.Fatalf("mgr2 InitV2 after restart: %v", err)
	}
	defer mgr2.ShutdownAll(context.Background())

	// 1) Verify on-demand spineFor automatically registers all persisted rings.
	onDemandRepo := filepath.Join(tmp, "on-demand-repo")
	if err := os.MkdirAll(onDemandRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	onDemandSp, err := mgr2.V2.spineFor(onDemandRepo)
	if err != nil {
		t.Fatalf("on-demand spineFor: %v", err)
	}
	for _, dev := range []*ring.Device{dev1, dev2} {
		err := onDemandSp.Bind(ring.Goal{
			ID:           "bind-" + dev.RingID,
			Objective:    "verify persisted ring on demand",
			IssuedByRing: dev.RingID,
			Quota:        box.DefaultQuota(),
			Rules:        judge.RuleSuite{ID: "r-ok", Command: "true"},
		})
		if err != nil {
			t.Fatalf("on-demand spine Bind(%s) failed after restart: %v", dev.RingID, err)
		}
	}

	// 2) Verify full HTTP lifecycle (GET /v2/rings, evolve, sign, collapse) on restarted server.
	sp2, err := core.New(core.Config{
		BaseDir:         repoDir,
		WorkDir:         workDir,
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatal(err)
	}
	mgr2.V2.RegisterSpine(repoDir, sp2)

	srv2 := httptest.NewServer(NewHTTPHandler(mgr2))
	defer srv2.Close()

	resp, err := http.Get(srv2.URL + "/v2/rings")
	if err != nil {
		t.Fatalf("GET /v2/rings: %v", err)
	}
	var gotRings []ring.PublicIdentity
	if err := json.NewDecoder(resp.Body).Decode(&gotRings); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v2/rings status = %d, want 200", resp.StatusCode)
	}
	if len(gotRings) != 2 {
		t.Fatalf("GET /v2/rings len = %d, want 2: %+v", len(gotRings), gotRings)
	}
	byID := map[string]ring.PublicIdentity{}
	for _, r := range gotRings {
		byID[r.RingID] = r
	}
	if byID[dev1.RingID] != dev1.Identity() || byID[dev2.RingID] != dev2.Identity() {
		t.Fatalf("persisted ring identities mismatch: got %+v", gotRings)
	}

	// Evolve + Collapse using dev1 without re-enrolling.
	evBody, _ := json.Marshal(map[string]any{
		"repo_dir":  repoDir,
		"branch_id": "b-restart-1",
		"command":   "printf 'v2\n' > note.txt",
		"goal": ring.Goal{
			ID:           "g-restart-1",
			Objective:    "update note after restart",
			IssuedByRing: dev1.RingID,
			Quota:        box.Quota{MaxSteps: 4, MaxTokens: 1000, MaxCostMicros: 1000, MaxWallTime: 30 * time.Second, MaxDiskBytes: 4 << 20},
			Rules:        judge.RuleSuite{ID: "r-note", Command: "grep -q v2 note.txt"},
		},
	})
	evResp, err := http.Post(srv2.URL+"/v2/evolve", "application/json", bytes.NewReader(evBody))
	if err != nil {
		t.Fatal(err)
	}
	var evOut struct {
		Status string      `json:"status"`
		Proof  judge.Proof `json:"proof"`
	}
	if err := json.NewDecoder(evResp.Body).Decode(&evOut); err != nil {
		t.Fatal(err)
	}
	evResp.Body.Close()
	if evResp.StatusCode != http.StatusOK || evOut.Status != "verified" {
		t.Fatalf("evolve after restart failed: status=%d body=%+v", evResp.StatusCode, evOut)
	}

	seal := dev1.SignSeal(evOut.Proof)
	colBody, _ := json.Marshal(map[string]any{
		"repo_dir":  repoDir,
		"tx_id":     "tx-restart-1",
		"branch_id": "b-restart-1",
		"seal":      seal,
	})
	colResp, err := http.Post(srv2.URL+"/v2/collapse", "application/json", bytes.NewReader(colBody))
	if err != nil {
		t.Fatal(err)
	}
	colResp.Body.Close()
	if colResp.StatusCode != http.StatusOK {
		t.Fatalf("collapse with persisted ring failed: status = %d, want 200", colResp.StatusCode)
	}
}

func TestRingsPersistFailClosedOnCorruptAndInvalidFiles(t *testing.T) {
	validDev, err := ring.Generate("valid-ring")
	if err != nil {
		t.Fatal(err)
	}
	validID := validDev.Identity()
	smallOrderHex := "0100000000000000000000000000000000000000000000000000000000000000"

	// Nonexistent file starts cleanly with empty paired set.
	t.Run("nonexistent-file", func(t *testing.T) {
		tmp := t.TempDir()
		hub := NewSpineHub(filepath.Join(tmp, "spines"), nil, "", "", proxy.PolicyFile{}, nil)
		defer hub.CloseAll()
		if err := hub.SetRingsFile(filepath.Join(tmp, "does-not-exist.json")); err != nil {
			t.Fatalf("SetRingsFile nonexistent failed: %v", err)
		}
		if got := hub.ListRings(); len(got) != 0 {
			t.Fatalf("expected empty rings, got %+v", got)
		}
	})

	// Empty array file starts cleanly with empty paired set.
	t.Run("empty-array", func(t *testing.T) {
		tmp := t.TempDir()
		p := filepath.Join(tmp, "rings.json")
		if err := os.WriteFile(p, []byte("[]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		hub := NewSpineHub(filepath.Join(tmp, "spines"), nil, "", "", proxy.PolicyFile{}, nil)
		defer hub.CloseAll()
		if err := hub.SetRingsFile(p); err != nil {
			t.Fatalf("SetRingsFile empty array failed: %v", err)
		}
		if got := hub.ListRings(); len(got) != 0 {
			t.Fatalf("expected empty rings, got %+v", got)
		}
	})

	badCases := []struct {
		name    string
		content string
	}{
		{"malformed-json", `{not valid json`},
		{"empty-file", ``},
		{"null-json", `null`},
		{"object-instead-of-array", `{"ring_id":"r1"}`},
		{"trailing-garbage", `[] {"extra":true}`},
		{"empty-ring-id", fmt.Sprintf(`[{"ring_id":"","public_key_hex":%q}]`, validID.PublicKeyHex)},
		{"whitespace-ring-id", fmt.Sprintf(`[{"ring_id":"ring 1","public_key_hex":%q}]`, validID.PublicKeyHex)},
		{"non-hex-pubkey", `[{"ring_id":"ring-1","public_key_hex":"zzzz"}]`},
		{"short-pubkey", fmt.Sprintf(`[{"ring_id":"ring-1","public_key_hex":%q}]`, hex.EncodeToString(make([]byte, 16)))},
		{"small-order-pubkey", fmt.Sprintf(`[{"ring_id":"ring-1","public_key_hex":%q}]`, smallOrderHex)},
		{"duplicate-ring-id", fmt.Sprintf(`[{"ring_id":%q,"public_key_hex":%q},{"ring_id":%q,"public_key_hex":%q}]`,
			validID.RingID, validID.PublicKeyHex, validID.RingID, validID.PublicKeyHex)},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			p := filepath.Join(tmp, "rings.json")
			if err := os.WriteFile(p, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			mgr := NewManager("", "", filepath.Join(tmp, "dead-ends.json"))
			mgr.RingsFile = p
			if err := mgr.InitV2(); err == nil {
				t.Fatalf("expected startup error for %s, got nil", tc.name)
			}
			// Verify fail-closed: file must not have been wiped or modified.
			after, err := os.ReadFile(p)
			if err != nil {
				t.Fatalf("ReadFile after failed startup: %v", err)
			}
			if string(after) != tc.content {
				t.Fatalf("corrupt rings.json was modified: got %q, want %q", string(after), tc.content)
			}
		})
	}

	t.Run("unreadable-directory-path", func(t *testing.T) {
		tmp := t.TempDir()
		dirPath := filepath.Join(tmp, "rings-as-dir")
		if err := os.MkdirAll(dirPath, 0o700); err != nil {
			t.Fatal(err)
		}
		mgr := NewManager("", "", filepath.Join(tmp, "dead-ends.json"))
		mgr.RingsFile = dirPath
		if err := mgr.InitV2(); err == nil {
			t.Fatal("expected error when RingsFile is a directory, got nil")
		}
	})
}

func TestRingsEnrollValidationAndPersistFailureRollback(t *testing.T) {
	tmp := t.TempDir()
	ringsFile := filepath.Join(tmp, "rings.json")
	mgr := NewManager("", "", filepath.Join(tmp, "dead-ends.json"))
	mgr.RingsFile = ringsFile
	if err := mgr.InitV2(); err != nil {
		t.Fatal(err)
	}
	defer mgr.ShutdownAll(context.Background())

	srv := httptest.NewServer(NewHTTPHandler(mgr))
	defer srv.Close()

	invalidPayloads := []string{
		`{bad json`,
		`{"ring_id":"","public_key_hex":"0102"}`,
		`{"ring_id":"ring-bad-len","public_key_hex":"deadbeef"}`,
		`{"ring_id":"ring-bad-hex","public_key_hex":"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"}`,
		`{"ring_id":"ring-small-order","public_key_hex":"0100000000000000000000000000000000000000000000000000000000000000"}`,
	}
	for _, body := range invalidPayloads {
		resp, err := http.Post(srv.URL+"/v2/rings", "application/json", bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("POST /v2/rings(%s) status = %d, want 400", body, resp.StatusCode)
		}
	}
	if _, err := os.Stat(ringsFile); !os.IsNotExist(err) {
		t.Fatalf("rings.json should not be created for invalid enrollments; stat err = %v", err)
	}

	// Simulate durable persistence failure by placing a regular file where the parent dir must be.
	blockingFile := filepath.Join(tmp, "not-a-dir")
	if err := os.WriteFile(blockingFile, []byte("block"), 0o600); err != nil {
		t.Fatal(err)
	}
	mgrFail := NewManager("", "", filepath.Join(tmp, "dead-ends-fail.json"))
	mgrFail.V2 = NewSpineHub(filepath.Join(tmp, "spines-fail"), nil, "", "", proxy.PolicyFile{}, mgrFail.Approvals)
	defer mgrFail.ShutdownAll(context.Background())
	// Set ringsFile directly to a path under the regular file so startup doesn't exist-check fail,
	// or check that EnrollRing fails closed and keeps memory clean.
	mgrFail.V2.mu.Lock()
	mgrFail.V2.ringsFile = filepath.Join(blockingFile, "rings.json")
	mgrFail.V2.mu.Unlock()

	srvFail := httptest.NewServer(NewHTTPHandler(mgrFail))
	defer srvFail.Close()

	dev, err := ring.Generate("rollback-ring")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(dev.Identity())
	resp, err := http.Post(srvFail.URL+"/v2/rings", "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("POST /v2/rings on persist failure status = %d, want 500", resp.StatusCode)
	}
	if got := mgrFail.V2.ListRings(); len(got) != 0 {
		t.Fatalf("in-memory pairedRings mutated despite persist failure: %+v", got)
	}
}

func TestRingsConcurrentEnrollListAndSpineFor(t *testing.T) {
	tmp := t.TempDir()
	ringsFile := filepath.Join(tmp, "rings.json")
	mgr := NewManager("", "", filepath.Join(tmp, "dead-ends.json"))
	mgr.RingsFile = ringsFile
	if err := mgr.InitV2(); err != nil {
		t.Fatal(err)
	}
	defer mgr.ShutdownAll(context.Background())

	srv := httptest.NewServer(NewHTTPHandler(mgr))
	defer srv.Close()

	const n = 12
	devices := make([]*ring.Device, n)
	for i := range n {
		d, err := ring.Generate(fmt.Sprintf("concurrent-ring-%d", i))
		if err != nil {
			t.Fatal(err)
		}
		devices[i] = d
	}

	var wg sync.WaitGroup
	errCh := make(chan error, n*3)

	// Concurrent POST /v2/rings
	for i := range n {
		dev := devices[i]
		wg.Add(1)
		go func() {
			defer wg.Done()
			raw, _ := json.Marshal(dev.Identity())
			resp, err := http.Post(srv.URL+"/v2/rings", "application/json", bytes.NewReader(raw))
			if err != nil {
				errCh <- err
				return
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusCreated {
				errCh <- fmt.Errorf("enroll %s status = %d", dev.RingID, resp.StatusCode)
			}
		}()
	}

	// Concurrent GET /v2/rings
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 10 {
				resp, err := http.Get(srv.URL + "/v2/rings")
				if err != nil {
					errCh <- err
					return
				}
				var list []ring.PublicIdentity
				if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
					resp.Body.Close()
					errCh <- err
					return
				}
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					errCh <- fmt.Errorf("GET /v2/rings status = %d", resp.StatusCode)
					return
				}
			}
		}()
	}

	// Concurrent on-demand spine creation (spineFor) via /v2/pending
	for i := range 4 {
		repoDir := filepath.Join(tmp, fmt.Sprintf("repo-%d", i))
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 5 {
				resp, err := http.Get(srv.URL + "/v2/pending?repoDir=" + url.QueryEscape(repoDir))
				if err != nil {
					errCh <- err
					return
				}
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					errCh <- fmt.Errorf("GET /v2/pending status = %d", resp.StatusCode)
					return
				}
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	if got := mgr.V2.ListRings(); len(got) != n {
		t.Fatalf("expected %d enrolled rings, got %d", n, len(got))
	}

	// Reload in a fresh hub and verify all n rings persisted cleanly.
	hub2 := NewSpineHub(filepath.Join(tmp, "spines-reload"), nil, "", "", proxy.PolicyFile{}, nil)
	defer hub2.CloseAll()
	if err := hub2.SetRingsFile(ringsFile); err != nil {
		t.Fatalf("reload ringsFile after concurrent writes: %v", err)
	}
	if got := hub2.ListRings(); len(got) != n {
		t.Fatalf("reloaded rings count = %d, want %d", len(got), n)
	}
}

func TestRingsInMemoryWhenRingsFileEmpty(t *testing.T) {
	tmp := t.TempDir()
	mgr := NewManager("", "", filepath.Join(tmp, "dead-ends.json"))
	if err := mgr.InitV2(); err != nil {
		t.Fatal(err)
	}
	defer mgr.ShutdownAll(context.Background())

	dev, err := ring.Generate("ephemeral-ring")
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.V2.EnrollRing(dev.Identity()); err != nil {
		t.Fatal(err)
	}
	if got := mgr.V2.ListRings(); len(got) != 1 || got[0].RingID != dev.RingID {
		t.Fatalf("unexpected in-memory rings: %+v", got)
	}
	if _, err := os.Stat(filepath.Join(tmp, "rings.json")); !os.IsNotExist(err) {
		t.Fatalf("unexpected rings.json created in in-memory mode: %v", err)
	}
}

func TestNewHTTPHandlerWithAuthConfigInitializesRingsFileFailClosed(t *testing.T) {
	t.Run("populated-rings-file-loaded-without-manual-InitV2", func(t *testing.T) {
		tmp := t.TempDir()
		ringsFile := filepath.Join(tmp, "rings.json")
		dev, err := ring.Generate("auto-init-ring")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.MarshalIndent([]ring.PublicIdentity{dev.Identity()}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ringsFile, append(raw, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}

		// Deliberately do NOT call mgr.InitV2() before NewHTTPHandlerWithAuthConfig.
		mgr := NewManager("", "", filepath.Join(tmp, "dead-ends.json"))
		mgr.RingsFile = ringsFile
		h, err := NewHTTPHandlerWithAuthConfig(mgr, AuthConfig{})
		if err != nil {
			t.Fatalf("NewHTTPHandlerWithAuthConfig with valid rings.json failed: %v", err)
		}
		defer mgr.ShutdownAll(context.Background())

		srv := httptest.NewServer(h)
		defer srv.Close()

		resp, err := http.Get(srv.URL + "/v2/rings")
		if err != nil {
			t.Fatal(err)
		}
		var got []ring.PublicIdentity
		if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || len(got) != 1 || got[0] != dev.Identity() {
			t.Fatalf("GET /v2/rings = (%d, %+v), want 1 ring %+v", resp.StatusCode, got, dev.Identity())
		}
	})

	t.Run("corrupt-rings-file-fails-closed-without-manual-InitV2", func(t *testing.T) {
		tmp := t.TempDir()
		corruptFile := filepath.Join(tmp, "rings.json")
		if err := os.WriteFile(corruptFile, []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}

		// Deliberately do NOT call mgr.InitV2() before NewHTTPHandlerWithAuthConfig.
		mgr := NewManager("", "", filepath.Join(tmp, "dead-ends.json"))
		mgr.RingsFile = corruptFile
		h, err := NewHTTPHandlerWithAuthConfig(mgr, AuthConfig{})
		if err == nil || h != nil {
			t.Fatalf("expected nil handler and error for corrupt rings.json, got handler=%v err=%v", h, err)
		}
	})
}

func TestRingsEnrollIdempotentSameKeyAndRejectsConflictingKey(t *testing.T) {
	tmp := t.TempDir()
	ringsFile := filepath.Join(tmp, "rings.json")
	repoDir := filepath.Join(tmp, "repo")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "file.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	origDev, err := ring.Generate("watch-v1")
	if err != nil {
		t.Fatal(err)
	}
	otherDev, err := ring.Generate("attacker-device")
	if err != nil {
		t.Fatal(err)
	}

	mgr := NewManager("", "", filepath.Join(tmp, "dead-ends.json"))
	mgr.RingsFile = ringsFile
	if err := mgr.InitV2(); err != nil {
		t.Fatal(err)
	}
	defer mgr.ShutdownAll(context.Background())

	sp, err := core.New(core.Config{
		BaseDir:         repoDir,
		WorkDir:         workDir,
		ContainerDriver: &box.ContainerDriver{AllowHostFS: true},
		JudgeRunner:     judge.HostTestRunner,
	})
	if err != nil {
		t.Fatal(err)
	}
	mgr.V2.RegisterSpine(repoDir, sp)

	srv := httptest.NewServer(NewHTTPHandler(mgr))
	defer srv.Close()

	postRing := func(id ring.PublicIdentity) int {
		t.Helper()
		raw, _ := json.Marshal(id)
		resp, err := http.Post(srv.URL+"/v2/rings", "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("POST /v2/rings: %v", err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	// 1. Initial enrollment succeeds.
	if code := postRing(origDev.Identity()); code != http.StatusCreated {
		t.Fatalf("initial enroll status = %d, want 201", code)
	}

	// 2. Idempotent re-enrollment with same decoded 32-byte key (uppercase hex + updated label) succeeds.
	updated := origDev.Identity()
	updated.DeviceLabel = "watch-v2-renamed"
	updated.PublicKeyHex = strings.ToUpper(updated.PublicKeyHex)
	if code := postRing(updated); code != http.StatusCreated {
		t.Fatalf("idempotent same-key re-enroll status = %d, want 201", code)
	}
	gotList := mgr.V2.ListRings()
	if len(gotList) != 1 || gotList[0].DeviceLabel != "watch-v2-renamed" || gotList[0].PublicKeyHex != origDev.Identity().PublicKeyHex {
		t.Fatalf("unexpected ring after idempotent re-enroll: %+v", gotList)
	}

	// Snapshot rings.json bytes before conflicting enrollment attempt.
	beforeDisk, err := os.ReadFile(ringsFile)
	if err != nil {
		t.Fatal(err)
	}

	// 3. Conflicting enrollment (existing ring_id + DIFFERENT public key) MUST fail closed with 409 Conflict.
	conflictID := ring.PublicIdentity{
		RingID:       origDev.RingID,
		DeviceLabel:  "hijacked-label",
		PublicKeyHex: otherDev.Identity().PublicKeyHex,
	}
	if code := postRing(conflictID); code != http.StatusConflict {
		t.Fatalf("conflicting key re-enroll status = %d, want 409", code)
	}

	// Verify RAM unchanged.
	gotAfterConflict := mgr.V2.ListRings()
	if len(gotAfterConflict) != 1 || gotAfterConflict[0].PublicKeyHex != origDev.Identity().PublicKeyHex || gotAfterConflict[0].DeviceLabel != "watch-v2-renamed" {
		t.Fatalf("RAM mutated on conflicting ring enrollment: %+v", gotAfterConflict)
	}

	// Verify disk unchanged.
	afterDisk, err := os.ReadFile(ringsFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeDisk, afterDisk) {
		t.Fatalf("rings.json modified on conflicting ring enrollment:\nbefore: %s\nafter:  %s", beforeDisk, afterDisk)
	}

	// Verify active Spine still enforces original key (collapse signed by origDev succeeds).
	evBody, _ := json.Marshal(map[string]any{
		"repo_dir":  repoDir,
		"branch_id": "b-conflict-check",
		"command":   "printf 'v2\n' > file.txt",
		"goal": ring.Goal{
			ID:           "g-conflict-check",
			Objective:    "verify original key preserved in Spine",
			IssuedByRing: origDev.RingID,
			Quota:        box.DefaultQuota(),
			Rules:        judge.RuleSuite{ID: "r-ok", Command: "grep -q v2 file.txt"},
		},
	})
	evResp, err := http.Post(srv.URL+"/v2/evolve", "application/json", bytes.NewReader(evBody))
	if err != nil {
		t.Fatal(err)
	}
	var evOut struct {
		Proof judge.Proof `json:"proof"`
	}
	if err := json.NewDecoder(evResp.Body).Decode(&evOut); err != nil {
		t.Fatal(err)
	}
	evResp.Body.Close()
	if evResp.StatusCode != http.StatusOK {
		t.Fatalf("evolve status = %d, want 200", evResp.StatusCode)
	}

	// Forged seal with otherDev's key claiming origDev.RingID must be rejected (403).
	badSeal := otherDev.SignSeal(evOut.Proof)
	badSeal.RingID = origDev.RingID
	badColBody, _ := json.Marshal(map[string]any{
		"repo_dir":  repoDir,
		"tx_id":     "tx-bad-key",
		"branch_id": "b-conflict-check",
		"seal":      badSeal,
	})
	badColResp, err := http.Post(srv.URL+"/v2/collapse", "application/json", bytes.NewReader(badColBody))
	if err != nil {
		t.Fatal(err)
	}
	badColResp.Body.Close()
	if badColResp.StatusCode != http.StatusForbidden {
		t.Fatalf("collapse with conflicting key status = %d, want 403", badColResp.StatusCode)
	}

	// Genuine seal signed by origDev must still succeed (200).
	goodColBody, _ := json.Marshal(map[string]any{
		"repo_dir":  repoDir,
		"tx_id":     "tx-good-key",
		"branch_id": "b-conflict-check",
		"seal":      origDev.SignSeal(evOut.Proof),
	})
	goodColResp, err := http.Post(srv.URL+"/v2/collapse", "application/json", bytes.NewReader(goodColBody))
	if err != nil {
		t.Fatal(err)
	}
	goodColResp.Body.Close()
	if goodColResp.StatusCode != http.StatusOK {
		t.Fatalf("collapse with original key status = %d, want 200", goodColResp.StatusCode)
	}
}
