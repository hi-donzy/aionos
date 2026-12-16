package box

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

func envToMap(t *testing.T, env []string) map[string]string {
	t.Helper()
	kv := make(map[string]string, len(env))
	for _, entry := range env {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			t.Fatalf("malformed env entry %q", entry)
		}
		kv[k] = v
	}
	return kv
}

func TestPhantomEnvIncludesAllProviderBaseURLs(t *testing.T) {
	kv := envToMap(t, PhantomEnv("http://127.0.0.1:18080/", map[string]string{"CUSTOM_KEY": "custom-val"}))

	want := map[string]string{
		"BOLE_GATE":            "http://127.0.0.1:18080",
		"HTTP_PROXY":           "http://127.0.0.1:18080",
		"ANTHROPIC_BASE_URL":   "http://127.0.0.1:18080/https/api.anthropic.com",
		"ANTHROPIC_AUTH_TOKEN": "PHANTOM_CLAUDE",
		"OPENAI_BASE_URL":      "http://127.0.0.1:18080/https/api.openai.com/v1",
		"OPENAI_API_KEY":       "PHANTOM_LLM_KEY",
		"DEEPSEEK_BASE_URL":    "http://127.0.0.1:18080/https/api.deepseek.com/v1",
		"DEEPSEEK_API_KEY":     "PHANTOM_DEEPSEEK_KEY",
		"CUSTOM_KEY":           "custom-val",
	}
	for k, wantVal := range want {
		if got := kv[k]; got != wantVal {
			t.Fatalf("PhantomEnv[%q] = %q, want %q", k, got, wantVal)
		}
	}
	if kv["OPENAI_API_KEY"] == kv["DEEPSEEK_API_KEY"] {
		t.Fatalf("OPENAI_API_KEY and DEEPSEEK_API_KEY must be distinct phantom tokens")
	}
}

func TestPhantomEnvForBoxScopesProxyCredentialsAndBaseURLs(t *testing.T) {
	const tok = "bxs_0123456789abcdef"
	kv := envToMap(t, PhantomEnvForBox("http://127.0.0.1:18080/", tok, map[string]string{"CUSTOM_KEY": "custom-val"}))

	want := map[string]string{
		"HTTP_PROXY":           "http://bole:" + tok + "@127.0.0.1:18080",
		"http_proxy":           "http://bole:" + tok + "@127.0.0.1:18080",
		"BOLE_GATE":            "http://127.0.0.1:18080/box/" + tok,
		"BOLE_GATE_TOKEN":      tok,
		"ANTHROPIC_BASE_URL":   "http://127.0.0.1:18080/box/" + tok + "/https/api.anthropic.com",
		"ANTHROPIC_AUTH_TOKEN": "PHANTOM_CLAUDE",
		"OPENAI_BASE_URL":      "http://127.0.0.1:18080/box/" + tok + "/https/api.openai.com/v1",
		"OPENAI_API_KEY":       "PHANTOM_LLM_KEY",
		"DEEPSEEK_BASE_URL":    "http://127.0.0.1:18080/box/" + tok + "/https/api.deepseek.com/v1",
		"DEEPSEEK_API_KEY":     "PHANTOM_DEEPSEEK_KEY",
		"CUSTOM_KEY":           "custom-val",
	}
	for k, wantVal := range want {
		if got := kv[k]; got != wantVal {
			t.Fatalf("PhantomEnvForBox[%q] = %q, want %q", k, got, wantVal)
		}
	}
}

func TestMicroVMGuestEnvPreservesVsockLoopback8080(t *testing.T) {
	spec := Spec{
		ID:       "vm-box-1",
		GateURL:  "http://127.0.0.1:42424", // Host --gate-listen port must NOT override guest vsockd 127.0.0.1:8080
		ExtraEnv: map[string]string{"APP_ENV": "sandbox"},
	}
	kv := envToMap(t, microVMGuestEnv(spec))

	want := map[string]string{
		"BOLE_GATE":          "http://127.0.0.1:8080",
		"HTTP_PROXY":         "http://127.0.0.1:8080",
		"ANTHROPIC_BASE_URL": "http://127.0.0.1:8080/https/api.anthropic.com",
		"OPENAI_BASE_URL":    "http://127.0.0.1:8080/https/api.openai.com/v1",
		"DEEPSEEK_BASE_URL":  "http://127.0.0.1:8080/https/api.deepseek.com/v1",
		"APP_ENV":            "sandbox",
	}
	for k, wantVal := range want {
		if got := kv[k]; got != wantVal {
			t.Fatalf("microVMGuestEnv[%q] = %q, want %q", k, got, wantVal)
		}
	}

	// Verify ShimDriver.Exec also pins gate_url to MicroVMGuestGateURL over its shim Unix socket.
	sockPath := filepath.Join(t.TempDir(), "shim.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var gotGateURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/exec", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			GateURL string `json:"gate_url"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		gotGateURL = req.GateURL
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"output": "ok", "exit_code": 0})
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	shimDrv := &ShimDriver{shims: map[string]string{spec.ID: sockPath}}
	var out bytes.Buffer
	if err := shimDrv.Exec(context.Background(), spec, "true", &out); err != nil {
		t.Fatalf("ShimDriver.Exec failed: %v", err)
	}
	if gotGateURL != MicroVMGuestGateURL {
		t.Fatalf("ShimDriver sent gate_url = %q, want %q", gotGateURL, MicroVMGuestGateURL)
	}
}
