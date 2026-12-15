package box

import (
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
}
