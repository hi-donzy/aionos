package box

import (
	"strings"
	"testing"
)

func TestPhantomEnvIncludesAllProviderBaseURLs(t *testing.T) {
	env := PhantomEnv("http://127.0.0.1:18080/", map[string]string{"CUSTOM_KEY": "custom-val"})
	kv := make(map[string]string, len(env))
	for _, entry := range env {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			t.Fatalf("malformed env entry %q", entry)
		}
		kv[k] = v
	}

	want := map[string]string{
		"BOLE_GATE":           "http://127.0.0.1:18080",
		"HTTP_PROXY":          "http://127.0.0.1:18080",
		"ANTHROPIC_BASE_URL":  "http://127.0.0.1:18080/https/api.anthropic.com",
		"ANTHROPIC_AUTH_TOKEN": "PHANTOM_CLAUDE",
		"OPENAI_BASE_URL":     "http://127.0.0.1:18080/https/api.openai.com/v1",
		"OPENAI_API_KEY":      "PHANTOM_LLM_KEY",
		"DEEPSEEK_BASE_URL":   "http://127.0.0.1:18080/https/api.deepseek.com/v1",
		"DEEPSEEK_API_KEY":    "PHANTOM_LLM_KEY",
		"CUSTOM_KEY":          "custom-val",
	}
	for k, wantVal := range want {
		if got := kv[k]; got != wantVal {
			t.Fatalf("PhantomEnv[%q] = %q, want %q", k, got, wantVal)
		}
	}
}
