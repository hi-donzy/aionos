package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hi-donzy/aionos/internal/remote"
)

func TestMCPStdioInitializeListAndCall(t *testing.T) {
	mockDaemon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/architecture" && r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"os":"AionOS","kernel":"Bole","version":"0.1.0","pairedRings":1}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer mockDaemon.Close()

	srv := &Server{Client: remote.NewClient(mockDaemon.URL)}
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"bole_status","arguments":{}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.ServeStdio(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatalf("ServeStdio error: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 JSON-RPC responses (notification ignored), got %d: %s", len(lines), out.String())
	}

	var listResp struct {
		Result struct {
			Tools []struct{ Name string } `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &listResp); err != nil || len(listResp.Result.Tools) != 8 {
		t.Fatalf("expected 8 Spine MCP tools, got %d (err=%v)", len(listResp.Result.Tools), err)
	}

	for _, tool := range listResp.Result.Tools {
		if tool.Name == "sandbox_apply" || tool.Name == "bole_collapse" || strings.HasPrefix(tool.Name, "sandbox_") {
			t.Fatalf("forbidden tool exposed in MCP tools/list: %s", tool.Name)
		}
	}

	if !strings.Contains(lines[2], "AionOS") {
		t.Fatalf("expected bole_status response to contain AionOS, got %s", lines[2])
	}
}
