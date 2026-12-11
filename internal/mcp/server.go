package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/hi-donzy/aionos/internal/remote"
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Server exposes agentvmd MicroVM primitives as standard MCP JSON-RPC 2.0 tools over stdio.
// Compatible with Paseo, Claude Code, Codex, Pi, and any MCP client.
type Server struct {
	Client *remote.Client
}

// ServeStdio reads newline-delimited JSON-RPC 2.0 requests from in and writes responses to out.
func (s *Server) ServeStdio(ctx context.Context, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	enc := json.NewEncoder(out)

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
			})
			continue
		}

		// JSON-RPC notifications have no id and require no reply.
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue
		}

		resp := s.handle(ctx, req)
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func (s *Server) handle(ctx context.Context, req rpcRequest) rpcResponse {
	switch req.Method {
	case "initialize":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]string{"name": "agentvm-mcp", "version": "0.9.0"},
			},
		}
	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "tools/list":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"tools": toolDefinitions()}}
	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: err.Error()}}
		}
		text, isErr := s.callTool(ctx, params.Name, params.Arguments)
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"isError": isErr,
				"content": []map[string]string{{"type": "text", "text": text}},
			},
		}
	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: "method not found: " + req.Method},
		}
	}
}

func (s *Server) callTool(ctx context.Context, name string, args map[string]any) (string, bool) {
	str := func(k string) string {
		if v, ok := args[k]; ok && v != nil {
			return fmt.Sprint(v)
		}
		return ""
	}

	var (
		raw []byte
		err error
	)
	switch name {
	case "sandbox_create":
		raw, err = s.Client.DoJSON(ctx, http.MethodPost, "/sandboxes", map[string]any{
			"templateID": defaultStr(str("templateID"), "dev-alpine"),
			"repoDir":    str("repoDir"),
		})
	case "sandbox_list":
		raw, err = s.Client.DoJSON(ctx, http.MethodGet, "/sandboxes", nil)
	case "sandbox_exec":
		raw, err = s.Client.DoJSON(ctx, http.MethodPost, "/sandboxes/"+str("sandboxID")+"/commands", map[string]any{
			"cmd": str("cmd"),
			"cwd": str("cwd"),
		})
	case "sandbox_fork":
		raw, err = s.Client.DoJSON(ctx, http.MethodPost, "/sandboxes/"+str("sandboxID")+"/fork", nil)
	case "sandbox_pause":
		raw, err = s.Client.DoJSON(ctx, http.MethodPost, "/sandboxes/"+str("sandboxID")+"/pause", nil)
	case "sandbox_resume":
		raw, err = s.Client.DoJSON(ctx, http.MethodPost, "/sandboxes/"+str("sandboxID")+"/resume", nil)
	case "sandbox_verify":
		raw, err = s.Client.DoJSON(ctx, http.MethodPost, "/sandboxes/"+str("sandboxID")+"/verify", map[string]any{
			"probeCmd": str("probeCmd"),
		})
	case "sandbox_diff":
		raw, err = s.Client.DoJSON(ctx, http.MethodGet, "/sandboxes/"+str("sandboxID")+"/diff", nil)
	case "sandbox_apply":
		raw, err = s.Client.DoJSON(ctx, http.MethodPost, "/sandboxes/"+str("sandboxID")+"/apply", map[string]any{
			"approver":       defaultStr(str("approver"), "mcp-client"),
			"deltaDigest":    str("deltaDigest"),
			"contractDigest": str("contractDigest"),
		})
	case "sandbox_delete":
		raw, err = s.Client.DoJSON(ctx, http.MethodDelete, "/sandboxes/"+str("sandboxID"), nil)
		if err == nil && len(raw) == 0 {
			raw = []byte(`{"status":"deleted"}`)
		}
	default:
		return "unknown tool: " + name, true
	}

	if err != nil {
		return err.Error(), true
	}
	return string(raw), false
}

func defaultStr(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

func toolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "sandbox_create",
			"description": "Launch a hardware-isolated Linux KVM MicroVM sandbox over an optional host repoDir.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"repoDir":    map[string]string{"type": "string", "description": "Host repo path on agentvmd node (empty for ephemeral)"},
					"templateID": map[string]string{"type": "string", "description": "Template name (default dev-alpine)"},
				},
			},
		},
		{
			"name":        "sandbox_list",
			"description": "List all active/paused MicroVM sandboxes and their parent fork tree.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "sandbox_exec",
			"description": "Execute a shell command inside a MicroVM over AF_VSOCK (auto-resumes if paused).",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"sandboxID", "cmd"},
				"properties": map[string]any{
					"sandboxID": map[string]string{"type": "string"},
					"cmd":       map[string]string{"type": "string"},
					"cwd":       map[string]string{"type": "string"},
				},
			},
		},
		{
			"name":        "sandbox_fork",
			"description": "Fork a running sandbox's CoW changes into a parallel hardware MicroVM.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"sandboxID"},
				"properties": map[string]any{
					"sandboxID": map[string]string{"type": "string"},
				},
			},
		},
		{
			"name":        "sandbox_pause",
			"description": "Snapshot MicroVM RAM to disk and hibernate to 0 CPU / 0 RAM.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"sandboxID"},
				"properties": map[string]any{
					"sandboxID": map[string]string{"type": "string"},
				},
			},
		},
		{
			"name":        "sandbox_resume",
			"description": "Restore a paused MicroVM from memory snapshot in ~80ms.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"sandboxID"},
				"properties": map[string]any{
					"sandboxID": map[string]string{"type": "string"},
				},
			},
		},
		{
			"name":        "sandbox_verify",
			"description": "Run clean-room reconstruction and deterministic probe to produce a 5-Second State Contract.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"sandboxID"},
				"properties": map[string]any{
					"sandboxID": map[string]string{"type": "string"},
					"probeCmd":  map[string]string{"type": "string"},
				},
			},
		},
		{
			"name":        "sandbox_diff",
			"description": "Get unified line-by-line diffs of projected changes inside a sandbox.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"sandboxID"},
				"properties": map[string]any{
					"sandboxID": map[string]string{"type": "string"},
				},
			},
		},
		{
			"name":        "sandbox_apply",
			"description": "Atomically commit a clean-room-verified sandbox to the host repository.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"sandboxID", "deltaDigest", "contractDigest"},
				"properties": map[string]any{
					"sandboxID":      map[string]string{"type": "string"},
					"deltaDigest":    map[string]string{"type": "string"},
					"contractDigest": map[string]string{"type": "string"},
					"approver":       map[string]string{"type": "string"},
				},
			},
		},
		{
			"name":        "sandbox_delete",
			"description": "Rewind, discard CoW changes, and terminate a MicroVM sandbox.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"sandboxID"},
				"properties": map[string]any{
					"sandboxID": map[string]string{"type": "string"},
				},
			},
		},
	}
}
