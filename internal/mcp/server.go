package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/hi-donzy/aionos/internal/box"
	"github.com/hi-donzy/aionos/internal/core"
	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/remote"
	"github.com/hi-donzy/aionos/internal/ring"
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

// Server exposes the 7-Module Bole Spine proposal and inspection primitives as
// standard MCP JSON-RPC 2.0 tools over stdio.
//
// Sovereign boundary: this server intentionally exposes no collapse, signing,
// dispatch, cancellation, or connector-mutation tool. AI agents may propose,
// verify, race, hand off, compose, discard, inspect, and perform strictly
// proposal-only Gate observation/staging; only an out-of-band human Ring key
// can sign a Seal and commit to Base or release Point-A Gate obligations.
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
				"serverInfo":      map[string]string{"name": "bole-mcp", "version": "0.1.5"},
			},
		}
	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "tools/list":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"tools": toolDefinitions()}}
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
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

func decodeArgs(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	return json.Unmarshal(trimmed, dst)
}

func (s *Server) resolveRingID(ctx context.Context, explicit string) (string, error) {
	if id := strings.TrimSpace(explicit); id != "" {
		return id, nil
	}
	raw, err := s.Client.DoJSON(ctx, http.MethodGet, "/v2/rings", nil)
	if err != nil {
		return "", fmt.Errorf("query enrolled rings: %w", err)
	}
	var rings []ring.PublicIdentity
	if err := json.Unmarshal(raw, &rings); err != nil {
		return "", fmt.Errorf("decode /v2/rings: %w", err)
	}
	switch len(rings) {
	case 0:
		return "", fmt.Errorf("no Ring enrolled on boled; enroll a Ring before proposing")
	case 1:
		return rings[0].RingID, nil
	default:
		ids := make([]string, 0, len(rings))
		for _, r := range rings {
			ids = append(ids, r.RingID)
		}
		return "", fmt.Errorf("multiple Rings enrolled (%s); specify ringID explicitly", strings.Join(ids, ", "))
	}
}

func (s *Server) callTool(ctx context.Context, name string, rawArgs json.RawMessage) (string, bool) {
	var (
		raw []byte
		err error
	)

	switch name {
	case "bole_status":
		raw, err = s.Client.DoJSON(ctx, http.MethodGet, "/v2/architecture", nil)

	case "bole_pending":
		var args struct {
			RepoDir string `json:"repoDir"`
		}
		if err := decodeArgs(rawArgs, &args); err != nil {
			return "invalid arguments: " + err.Error(), true
		}
		if strings.TrimSpace(args.RepoDir) == "" {
			return "repoDir is required", true
		}
		raw, err = s.Client.DoJSON(ctx, http.MethodGet, "/v2/pending?repoDir="+url.QueryEscape(args.RepoDir), nil)

	case "bole_log":
		var args struct {
			RepoDir string `json:"repoDir"`
		}
		if err := decodeArgs(rawArgs, &args); err != nil {
			return "invalid arguments: " + err.Error(), true
		}
		if strings.TrimSpace(args.RepoDir) == "" {
			return "repoDir is required", true
		}
		raw, err = s.Client.DoJSON(ctx, http.MethodGet, "/v2/log?repoDir="+url.QueryEscape(args.RepoDir), nil)

	case "bole_evolve":
		var args struct {
			RepoDir         string   `json:"repoDir"`
			Command         string   `json:"command"`
			RingID          string   `json:"ringID"`
			BranchID        string   `json:"branchID"`
			ImageName       string   `json:"imageName"`
			Objective       string   `json:"objective"`
			RuleCmd         string   `json:"ruleCmd"`
			ExplicitNA      bool     `json:"explicitNA"`
			HighRisk        bool     `json:"highRisk"`
			ProtectedPaths  []string `json:"protectedPaths"`
			PinnedBasePaths []string `json:"pinnedBasePaths"`
			AllowedPrefixes []string `json:"allowedPrefixes"`
		}
		if err := decodeArgs(rawArgs, &args); err != nil {
			return "invalid arguments: " + err.Error(), true
		}
		if strings.TrimSpace(args.RepoDir) == "" || strings.TrimSpace(args.Command) == "" {
			return "repoDir and command are required", true
		}
		resolvedRing, ringErr := s.resolveRingID(ctx, args.RingID)
		if ringErr != nil {
			return ringErr.Error(), true
		}
		raw, err = s.Client.DoJSON(ctx, http.MethodPost, "/v2/evolve", map[string]any{
			"repo_dir":   args.RepoDir,
			"branch_id":  args.BranchID,
			"image_name": defaultStr(args.ImageName, "dev-alpine"),
			"command":    args.Command,
			"goal": ring.Goal{
				Objective:    defaultStr(args.Objective, args.Command),
				IssuedByRing: resolvedRing,
				HighRisk:     args.HighRisk,
				Quota:        box.DefaultQuota(),
				Rules: judge.RuleSuite{
					ID:              "mcp-rule",
					Command:         args.RuleCmd,
					ExplicitNA:      args.ExplicitNA,
					ProtectedPaths:  args.ProtectedPaths,
					PinnedBasePaths: args.PinnedBasePaths,
					AllowedPrefixes: args.AllowedPrefixes,
				},
			},
		})

	case "bole_race":
		var args struct {
			RepoDir          string   `json:"repoDir"`
			Commands         []string `json:"commands"`
			Command          string   `json:"command"`
			Count            int      `json:"count"`
			RingID           string   `json:"ringID"`
			ImageName        string   `json:"imageName"`
			Objective        string   `json:"objective"`
			RuleCmd          string   `json:"ruleCmd"`
			ExplicitNA       bool     `json:"explicitNA"`
			HighRisk         bool     `json:"highRisk"`
			KeepAllSurvivors bool     `json:"keepAllSurvivors"`
			FreezeWinner     bool     `json:"freezeWinner"`
			ProtectedPaths   []string `json:"protectedPaths"`
			PinnedBasePaths  []string `json:"pinnedBasePaths"`
			AllowedPrefixes  []string `json:"allowedPrefixes"`
		}
		if err := decodeArgs(rawArgs, &args); err != nil {
			return "invalid arguments: " + err.Error(), true
		}
		if strings.TrimSpace(args.RepoDir) == "" {
			return "repoDir is required", true
		}
		img := defaultStr(args.ImageName, "dev-alpine")
		var (
			candidates []core.RaceCandidate
			repCount   int
		)
		if len(args.Commands) > 0 {
			for _, cmd := range args.Commands {
				if strings.TrimSpace(cmd) == "" {
					return "commands entries must be non-empty", true
				}
				candidates = append(candidates, core.RaceCandidate{
					ImageName: img,
					Command:   cmd,
				})
			}
		} else if strings.TrimSpace(args.Command) != "" {
			count := args.Count
			if count <= 0 {
				count = 2
			}
			candidates = []core.RaceCandidate{{
				ImageName: img,
				Command:   args.Command,
			}}
			repCount = count
		} else {
			return "commands or command is required", true
		}
		resolvedRing, ringErr := s.resolveRingID(ctx, args.RingID)
		if ringErr != nil {
			return ringErr.Error(), true
		}
		raw, err = s.Client.DoJSON(ctx, http.MethodPost, "/v2/race", map[string]any{
			"repo_dir": args.RepoDir,
			"race": core.RaceRequest{
				Goal: ring.Goal{
					Objective:    defaultStr(args.Objective, candidates[0].Command),
					IssuedByRing: resolvedRing,
					HighRisk:     args.HighRisk,
					Quota:        box.DefaultQuota(),
					Rules: judge.RuleSuite{
						ID:              "mcp-race-rule",
						Command:         args.RuleCmd,
						ExplicitNA:      args.ExplicitNA,
						ProtectedPaths:  args.ProtectedPaths,
						PinnedBasePaths: args.PinnedBasePaths,
						AllowedPrefixes: args.AllowedPrefixes,
					},
				},
				Candidates:       candidates,
				Count:            repCount,
				KeepAllSurvivors: args.KeepAllSurvivors,
				FreezeWinner:     args.FreezeWinner,
			},
		})

	case "bole_handoff":
		var args struct {
			RepoDir     string `json:"repoDir"`
			GoalID      string `json:"goalID"`
			ToAgent     string `json:"toAgent"`
			ToClearance *int   `json:"toClearance"`
			FromAgent   string `json:"fromAgent"`
			NewBranchID string `json:"newBranchID"`
			ImageName   string `json:"imageName"`
			Command     string `json:"command"`
		}
		if err := decodeArgs(rawArgs, &args); err != nil {
			return "invalid arguments: " + err.Error(), true
		}
		if strings.TrimSpace(args.RepoDir) == "" || strings.TrimSpace(args.GoalID) == "" ||
			strings.TrimSpace(args.ToAgent) == "" || args.ToClearance == nil {
			return "repoDir, goalID, toAgent, and toClearance are required", true
		}
		raw, err = s.Client.DoJSON(ctx, http.MethodPost, "/v2/handoff", map[string]any{
			"repo_dir":      args.RepoDir,
			"goal_id":       args.GoalID,
			"from_agent":    args.FromAgent,
			"to_agent":      args.ToAgent,
			"to_clearance":  *args.ToClearance,
			"new_branch_id": args.NewBranchID,
			"image_name":    args.ImageName,
			"command":       args.Command,
		})

	case "bole_compose":
		var args struct {
			RepoDir        string    `json:"repoDir"`
			Branch1        string    `json:"branch1"`
			Branch2        string    `json:"branch2"`
			MergedBranchID string    `json:"mergedBranchID"`
			ReadSet1       *[]string `json:"readSet1"`
			ReadSet2       *[]string `json:"readSet2"`
		}
		if err := decodeArgs(rawArgs, &args); err != nil {
			return "invalid arguments: " + err.Error(), true
		}
		if strings.TrimSpace(args.RepoDir) == "" || strings.TrimSpace(args.Branch1) == "" || strings.TrimSpace(args.Branch2) == "" {
			return "repoDir, branch1, and branch2 are required", true
		}
		// Forward *[]string verbatim so omitted/null readSet1 or readSet2 stays nil
		// (using kernel-captured footprints when read_set_known=true, or failing closed
		// with ErrUnknownFootprint when read_set_known=false), while [] stays Known-empty.
		payload := struct {
			RepoDir        string    `json:"repo_dir"`
			Branch1        string    `json:"branch_1"`
			Branch2        string    `json:"branch_2"`
			MergedBranchID string    `json:"merged_branch_id,omitempty"`
			ReadSet1       *[]string `json:"read_set_1"`
			ReadSet2       *[]string `json:"read_set_2"`
		}{
			RepoDir:        args.RepoDir,
			Branch1:        args.Branch1,
			Branch2:        args.Branch2,
			MergedBranchID: args.MergedBranchID,
			ReadSet1:       args.ReadSet1,
			ReadSet2:       args.ReadSet2,
		}
		raw, err = s.Client.DoJSON(ctx, http.MethodPost, "/v2/compose", payload)

	case "bole_discard":
		var args struct {
			RepoDir  string `json:"repoDir"`
			BranchID string `json:"branchID"`
			Reason   string `json:"reason"`
		}
		if err := decodeArgs(rawArgs, &args); err != nil {
			return "invalid arguments: " + err.Error(), true
		}
		if strings.TrimSpace(args.RepoDir) == "" || strings.TrimSpace(args.BranchID) == "" {
			return "repoDir and branchID are required", true
		}
		raw, err = s.Client.DoJSON(ctx, http.MethodPost, "/v2/discard", map[string]any{
			"repo_dir":  args.RepoDir,
			"branch_id": args.BranchID,
			"reason":    args.Reason,
		})

	case "bole_gate_observe":
		var args struct {
			RepoDir   string `json:"repoDir"`
			BoxID     string `json:"boxID"`
			Connector string `json:"connector"`
			Target    string `json:"target"`
		}
		if err := decodeArgs(rawArgs, &args); err != nil {
			return "invalid arguments: " + err.Error(), true
		}
		if strings.TrimSpace(args.RepoDir) == "" || strings.TrimSpace(args.BoxID) == "" ||
			strings.TrimSpace(args.Connector) == "" || strings.TrimSpace(args.Target) == "" {
			return "repoDir, boxID, connector, and target are required", true
		}
		raw, err = s.Client.DoJSON(ctx, http.MethodPost, "/v2/gate/observe", map[string]any{
			"repo_dir":  args.RepoDir,
			"box_id":    args.BoxID,
			"connector": args.Connector,
			"target":    args.Target,
		})

	case "bole_gate_stage":
		var args struct {
			RepoDir   string          `json:"repoDir"`
			BoxID     string          `json:"boxID"`
			Connector string          `json:"connector"`
			Operation string          `json:"operation"`
			Target    string          `json:"target"`
			SlotKey   string          `json:"slotKey"`
			Payload   json.RawMessage `json:"payload"`
		}
		if err := decodeArgs(rawArgs, &args); err != nil {
			return "invalid arguments: " + err.Error(), true
		}
		if strings.TrimSpace(args.RepoDir) == "" || strings.TrimSpace(args.BoxID) == "" ||
			strings.TrimSpace(args.Connector) == "" || strings.TrimSpace(args.Operation) == "" ||
			strings.TrimSpace(args.Target) == "" {
			return "repoDir, boxID, connector, operation, and target are required", true
		}
		trimmedPayload := bytes.TrimSpace(args.Payload)
		if len(trimmedPayload) == 0 || bytes.Equal(trimmedPayload, []byte("null")) || !json.Valid(trimmedPayload) {
			return "payload must be a non-empty valid JSON value", true
		}
		raw, err = s.Client.DoJSON(ctx, http.MethodPost, "/v2/gate/stage", map[string]any{
			"repo_dir":  args.RepoDir,
			"box_id":    args.BoxID,
			"connector": args.Connector,
			"operation": args.Operation,
			"target":    args.Target,
			"slot_key":  args.SlotKey,
			"payload":   json.RawMessage(trimmedPayload),
		})

	default:
		return "unknown tool: " + name, true
	}

	if err != nil {
		return err.Error(), true
	}
	return string(raw), false
}

func defaultStr(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

func toolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "bole_status",
			"description": "Inspect live Bole Spine daemon architecture, isolation drivers, Judge mode, and paired Ring count.",
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			"name":        "bole_pending",
			"description": "List verified candidate branches awaiting out-of-band Ring Seal and pending Gate obligations for a workspace.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"repoDir"},
				"properties": map[string]any{
					"repoDir": map[string]string{"type": "string", "description": "Host workspace repository path on boled node"},
				},
			},
		},
		{
			"name":        "bole_log",
			"description": "Read the append-only Spine ledger entries (goals, scars, commits) for a workspace.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"repoDir"},
				"properties": map[string]any{
					"repoDir": map[string]string{"type": "string", "description": "Host workspace repository path on boled node"},
				},
			},
		},
		{
			"name":        "bole_evolve",
			"description": "Fork an isolated Box branch from Base, run a command, and verify in an offline clean-room Judge to produce a Proof awaiting Ring Seal (never commits to Base).",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"repoDir", "command"},
				"properties": map[string]any{
					"repoDir":    map[string]string{"type": "string", "description": "Host workspace repository path on boled node"},
					"command":    map[string]string{"type": "string", "description": "Shell command to execute inside the isolated Box branch"},
					"ringID":     map[string]string{"type": "string", "description": "Enrolled Ring ID (auto-selected when exactly one Ring is enrolled)"},
					"branchID":   map[string]string{"type": "string", "description": "Optional branch identifier"},
					"imageName":  map[string]string{"type": "string", "description": "Read-only image layer name (default dev-alpine)"},
					"objective":  map[string]string{"type": "string", "description": "Goal description (defaults to command)"},
					"ruleCmd":    map[string]string{"type": "string", "description": "Clean-room verification command run by offline Judge"},
					"explicitNA": map[string]string{"type": "boolean", "description": "Explicitly opt out of mandatory clean-room check command"},
					"highRisk":   map[string]string{"type": "boolean", "description": "Require hardware KVM MicroVM isolation"},
					"protectedPaths": map[string]any{
						"type":        "array",
						"items":       map[string]string{"type": "string"},
						"description": "Protected file paths, directories, or glob patterns that Box may not modify or delete",
					},
					"pinnedBasePaths": map[string]any{
						"type":        "array",
						"items":       map[string]string{"type": "string"},
						"description": "Clean-room Base paths protected from mutation and re-overlaid verbatim before running ruleCmd",
					},
					"allowedPrefixes": map[string]any{
						"type":        "array",
						"items":       map[string]string{"type": "string"},
						"description": "Optional path prefixes bounding permitted mutations (outside paths count as residuals)",
					},
				},
			},
		},
		{
			"name":        "bole_race",
			"description": "Run competing isolated Box branches in parallel, verify each with offline Judge, prune failures into Scars, and keep surviving candidate Proof(s) awaiting Ring Seal.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"repoDir"},
				"properties": map[string]any{
					"repoDir": map[string]string{"type": "string", "description": "Host workspace repository path on boled node"},
					"commands": map[string]any{
						"type":        "array",
						"items":       map[string]string{"type": "string"},
						"description": "Distinct competing candidate commands to execute in parallel",
					},
					"command":          map[string]string{"type": "string", "description": "Single command replicated across count parallel branches (used when commands is omitted)"},
					"count":            map[string]string{"type": "integer", "description": "Parallel branch count for command replication (default 2)"},
					"ringID":           map[string]string{"type": "string", "description": "Enrolled Ring ID (auto-selected when exactly one Ring is enrolled)"},
					"imageName":        map[string]string{"type": "string", "description": "Read-only image layer name (default dev-alpine)"},
					"objective":        map[string]string{"type": "string", "description": "Goal description (defaults to first command)"},
					"ruleCmd":          map[string]string{"type": "string", "description": "Clean-room verification command run by offline Judge"},
					"explicitNA":       map[string]string{"type": "boolean", "description": "Explicitly opt out of mandatory clean-room check command"},
					"highRisk":         map[string]string{"type": "boolean", "description": "Require hardware KVM MicroVM isolation"},
					"keepAllSurvivors": map[string]string{"type": "boolean", "description": "Keep all clean-room survivors instead of pruning surplus branches"},
					"freezeWinner":     map[string]string{"type": "boolean", "description": "Freeze surviving Box(es) while awaiting Ring Seal"},
					"protectedPaths": map[string]any{
						"type":        "array",
						"items":       map[string]string{"type": "string"},
						"description": "Protected file paths, directories, or glob patterns that Box may not modify or delete",
					},
					"pinnedBasePaths": map[string]any{
						"type":        "array",
						"items":       map[string]string{"type": "string"},
						"description": "Clean-room Base paths protected from mutation and re-overlaid verbatim before running ruleCmd",
					},
					"allowedPrefixes": map[string]any{
						"type":        "array",
						"items":       map[string]string{"type": "string"},
						"description": "Optional path prefixes bounding permitted mutations (outside paths count as residuals)",
					},
				},
			},
		},
		{
			"name":        "bole_handoff",
			"description": "Transfer a bound Goal to another agent at a specified clearance level without resetting quota, taint watermark, or ledger scars.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"repoDir", "goalID", "toAgent", "toClearance"},
				"properties": map[string]any{
					"repoDir":     map[string]string{"type": "string", "description": "Host workspace repository path on boled node"},
					"goalID":      map[string]string{"type": "string", "description": "Bound goal identifier to hand off"},
					"toAgent":     map[string]string{"type": "string", "description": "Target agent identifier"},
					"toClearance": map[string]string{"type": "integer", "description": "Clearance level for target agent"},
					"fromAgent":   map[string]string{"type": "string", "description": "Source agent identifier"},
					"newBranchID": map[string]string{"type": "string", "description": "Optional branch identifier for the new agent"},
					"imageName":   map[string]string{"type": "string", "description": "Read-only image layer name"},
					"command":     map[string]string{"type": "string", "description": "Optional command to execute and verify immediately after handoff"},
				},
			},
		},
		{
			"name":        "bole_compose",
			"description": "Compose two verified candidate branches with disjoint read footprints into a single verified composite candidate awaiting fresh Ring Seal. Uses kernel-captured footprints automatically when read_set_known=true.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"repoDir", "branch1", "branch2"},
				"properties": map[string]any{
					"repoDir":        map[string]string{"type": "string", "description": "Host workspace repository path on boled node"},
					"branch1":        map[string]string{"type": "string", "description": "First verified candidate branch ID"},
					"branch2":        map[string]string{"type": "string", "description": "Second verified candidate branch ID"},
					"mergedBranchID": map[string]string{"type": "string", "description": "Optional identifier for the composed candidate branch"},
					"readSet1": map[string]any{
						"type":        "array",
						"items":       map[string]string{"type": "string"},
						"description": "Optional when Box captured read_set_known=true (unioned with kernel-observed reads if provided); required when read_set_known=false (fails closed with ErrUnknownFootprint if omitted/null; use [] if none)",
					},
					"readSet2": map[string]any{
						"type":        "array",
						"items":       map[string]string{"type": "string"},
						"description": "Optional when Box captured read_set_known=true (unioned with kernel-observed reads if provided); required when read_set_known=false (fails closed with ErrUnknownFootprint if omitted/null; use [] if none)",
					},
				},
			},
		},
		{
			"name":        "bole_discard",
			"description": "Discard a pending candidate branch and optionally record a Scar reason in the Spine ledger.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"repoDir", "branchID"},
				"properties": map[string]any{
					"repoDir":  map[string]string{"type": "string", "description": "Host workspace repository path on boled node"},
					"branchID": map[string]string{"type": "string", "description": "Pending candidate branch ID to discard"},
					"reason":   map[string]string{"type": "string", "description": "Optional rejection reason recorded in ledger"},
				},
			},
		},
		{
			"name":        "bole_gate_observe",
			"description": "Read external data through a host-side Gate connector (zero raw credentials in agent). Automatically raises the Box taint watermark on the Bole Spine.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"repoDir", "boxID", "connector", "target"},
				"properties": map[string]any{
					"repoDir":   map[string]string{"type": "string", "description": "Host workspace repository path on boled node"},
					"boxID":     map[string]string{"type": "string", "description": "Box identifier whose taint watermark is raised on observation"},
					"connector": map[string]string{"type": "string", "description": "Registered Gate connector name"},
					"target":    map[string]string{"type": "string", "description": "Connector-specific read target"},
				},
			},
		},
		{
			"name":        "bole_gate_stage",
			"description": "Stage an external write Draft into the pre-Point-A Gate Outbox (e.g. git push, ssh exec, email send). Proposal-only: staged drafts cannot execute or cross Point-A without an out-of-band human Ring Seal (/v2/collapse).",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"repoDir", "boxID", "connector", "operation", "target", "payload"},
				"properties": map[string]any{
					"repoDir":   map[string]string{"type": "string", "description": "Host workspace repository path on boled node"},
					"boxID":     map[string]string{"type": "string", "description": "Box identifier proposing the external write Draft"},
					"connector": map[string]string{"type": "string", "description": "Registered Gate connector name"},
					"operation": map[string]string{"type": "string", "description": "Connector operation name (e.g. push, exec, send)"},
					"target":    map[string]string{"type": "string", "description": "Connector-specific target"},
					"slotKey":   map[string]string{"type": "string", "description": "Optional idempotency slot key for pre-Point-A Outbox deduplication"},
					"payload": map[string]any{
						"type":        "object",
						"description": "Connector-specific JSON payload for the staged external write Draft",
					},
				},
			},
		},
	}
}
