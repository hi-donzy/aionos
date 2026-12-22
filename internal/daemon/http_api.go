package daemon

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/hi-donzy/aionos/internal/pqc"
	"github.com/hi-donzy/aionos/internal/proxy"
)

// AuthConfig configures split HTTP Bearer / X-API-Key authentication.
// AdminToken grants full sovereign/operator access.
// AgentToken (optional, requires AdminToken) grants access exclusively to
// read-only inspection and sandboxed proposal routes on the Agent allowlist.
type AuthConfig struct {
	AdminToken string
	AgentToken string
}

// Validate enforces fail-closed token configuration invariants.
func (c AuthConfig) Validate() error {
	if c.AdminToken != strings.TrimSpace(c.AdminToken) {
		return errors.New("daemon: admin token must not have leading or trailing whitespace")
	}
	if c.AgentToken != strings.TrimSpace(c.AgentToken) {
		return errors.New("daemon: agent token must not have leading or trailing whitespace")
	}
	if c.AgentToken != "" && c.AdminToken == "" {
		return errors.New("daemon: agent token requires admin token to be configured")
	}
	if c.AdminToken != "" && c.AgentToken != "" && constantTimeTokenMatch(c.AdminToken, c.AgentToken) {
		return errors.New("daemon: agent token must not equal admin token")
	}
	return nil
}

// NewHTTPHandler exposes endpoints without token authentication (useful for local tests).
func NewHTTPHandler(mgr *Manager) http.Handler {
	return NewHTTPHandlerWithAuth(mgr, "")
}

// NewHTTPHandlerWithAuth exposes Bole Spine (/v2/*), egress approvals, and health endpoints
// protected by a single Admin Bearer / X-API-Key token.
func NewHTTPHandlerWithAuth(mgr *Manager, authToken string) http.Handler {
	trimmed := strings.TrimSpace(authToken)
	if authToken != "" && trimmed == "" {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeError(w, http.StatusInternalServerError, "admin token must not be whitespace-only")
		})
	}
	h, err := NewHTTPHandlerWithAuthConfig(mgr, AuthConfig{AdminToken: trimmed})
	if err != nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeError(w, http.StatusInternalServerError, err.Error())
		})
	}
	return h
}

// NewHTTPHandlerWithAuthConfig exposes Bole Spine (/v2/*), egress approvals, and health endpoints
// protected by fail-closed split Admin/Agent Bearer / X-API-Key authentication.
func NewHTTPHandlerWithAuthConfig(mgr *Manager, cfg AuthConfig) (http.Handler, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if mgr.V2 == nil {
		if err := mgr.InitV2(); err != nil {
			return nil, err
		}
	}

	mux := http.NewServeMux()

	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		info := map[string]any{
			"status":         "ok",
			"authRequired":   cfg.AdminToken != "",
			"agentTokenAuth": cfg.AgentToken != "",
		}
		if mgr.Signer != nil {
			info["authorityKeyID"] = mgr.Signer.KeyID
			info["signatureAlgorithm"] = pqc.AlgorithmHybridEd25519MLDSA65
		}
		writeJSON(w, http.StatusOK, info)
	})

	// Real-time human-in-the-loop egress approval queue (used by MicroVMDriver):
	//   GET  /approvals
	//   POST /approvals/{id}/approve
	//   POST /approvals/{id}/deny
	//   POST /approvals/{id}/decide   {"allow": true|false}
	mux.HandleFunc("/approvals", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "use GET")
			return
		}
		writeJSON(w, http.StatusOK, mgr.Approvals.Pending())
	})
	mux.HandleFunc("/approvals/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "use POST")
			return
		}
		trimmed := strings.TrimPrefix(r.URL.Path, "/approvals/")
		parts := strings.Split(strings.Trim(trimmed, "/"), "/")
		if len(parts) != 2 || parts[0] == "" {
			writeError(w, http.StatusNotFound, "expected /approvals/{id}/{approve|deny|decide}")
			return
		}
		var allow bool
		switch parts[1] {
		case "approve":
			allow = true
		case "deny":
			allow = false
		case "decide":
			var req struct {
				Allow bool `json:"allow"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeError(w, http.StatusBadRequest, "invalid JSON body")
				return
			}
			allow = req.Allow
		default:
			writeError(w, http.StatusNotFound, "expected /approvals/{id}/{approve|deny|decide}")
			return
		}
		if err := mgr.Approvals.Decide(parts[0], allow); err != nil {
			if errors.Is(err, proxy.ErrApprovalNotFound) {
				writeError(w, http.StatusNotFound, err.Error())
				return
			}
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": parts[0], "allowed": allow})
	})

	// 7-Module Bole Spine routes (/v2/*)
	registerV2Routes(mux, mgr)

	// Minimal headless root status endpoint
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "use GET")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{
			"service": "boled",
			"status":  "ok",
		})
	})

	return withCORS(withSplitBearerAuth(mux, cfg)), nil
}

func constantTimeTokenMatch(provided, expected string) bool {
	if expected == "" || len(provided) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

// isAgentAllowedRoute implements a strict fail-closed default-Admin route allowlist
// for Agent/proposal tokens. Any route or method not explicitly listed here requires AdminToken.
func isAgentAllowedRoute(method, path string) bool {
	switch method {
	case http.MethodGet:
		switch path {
		case "/health",
			"/v2/architecture",
			"/v2/rings",
			"/v2/branches",
			"/v2/pending",
			"/v2/diff",
			"/v2/log",
			"/v2/handoff":
			return true
		}
	case http.MethodPost:
		switch path {
		case "/v2/evolve",
			"/v2/verify",
			"/v2/race",
			"/v2/compose",
			"/v2/handoff",
			"/v2/discard",
			"/v2/gate/observe",
			"/v2/gate/stage",
			"/v2/gate/sessions":
			return true
		}
	case http.MethodDelete:
		switch path {
		case "/v2/gate/sessions":
			return true
		}
	}
	return false
}

func withSplitBearerAuth(next http.Handler, cfg AuthConfig) http.Handler {
	if cfg.AdminToken == "" && cfg.AgentToken == "" {
		return next
	}
	cfgInvalid := cfg.Validate() != nil
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Allow CORS preflight and public health check.
		p := r.URL.Path
		if r.Method == http.MethodOptions ||
			((r.Method == http.MethodGet || r.Method == http.MethodHead) && p == "/health") {
			next.ServeHTTP(w, r)
			return
		}
		if cfgInvalid {
			writeError(w, http.StatusInternalServerError, "misconfigured authentication policy")
			return
		}

		provided := ""
		if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
			provided = strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		} else if k := r.Header.Get("X-API-Key"); k != "" {
			provided = strings.TrimSpace(k)
		} else if q := r.URL.Query().Get("token"); q != "" {
			provided = strings.TrimSpace(q)
		}

		isAdmin := constantTimeTokenMatch(provided, cfg.AdminToken)
		isAgent := constantTimeTokenMatch(provided, cfg.AgentToken)
		if !isAdmin && !isAgent {
			writeError(w, http.StatusUnauthorized, "unauthorized: valid Bearer token or X-API-Key required")
			return
		}
		if isAgent && !isAdmin && !isAgentAllowedRoute(r.Method, p) {
			writeError(w, http.StatusForbidden, "forbidden: admin token required for this endpoint")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-API-Key, Authorization")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
