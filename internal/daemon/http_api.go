package daemon

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/hi-donzy/aionos/internal/pqc"
	"github.com/hi-donzy/aionos/internal/proxy"
	"github.com/hi-donzy/aionos/internal/ui"
)

// NewHTTPHandler exposes endpoints without token authentication (useful for local tests).
func NewHTTPHandler(mgr *Manager) http.Handler {
	return NewHTTPHandlerWithAuth(mgr, "")
}

// NewHTTPHandlerWithAuth exposes Bole Spine (/v2/*), egress approvals, health, and embedded UI endpoints
// protected by Bearer / X-API-Key authentication.
func NewHTTPHandlerWithAuth(mgr *Manager, authToken string) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		info := map[string]any{"status": "ok", "authRequired": authToken != ""}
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

	// Embedded single-binary Sovereign Ring Console UI
	mux.Handle("/", ui.Handler())

	return withCORS(withBearerAuth(mux, authToken))
}

func withBearerAuth(next http.Handler, token string) http.Handler {
	if token == "" {
		return next
	}
	expected := []byte(token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Allow public health check and static UI shell so browser can prompt for token.
		p := r.URL.Path
		if r.Method == http.MethodOptions || p == "/health" || p == "/" || p == "/index.html" || p == "/app.js" || p == "/contract.js" || p == "/ring_crypto.js" {
			next.ServeHTTP(w, r)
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

		if len(provided) != len(expected) || subtle.ConstantTimeCompare([]byte(provided), expected) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized: valid Bearer token or X-API-Key required")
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
