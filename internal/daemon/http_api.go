package daemon

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/hi-donzy/aionos/internal/kernel"
	"github.com/hi-donzy/aionos/internal/pqc"
	"github.com/hi-donzy/aionos/internal/proxy"
	"github.com/hi-donzy/aionos/internal/ui"
)

// NewHTTPHandler exposes endpoints without token authentication (useful for local tests).
func NewHTTPHandler(mgr *Manager) http.Handler {
	return NewHTTPHandlerWithAuth(mgr, "")
}

// NewHTTPHandlerWithAuth exposes E2B-compatible and native AIOS endpoints protected by Bearer/X-API-Key auth.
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

	// Remote workstation tar.gz upload (e.g. Windows agentvm.exe -> Linux mint agentvmd)
	mux.HandleFunc("/workspaces/upload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "use POST with application/gzip tar body")
			return
		}
		dir, count, err := mgr.UploadWorkspace(r.Body)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"repoDir": dir, "fileCount": count})
	})

	// Autonomous agent tasks: POST /tasks (async 202 default; ?sync=1 for sync), GET /tasks
	mux.HandleFunc("/tasks", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, mgr.Tasks.List())
		case http.MethodPost:
			var req TaskRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
				return
			}
			if r.URL.Query().Get("sync") == "1" {
				res, err := mgr.RunTask(r.Context(), req)
				if err != nil {
					writeError(w, http.StatusInternalServerError, err.Error())
					return
				}
				writeJSON(w, http.StatusOK, res)
				return
			}
			rec, err := mgr.StartTaskAsync(req)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(w, http.StatusAccepted, rec)
		default:
			writeError(w, http.StatusMethodNotAllowed, "use GET or POST")
		}
	})

	// Per-task status & live SSE progress stream: GET /tasks/{id}, GET /tasks/{id}/events
	mux.HandleFunc("/tasks/", func(w http.ResponseWriter, r *http.Request) {
		trimmed := strings.TrimPrefix(r.URL.Path, "/tasks/")
		parts := strings.Split(strings.Trim(trimmed, "/"), "/")
		if len(parts) == 0 || parts[0] == "" {
			writeError(w, http.StatusNotFound, "missing taskID")
			return
		}
		taskID := parts[0]
		if len(parts) == 1 && r.Method == http.MethodGet {
			rec, err := mgr.Tasks.Get(taskID)
			if err != nil {
				writeDomainErr(w, err)
				return
			}
			writeJSON(w, http.StatusOK, rec)
			return
		}
		if len(parts) == 2 && parts[1] == "events" && r.Method == http.MethodGet {
			history, ch, unsub, err := mgr.Tasks.Subscribe(taskID)
			if err != nil {
				writeDomainErr(w, err)
				return
			}
			defer unsub()

			flusher, ok := w.(http.Flusher)
			if !ok {
				writeError(w, http.StatusInternalServerError, "streaming unsupported")
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("Connection", "keep-alive")

			sendEv := func(ev TaskEvent) {
				b, _ := json.Marshal(ev)
				_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
				flusher.Flush()
			}
			for _, ev := range history {
				sendEv(ev)
			}
			if rec, err := mgr.Tasks.Get(taskID); err == nil && rec.Status != "running" {
				return
			}
			for {
				select {
				case <-r.Context().Done():
					return
				case ev := <-ch:
					sendEv(ev)
					if ev.Kind == "ready" || ev.Kind == "failed" {
						return
					}
				}
			}
		}
		writeError(w, http.StatusNotFound, "unknown task route")
	})

	// Durable WAL transaction audit log: GET /transactions
	mux.HandleFunc("/transactions", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "use GET")
			return
		}
		if mgr.WAL == nil {
			writeJSON(w, http.StatusOK, []any{})
			return
		}
		list, err := mgr.WAL.List()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, list)
	})

	// Real-time human-in-the-loop egress approval queue:
	//   GET  /approvals
	//   POST /approvals/{id}/decide  {"allow": true|false}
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
		if len(parts) != 2 || parts[1] != "decide" {
			writeError(w, http.StatusNotFound, "expected /approvals/{id}/decide")
			return
		}
		var req struct {
			Allow bool `json:"allow"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		if err := mgr.Approvals.Decide(parts[0], req.Allow); err != nil {
			writeDomainErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": parts[0], "allowed": req.Allow})
	})

	// E2B-compatible collection routes: GET /sandboxes, POST /sandboxes
	mux.HandleFunc("/sandboxes", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, mgr.List())
		case http.MethodPost:
			var req CreateRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
				return
			}
			info, err := mgr.Create(r.Context(), req)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			writeJSON(w, http.StatusCreated, info)
		default:
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	})

	// Per-sandbox routes:
	//   GET    /sandboxes/{id}
	//   DELETE /sandboxes/{id}
	//   POST   /sandboxes/{id}/commands
	//   GET    /sandboxes/{id}/files?path=...
	//   POST   /sandboxes/{id}/files?path=...
	//   POST   /sandboxes/{id}/fork
	//   POST   /sandboxes/{id}/verify
	//   POST   /sandboxes/{id}/apply
	mux.HandleFunc("/sandboxes/", func(w http.ResponseWriter, r *http.Request) {
		trimmed := strings.TrimPrefix(r.URL.Path, "/sandboxes/")
		parts := strings.Split(strings.Trim(trimmed, "/"), "/")
		if len(parts) == 0 || parts[0] == "" {
			writeError(w, http.StatusNotFound, "missing sandboxID")
			return
		}
		id := parts[0]

		if len(parts) == 1 {
			switch r.Method {
			case http.MethodGet:
				info, err := mgr.Get(id)
				if err != nil {
					writeDomainErr(w, err)
					return
				}
				writeJSON(w, http.StatusOK, info)
			case http.MethodDelete:
				if err := mgr.Delete(r.Context(), id); err != nil {
					writeDomainErr(w, err)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			default:
				writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			}
			return
		}

		action := parts[1]
		switch action {
		case "commands":
			if r.Method != http.MethodPost {
				writeError(w, http.StatusMethodNotAllowed, "use POST")
				return
			}
			var req struct {
				Cmd string `json:"cmd"`
				Cwd string `json:"cwd,omitempty"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Cmd) == "" {
				writeError(w, http.StatusBadRequest, "missing cmd in JSON body")
				return
			}
			res, err := mgr.Exec(r.Context(), id, req.Cmd, req.Cwd)
			if err != nil {
				writeDomainErr(w, err)
				return
			}
			writeJSON(w, http.StatusOK, res)

		case "files":
			path := r.URL.Query().Get("path")
			if strings.TrimSpace(path) == "" {
				writeError(w, http.StatusBadRequest, "missing ?path= query parameter")
				return
			}
			switch r.Method {
			case http.MethodGet:
				data, err := mgr.ReadFile(id, path)
				if err != nil {
					writeDomainErr(w, err)
					return
				}
				w.Header().Set("Content-Type", "application/octet-stream")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(data)
			case http.MethodPost, http.MethodPut:
				if err := mgr.WriteFile(id, path, r.Body); err != nil {
					writeDomainErr(w, err)
					return
				}
				writeJSON(w, http.StatusOK, map[string]string{"status": "written", "path": path})
			default:
				writeError(w, http.StatusMethodNotAllowed, "use GET or POST")
			}

		case "pause":
			if r.Method != http.MethodPost {
				writeError(w, http.StatusMethodNotAllowed, "use POST")
				return
			}
			info, err := mgr.Pause(r.Context(), id)
			if err != nil {
				writeDomainErr(w, err)
				return
			}
			writeJSON(w, http.StatusOK, info)

		case "resume":
			if r.Method != http.MethodPost {
				writeError(w, http.StatusMethodNotAllowed, "use POST")
				return
			}
			info, err := mgr.Resume(r.Context(), id)
			if err != nil {
				writeDomainErr(w, err)
				return
			}
			writeJSON(w, http.StatusOK, info)

		case "fork":
			if r.Method != http.MethodPost {
				writeError(w, http.StatusMethodNotAllowed, "use POST")
				return
			}
			child, err := mgr.Fork(r.Context(), id)
			if err != nil {
				writeDomainErr(w, err)
				return
			}
			writeJSON(w, http.StatusCreated, child)

		case "diff":
			if r.Method != http.MethodGet {
				writeError(w, http.StatusMethodNotAllowed, "use GET")
				return
			}
			diffs, err := mgr.Diff(r.Context(), id)
			if err != nil {
				writeDomainErr(w, err)
				return
			}
			writeJSON(w, http.StatusOK, diffs)

		case "export":
			if r.Method != http.MethodGet {
				writeError(w, http.StatusMethodNotAllowed, "use GET")
				return
			}
			exp, err := mgr.ExportCleanDelta(id)
			if err != nil {
				writeDomainErr(w, err)
				return
			}
			writeJSON(w, http.StatusOK, exp)

		case "verify":
			if r.Method != http.MethodPost {
				writeError(w, http.StatusMethodNotAllowed, "use POST")
				return
			}
			var req struct {
				ProbeCmd string `json:"probeCmd,omitempty"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			resp, err := mgr.Verify(r.Context(), id, req.ProbeCmd)
			if err != nil {
				writeDomainErr(w, err)
				return
			}
			writeJSON(w, http.StatusOK, resp)

		case "apply":
			if r.Method != http.MethodPost {
				writeError(w, http.StatusMethodNotAllowed, "use POST")
				return
			}
			var req struct {
				Approver       string `json:"approver,omitempty"`
				DeltaDigest    string `json:"deltaDigest"`
				ContractDigest string `json:"contractDigest"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeError(w, http.StatusBadRequest, "invalid JSON body")
				return
			}
			newRoot, err := mgr.Apply(r.Context(), id, req.Approver, req.DeltaDigest, req.ContractDigest)
			if err != nil {
				writeDomainErr(w, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]string{"status": "applied", "newRoot": string(newRoot)})

		default:
			writeError(w, http.StatusNotFound, "unknown sandbox action: "+action)
		}
	})

	// v2 7-Module Spine routes (/v2/architecture, /v2/rings, /v2/log, /v2/handoff, /v2/evolve, /v2/collapse)
	registerV2Routes(mux, mgr)

	// Embedded single-binary 5-Second Review Console UI (served at /, /app.js, /contract.js)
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

func writeDomainErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrSandboxNotFound), errors.Is(err, ErrTaskNotFound), errors.Is(err, proxy.ErrApprovalNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ErrNotVerified),
		errors.Is(err, kernel.ErrApprovalMismatch),
		errors.Is(err, kernel.ErrChecksFailed),
		errors.Is(err, kernel.ErrNonZeroResidual),
		errors.Is(err, kernel.ErrBaseRootMoved):
		writeError(w, http.StatusConflict, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, err.Error())
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
