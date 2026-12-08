// Package api is Cairn's REST API. The CLI, SDKs, MCP server and tests all
// talk to the engine through it.
//
//	GET    /healthz
//	GET    /metrics                         Prometheus metrics
//	GET    /v1/info
//	GET    /v1/storage                      disk used by workspaces, saves and templates; space left
//	POST   /v1/workspaces                   create
//	GET    /v1/workspaces                   list
//	GET    /v1/workspaces/{id}              get
//	DELETE /v1/workspaces/{id}              delete (saves are kept)
//	POST   /v1/workspaces/{id}/exec         run a command ({"stream": true} for live NDJSON output)
//	POST   /v1/workspaces/{id}/previews     a link that opens a port in the workspace {"port": 3000}
//	PUT    /v1/workspaces/{id}/files?path=  write a file (body is the content)
//	GET    /v1/workspaces/{id}/files?path=  read a file
//	POST   /v1/workspaces/{id}/saves        save {"kind": "quick" | "full"}
//	GET    /v1/workspaces/{id}/saves        list saves
//	GET    /v1/saves/{id}                   get a save
//	POST   /v1/saves/{id}/resume            restore the workspace to this save
//	POST   /v1/saves/{id}/copies            copy {"count": n}
//	DELETE /v1/saves/{id}                   delete (recoverable until purge_after)
//
// Create, save and copy accept an Idempotency-Key header and are then safe to
// retry: the engine returns the original result, even after a crash.
//
//	POST   /v1/saves/{id}/undelete          bring back a deleted save
//	POST   /v1/saves/{id}/verify            re-check a save's checksums now
//	GET    /v1/templates                    list templates
//	PUT    /v1/templates/{name}             import a root filesystem tar as a template
//	POST   /v1/templates/{name}/pull        build a template from a container image in a registry
//	GET    /v1/templates/{name}             get a template
//	DELETE /v1/templates/{name}             delete a template (workspaces keep their copy)
//
// Errors are {"error": {"code": "...", "message": "..."}}.
package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/AQLD/cairn/internal/engine"
	"github.com/AQLD/cairn/internal/metrics"
	"github.com/AQLD/cairn/internal/save"
)

const (
	maxJSONBody = 1 << 20 // 1 MiB
	// An upload is streamed to disk, never held in memory; what really bounds it
	// is the workspace's disk (or the engine's free space for a plain folder).
	maxFileBytes     = 64 << 30
	maxTemplateBytes = 8 << 30 // 8 GiB per template
)

type Server struct {
	eng     *engine.Engine
	log     *slog.Logger
	token   string
	mux     *http.ServeMux
	metrics *metrics.Registry
	handler http.Handler
	stop    chan struct{} // closed by StopStreams
	stopO   sync.Once

	previewBase  *url.URL // SetPreviewURL; nil: *.localhost
	previewProxy *httputil.ReverseProxy
}

// New returns the API handler. If token is set, every request except /healthz
// and the audit page's static files must carry "Authorization: Bearer <token>".
func New(eng *engine.Engine, log *slog.Logger, token string) *Server {
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	s := &Server{eng: eng, log: log, token: token, mux: http.NewServeMux(), metrics: metrics.New(), stop: make(chan struct{})}
	s.routes()
	s.registerGauges()
	s.previewProxy = s.newPreviewProxy()
	s.handler = s.observe(http.HandlerFunc(s.authorize))
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// a preview's host is its own site, not the API: its link is its key
	if ws, port, ok := s.parsePreviewHost(r.Host); ok {
		s.servePreview(w, r, ws, port)
		return
	}
	s.handler.ServeHTTP(w, r)
}

// authorize finds who is calling: the operator's token (everything), or an
// API key (its scope), and refuses what the caller may not do. Without a
// token the engine is open (localhost only, see cairnd).
func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	if _, page := auditPagePaths[r.URL.Path]; s.token != "" && r.URL.Path != "/healthz" && !page {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		caller := engine.Caller{Scope: engine.ScopeAdmin}
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
			k, err := s.eng.Authenticate(r.Context(), got)
			if err != nil {
				writeError(w, http.StatusUnauthorized, "unauthorized", "missing, wrong or revoked API token")
				return
			}
			caller = engine.Caller{KeyID: k.ID, Scope: k.Scope, Own: k.Own, User: k.User}
		}
		if !allowed(caller.Scope, r) {
			writeError(w, http.StatusForbidden, "forbidden", fmt.Sprintf("this key's scope (%s) does not allow %s %s", caller.Scope, r.Method, r.URL.Path))
			return
		}
		if caller.Own && !s.owns(r, caller) {
			// as if it did not exist: an own key cannot even learn of others' work
			writeError(w, http.StatusNotFound, "not_found", "no such workspace or save")
			return
		}
		r = r.WithContext(engine.WithCaller(r.Context(), caller))
	}
	s.mux.ServeHTTP(w, r)
}

// owns reports whether an own key may reach the workspace or save a path
// names. Paths naming neither are for every key its scope allows; a name
// that does not exist is left to the handler (not_found either way).
func (s *Server) owns(r *http.Request, c engine.Caller) bool {
	rest, kind := "", ""
	if v, ok := strings.CutPrefix(r.URL.Path, "/v1/workspaces/"); ok {
		rest, kind = v, "workspace"
	} else if v, ok := strings.CutPrefix(r.URL.Path, "/v1/saves/"); ok {
		rest, kind = v, "save"
	} else {
		return true
	}
	id, _, _ := strings.Cut(rest, "/")
	var owner string
	var err error
	if kind == "workspace" {
		owner, err = s.eng.WorkspaceOwner(r.Context(), id)
	} else {
		owner, err = s.eng.SaveOwner(r.Context(), id)
	}
	if err != nil {
		return true // not found (or failing): the handler says so
	}
	return c.Mine(owner)
}

// allowed: read keys look; write keys use workspaces; keys, secrets,
// credentials, policies, the audit log and template changes need admin.
func allowed(scope string, r *http.Request) bool {
	if scope == engine.ScopeAdmin {
		return true
	}
	p := r.URL.Path
	if strings.HasPrefix(p, "/v1/keys") || strings.HasPrefix(p, "/v1/secrets") || strings.HasPrefix(p, "/v1/credentials") || strings.HasPrefix(p, "/v1/policy") || strings.HasPrefix(p, "/v1/holds") || p == "/v1/audit" || p == "/v1/diagnostics" {
		return false
	}
	// a terminal changes things however it starts (a GET, for the WebSocket)
	reading := (r.Method == http.MethodGet || r.Method == http.MethodHead) && !strings.HasSuffix(p, "/terminal")
	if strings.HasPrefix(p, "/v1/templates") && !reading {
		return false
	}
	return reading || scope == engine.ScopeWrite
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	s.mux.HandleFunc("GET /v1/info", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.eng.Info())
	})
	s.mux.HandleFunc("GET /v1/storage", func(w http.ResponseWriter, r *http.Request) {
		st, err := s.eng.Storage(r.Context())
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, st)
	})
	s.mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_ = s.metrics.Write(w)
	})
	s.mux.HandleFunc("POST /v1/workspaces", s.createWorkspace)
	s.mux.HandleFunc("GET /v1/workspaces", s.listWorkspaces)
	s.mux.HandleFunc("GET /v1/workspaces/{id}", s.getWorkspace)
	s.mux.HandleFunc("DELETE /v1/workspaces/{id}", s.deleteWorkspace)
	s.mux.HandleFunc("POST /v1/workspaces/{id}/pause", s.pauseWorkspace)
	s.mux.HandleFunc("PUT /v1/workspaces/{id}/quota", s.setQuota)
	s.mux.HandleFunc("PUT /v1/workspaces/{id}/mcp", s.setMCP)
	s.mux.HandleFunc("PUT /v1/workspaces/{id}/web", s.setWeb)
	s.mux.HandleFunc("GET /v1/workspaces/{id}/events", s.listEvents)
	s.mux.HandleFunc("GET /v1/events", s.allEvents)
	s.mux.HandleFunc("GET /v1/workspaces/{id}/terminal", s.terminal)
	s.mux.HandleFunc("POST /v1/workspaces/{id}/exec", s.exec)
	s.mux.HandleFunc("POST /v1/workspaces/{id}/previews", s.createPreview)
	s.mux.HandleFunc("PUT /v1/workspaces/{id}/files", s.writeFile)
	s.mux.HandleFunc("GET /v1/workspaces/{id}/files", s.readFile)
	s.mux.HandleFunc("PUT /v1/workspaces/{id}/archive", s.pushArchive)
	s.mux.HandleFunc("GET /v1/workspaces/{id}/archive", s.pullArchive)
	s.mux.HandleFunc("POST /v1/workspaces/{id}/sessions", s.createSession)
	s.mux.HandleFunc("GET /v1/workspaces/{id}/sessions", s.listSessions)
	s.mux.HandleFunc("POST /v1/workspaces/{id}/sessions/{sid}/run", s.runInSession)
	s.mux.HandleFunc("DELETE /v1/workspaces/{id}/sessions/{sid}", s.deleteSession)
	s.mux.HandleFunc("POST /v1/workspaces/{id}/saves", s.createSave)
	s.mux.HandleFunc("GET /v1/workspaces/{id}/saves", s.listSaves)
	s.mux.HandleFunc("GET /v1/saves/{id}", s.getSave)
	s.mux.HandleFunc("GET /v1/saves/{id}/diff", s.diffSave)
	s.mux.HandleFunc("POST /v1/saves/{id}/resume", s.resume)
	s.mux.HandleFunc("POST /v1/saves/{id}/copies", s.copySave)
	s.mux.HandleFunc("DELETE /v1/saves/{id}", s.deleteSave)
	s.mux.HandleFunc("POST /v1/saves/{id}/undelete", s.undeleteSave)
	s.mux.HandleFunc("POST /v1/saves/{id}/pin", s.pinSave(true))
	s.mux.HandleFunc("DELETE /v1/saves/{id}/pin", s.pinSave(false))
	s.mux.HandleFunc("POST /v1/saves/{id}/verify", s.verifySave)
	s.mux.HandleFunc("PUT /v1/secrets/{name}", s.setSecret)
	s.mux.HandleFunc("GET /v1/secrets", s.listSecrets)
	s.mux.HandleFunc("DELETE /v1/secrets/{name}", s.deleteSecret)
	s.mux.HandleFunc("PUT /v1/credentials/{name}", s.setCredential)
	s.mux.HandleFunc("GET /v1/credentials", s.listCredentials)
	s.mux.HandleFunc("GET /v1/policy", s.getPolicy)
	s.mux.HandleFunc("POST /v1/policy/apply", s.applyPolicy)
	s.mux.HandleFunc("DELETE /v1/credentials/{name}", s.deleteCredential)
	s.mux.HandleFunc("GET /v1/audit", s.audit)
	// answering a held call is the operator's: never the key the agent's
	// workspace was made with, unless that is an admin key
	s.mux.HandleFunc("GET /v1/holds", func(w http.ResponseWriter, r *http.Request) {
		holds, err := s.eng.Holds(r.Context(), "", r.URL.Query().Get("workspace"))
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"holds": holds})
	})
	answer := func(do func(context.Context, string) (engine.Hold, error)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			h, err := do(r.Context(), r.PathValue("id"))
			if err != nil {
				s.fail(w, err)
				return
			}
			writeJSON(w, http.StatusOK, h)
		}
	}
	s.mux.HandleFunc("POST /v1/holds/{id}/approve", answer(s.eng.ApproveHold))
	s.mux.HandleFunc("POST /v1/holds/{id}/deny", answer(s.eng.DenyHold))
	s.mux.HandleFunc("DELETE /v1/workspaces/{id}/holds", func(w http.ResponseWriter, r *http.Request) {
		n, err := s.eng.DropHolds(r.Context(), r.PathValue("id"))
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"dropped": n})
	})
	s.mux.HandleFunc("GET /audit", s.servePage)
	s.mux.HandleFunc("GET /audit.js", s.servePage)
	s.mux.HandleFunc("GET /v1/diagnostics", s.diagnostics)
	s.mux.HandleFunc("POST /v1/keys", s.createKey)
	s.mux.HandleFunc("GET /v1/keys", s.listKeys)
	s.mux.HandleFunc("DELETE /v1/keys/{id}", s.revokeKey)
	s.mux.HandleFunc("PUT /v1/keys/{id}/quota", s.setKeyQuota)
	s.mux.HandleFunc("GET /v1/templates", s.listTemplates)
	s.mux.HandleFunc("PUT /v1/templates/{name}", s.importTemplate)
	s.mux.HandleFunc("PUT /v1/templates/{name}/warmup", s.setWarmup)
	s.mux.HandleFunc("POST /v1/templates/{name}/pull", s.pullTemplate)
	s.mux.HandleFunc("GET /v1/templates/{name}", s.getTemplate)
	s.mux.HandleFunc("DELETE /v1/templates/{name}", s.deleteTemplate)
}

func (s *Server) createWorkspace(w http.ResponseWriter, r *http.Request) {
	var req engine.CreateRequest
	if !s.decode(w, r, &req) {
		return
	}
	key, ok := idempotencyKey(w, r)
	if !ok {
		return
	}
	req.RequestKey = key
	ws, err := s.eng.CreateWorkspace(r.Context(), req)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, ws)
}

func (s *Server) listWorkspaces(w http.ResponseWriter, r *http.Request) {
	ws, err := s.eng.ListWorkspaces(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	// ?user=U and ?label=k=v (repeated: all must match) narrow the list
	q := r.URL.Query()
	user := q.Get("user")
	labels := map[string]string{}
	for _, l := range q["label"] {
		k, v, ok := strings.Cut(l, "=")
		if !ok || k == "" {
			writeError(w, http.StatusBadRequest, "invalid_argument", "label must be key=value")
			return
		}
		labels[k] = v
	}
	c, _ := engine.CallerOf(r.Context())
	keep := ws[:0]
	for _, x := range ws {
		if c.Own && !c.Mine(x.Owner) {
			continue
		}
		if user != "" && x.User != user {
			continue
		}
		match := true
		for k, v := range labels {
			if got, ok := x.Labels[k]; !ok || got != v {
				match = false
				break
			}
		}
		if match {
			keep = append(keep, x)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"workspaces": keep})
}

func (s *Server) getWorkspace(w http.ResponseWriter, r *http.Request) {
	ws, err := s.eng.GetWorkspace(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ws)
}

// setKeyQuota sets a key's run-time quota, for its workspaces together.
func (s *Server) setKeyQuota(w http.ResponseWriter, r *http.Request) {
	var q engine.Quota
	if !s.decode(w, r, &q) {
		return
	}
	k, err := s.eng.SetKeyQuota(r.Context(), r.PathValue("id"), &q)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, k)
}

// setQuota sets (or, with zero, clears) a workspace's run-time quota.
func (s *Server) setQuota(w http.ResponseWriter, r *http.Request) {
	var q engine.Quota
	if !s.decode(w, r, &q) {
		return
	}
	ws, err := s.eng.SetQuota(r.Context(), r.PathValue("id"), &q)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ws)
}

// setMCP replaces a workspace's MCP servers and their tools; the proxy
// applies them from the next request (G5.11.7).
func (s *Server) setMCP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		MCP []engine.MCPServer `json:"mcp"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	ws, err := s.eng.SetMCP(r.Context(), r.PathValue("id"), req.MCP)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ws)
}

func (s *Server) setWeb(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Web engine.WebRules `json:"web"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	ws, err := s.eng.SetWeb(r.Context(), r.PathValue("id"), req.Web)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ws)
}

func (s *Server) pauseWorkspace(w http.ResponseWriter, r *http.Request) {
	ws, err := s.eng.Pause(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ws)
}

func (s *Server) deleteWorkspace(w http.ResponseWriter, r *http.Request) {
	if err := s.eng.DeleteWorkspace(r.Context(), r.PathValue("id")); err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) writeFile(w http.ResponseWriter, r *http.Request) {
	mode := os.FileMode(0o644)
	if m := r.URL.Query().Get("mode"); m != "" {
		v, err := strconv.ParseUint(m, 8, 32)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_argument", "mode must be octal, like 755")
			return
		}
		mode = os.FileMode(v)
	}
	body := http.MaxBytesReader(w, r.Body, maxFileBytes)
	if err := s.eng.WriteFile(r.Context(), r.PathValue("id"), r.URL.Query().Get("path"), body, mode); err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) readFile(w http.ResponseWriter, r *http.Request) {
	f, info, err := s.eng.OpenFile(r.Context(), r.PathValue("id"), r.URL.Query().Get("path"))
	if err != nil {
		s.fail(w, err)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	// exactly the size announced: a file that grows while it is sent (a log
	// a program is writing) comes back as it was when opened, and never more
	// than Content-Length, which would break this response and the next one
	// on the connection
	_, _ = io.CopyN(w, f, info.Size())
}

// pushArchive merges a tar stream into a folder of the workspace.
func (s *Server) pushArchive(w http.ResponseWriter, r *http.Request) {
	body := http.MaxBytesReader(w, r.Body, maxFileBytes)
	st, err := s.eng.PushArchive(r.Context(), r.PathValue("id"), r.URL.Query().Get("path"), body, maxFileBytes)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// pullArchive streams a folder of the workspace as a tar stream.
func (s *Server) pullArchive(w http.ResponseWriter, r *http.Request) {
	root, err := s.eng.OpenArchive(r.Context(), r.PathValue("id"), r.URL.Query().Get("path"))
	if err != nil {
		s.fail(w, err)
		return
	}
	defer root.Close()
	w.Header().Set("Content-Type", "application/x-tar")
	if _, err := save.TarRoot(root, w, nil); err != nil {
		// the status is already sent: a cut-off stream is how the client learns
		s.log.Warn("archive stream failed", "request_id", RequestID(r.Context()), "err", err)
		panic(http.ErrAbortHandler)
	}
}

func (s *Server) createSave(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind save.Kind `json:"kind"`
		// a full save brings the workspace straight back, processes included
		KeepRunning bool `json:"keep_running"`
	}
	if r.ContentLength != 0 && !s.decode(w, r, &req) {
		return
	}
	key, ok := idempotencyKey(w, r)
	if !ok {
		return
	}
	sv, err := s.eng.SaveWith(r.Context(), r.PathValue("id"), engine.SaveOptions{Kind: req.Kind, RequestKey: key, KeepRunning: req.KeepRunning})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, sv)
}

func (s *Server) listSaves(w http.ResponseWriter, r *http.Request) {
	svs, err := s.eng.ListSaves(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"saves": svs})
}

func (s *Server) getSave(w http.ResponseWriter, r *http.Request) {
	sv, err := s.eng.GetSave(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sv)
}

// diffSave lists the files that changed from ?from= (default: the save's
// parent) to this save, at most ?limit= of them.
func (s *Server) diffSave(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 0
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			writeError(w, http.StatusBadRequest, "invalid_argument", "limit must be a positive number")
			return
		}
		limit = n
	}
	d, err := s.eng.DiffSaves(r.Context(), r.PathValue("id"), q.Get("from"), limit)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) resume(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Adopt bool `json:"adopt"` // re-create a workspace known only from the bucket
	}
	if r.ContentLength != 0 && !s.decode(w, r, &req) {
		return
	}
	ws, err := s.eng.ResumeWith(r.Context(), r.PathValue("id"), engine.ResumeOptions{Adopt: req.Adopt})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ws)
}

func (s *Server) copySave(w http.ResponseWriter, r *http.Request) {
	req := struct {
		Count int `json:"count"`
	}{Count: 1}
	if r.ContentLength != 0 && !s.decode(w, r, &req) {
		return
	}
	key, ok := idempotencyKey(w, r)
	if !ok {
		return
	}
	ws, err := s.eng.Copy(r.Context(), r.PathValue("id"), req.Count, key)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"workspaces": ws})
}

func (s *Server) deleteSave(w http.ResponseWriter, r *http.Request) {
	if err := s.eng.DeleteSave(r.Context(), r.PathValue("id")); err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listTemplates(w http.ResponseWriter, r *http.Request) {
	ts, err := s.eng.ListTemplates(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"templates": ts})
}

func (s *Server) importTemplate(w http.ResponseWriter, r *http.Request) {
	t, err := s.eng.ImportTemplate(r.Context(), r.PathValue("name"), http.MaxBytesReader(w, r.Body, maxTemplateBytes))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, t)
}

// pullTemplate builds a template from a container image. The registry login in
// the body is used for this pull only: never stored, never logged.
func (s *Server) pullTemplate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Image    string `json:"image"`
		Username string `json:"username"`
		Password string `json:"password"`
		Insecure bool   `json:"insecure"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil || req.Image == "" {
		writeError(w, http.StatusBadRequest, "invalid_argument", "body must be JSON with an image")
		return
	}
	t, err := s.eng.PullTemplate(r.Context(), r.PathValue("name"), engine.PullTemplate{
		Image: req.Image, Username: req.Username, Password: req.Password, Insecure: req.Insecure})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, t)
}

func (s *Server) getTemplate(w http.ResponseWriter, r *http.Request) {
	t, err := s.eng.GetTemplate(r.Context(), r.PathValue("name"))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, t)
}

func (s *Server) deleteTemplate(w http.ResponseWriter, r *http.Request) {
	if err := s.eng.DeleteTemplate(r.Context(), r.PathValue("name")); err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) verifySave(w http.ResponseWriter, r *http.Request) {
	sv, err := s.eng.VerifySave(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sv)
}

// pinSave pins or unpins a save: pruning keeps pinned saves and delete
// refuses them.
func (s *Server) pinSave(pinned bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sv, err := s.eng.PinSave(r.Context(), r.PathValue("id"), pinned)
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, sv)
	}
}

func (s *Server) undeleteSave(w http.ResponseWriter, r *http.Request) {
	sv, err := s.eng.UndeleteSave(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sv)
}

// Secrets: the value goes in, never comes out (docs/design/secrets.md).
func (s *Server) setSecret(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Value string   `json:"value"`
		Hosts []string `json:"hosts"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	sec, err := s.eng.SetSecret(r.Context(), r.PathValue("name"), []byte(req.Value), req.Hosts)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sec)
}

func (s *Server) listSecrets(w http.ResponseWriter, r *http.Request) {
	list, err := s.eng.ListSecrets(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"secrets": list})
}

func (s *Server) deleteSecret(w http.ResponseWriter, r *http.Request) {
	if err := s.eng.DeleteSecret(r.Context(), r.PathValue("name")); err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// Users' credentials: references to where the company keeps them, never
// values (admin only). The user is in the body or query: company IDs can hold
// any character.
func (s *Server) setCredential(w http.ResponseWriter, r *http.Request) {
	var req struct {
		User  string   `json:"user"`
		Ref   string   `json:"ref"`
		Hosts []string `json:"hosts"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	c, err := s.eng.SetCredential(r.Context(), req.User, r.PathValue("name"), req.Ref, req.Hosts)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) listCredentials(w http.ResponseWriter, r *http.Request) {
	list, err := s.eng.ListCredentials(r.Context(), r.URL.Query().Get("user"))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"credentials": list})
}

func (s *Server) deleteCredential(w http.ResponseWriter, r *http.Request) {
	if err := s.eng.DeleteCredential(r.Context(), r.URL.Query().Get("user"), r.PathValue("name")); err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// The policy: the one document saying what the workspaces each key and
// user may be given (admin only; docs/design/policy.md). Applying is the only
// way to grant access; a dry run returns the diff, and base makes the apply
// conditional on the policy the diff was made against.
func (s *Server) getPolicy(w http.ResponseWriter, r *http.Request) {
	p, err := s.eng.Policy(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) applyPolicy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Document engine.PolicyDocument `json:"document"`
		DryRun   bool                  `json:"dry_run"`
		Base     string                `json:"base"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	res, err := s.eng.ApplyPolicy(r.Context(), req.Document, req.DryRun, req.Base)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// API keys: the token appears once, in the answer that creates the key.
func (s *Server) createKey(w http.ResponseWriter, r *http.Request) {
	if s.token == "" {
		writeError(w, http.StatusBadRequest, "invalid_argument", "API keys need authentication on: start cairnd with --token")
		return
	}
	var req struct {
		Name  string `json:"name"`
		Scope string `json:"scope"`
		Own   bool   `json:"own"`
		User  string `json:"user"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	k, err := s.eng.CreateKey(r.Context(), req.Name, req.Scope, req.Own, req.User)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, k)
}

func (s *Server) listKeys(w http.ResponseWriter, r *http.Request) {
	list, err := s.eng.ListKeys(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": list})
}

func (s *Server) revokeKey(w http.ResponseWriter, r *http.Request) {
	if err := s.eng.RevokeKey(r.Context(), r.PathValue("id")); err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// diagnostics streams the bundle (engine.Diagnostics): facts, never contents.
func (s *Server) diagnostics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="cairn-diagnostics.tar.gz"`)
	if err := s.eng.Diagnostics(r.Context(), w); err != nil {
		s.log.Error("diagnostics", "err", err) // headers are gone: the client sees a truncated archive
	}
}

// setWarmup sets a template's warm-up command: warm workspaces of it arrive
// with the command already run, processes and all. An empty command clears it.
func (s *Server) setWarmup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Command []string `json:"command"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	t, err := s.eng.SetTemplateWarmup(r.Context(), r.PathValue("name"), req.Command)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, t)
}

// --- plumbing ---

// IdempotencyHeader makes create, save and copy safe to retry: a request with a
// key the engine has seen returns the original result instead of doing it again.
const IdempotencyHeader = "Idempotency-Key"

func idempotencyKey(w http.ResponseWriter, r *http.Request) (string, bool) {
	key := r.Header.Get(IdempotencyHeader)
	if len(key) > 200 || strings.ContainsAny(key, "#\x00\r\n") {
		writeError(w, http.StatusBadRequest, "invalid_argument", IdempotencyHeader+" must be at most 200 characters, without '#' or control characters")
		return "", false
	}
	return key, true
}

func (s *Server) decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSONBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_argument", "invalid JSON body: "+err.Error())
		return false
	}
	return true
}

// fail maps engine errors to HTTP statuses and stable error codes.
func (s *Server) fail(w http.ResponseWriter, err error) {
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &tooBig):
		// the request body passed its cap: the caller's mistake, not the engine's
		writeError(w, http.StatusRequestEntityTooLarge, "invalid_argument", fmt.Sprintf("request body larger than %d bytes", tooBig.Limit))
	case errors.Is(err, engine.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, engine.ErrInvalid):
		writeError(w, http.StatusBadRequest, "invalid_argument", err.Error())
	case errors.Is(err, engine.ErrCorrupt):
		writeError(w, http.StatusConflict, "save_corrupt", err.Error())
	case errors.Is(err, engine.ErrConflict):
		writeError(w, http.StatusConflict, "conflict", err.Error())
	case errors.Is(err, engine.ErrInsufficientStorage):
		writeError(w, http.StatusInsufficientStorage, "insufficient_storage", err.Error())
	case errors.Is(err, engine.ErrQuota):
		// not 429: retrying does not help until someone raises the quota
		writeError(w, http.StatusForbidden, "quota_exceeded", err.Error())
	case errors.Is(err, engine.ErrBusy):
		w.Header().Set("Retry-After", "1")
		writeError(w, http.StatusTooManyRequests, "too_many_requests", err.Error())
	case errors.Is(err, engine.ErrForbidden):
		writeError(w, http.StatusForbidden, "forbidden", err.Error())
	case errors.Is(err, engine.ErrUnauthorized):
		writeError(w, http.StatusUnauthorized, "unauthorized", err.Error())
	case errors.Is(err, engine.ErrUnsupported):
		writeError(w, http.StatusNotImplemented, "unsupported_by_runtime", err.Error())
	default:
		s.log.Error("request failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": msg}})
}
