// Package client is the Go client for Cairn's REST API.
//
//	c := client.New("http://127.0.0.1:7420", "")
//	ws, _ := c.CreateWorkspace(ctx, client.CreateWorkspace{Name: "demo"})
//	out, _ := c.Exec(ctx, ws.ID, client.Exec{Command: []string{"echo", "hi"}})
//	sv, _ := c.Save(ctx, ws.ID, client.QuickSave)
//	_, _ = c.Resume(ctx, sv.ID)
package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type Client struct {
	base  string
	token string
	http  *http.Client
}

// New returns a client for the engine at base, for example http://127.0.0.1:7420.
func New(base, token string) *Client {
	return &Client{base: strings.TrimRight(base, "/"), token: token, http: &http.Client{}}
}

// WithCA makes the client trust the certificate authorities in a PEM file
// (an engine serving HTTPS with a private CA), besides the system's.
func (c *Client) WithCA(pemFile string) (*Client, error) {
	data, err := os.ReadFile(pemFile)
	if err != nil {
		return nil, err
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("%s: no PEM certificates", pemFile)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	h := *c.http
	h.Transport = tr
	c.http = &h
	return c, nil
}

// WithHTTPClient replaces the underlying HTTP client (for timeouts, transports).
func (c *Client) WithHTTPClient(h *http.Client) *Client { c.http = h; return c }

// Error is an error returned by the engine.
type Error struct {
	Status    int
	Code      string // stable: not_found, invalid_argument, conflict, save_corrupt, insufficient_storage, too_many_requests, unsupported_by_runtime, unauthorized, forbidden, internal
	Message   string
	RequestID string // matches the engine's log line for this request
}

func (e *Error) Error() string {
	if e.RequestID != "" {
		return fmt.Sprintf("cairn: %s (%d): %s [request %s]", e.Code, e.Status, e.Message, e.RequestID)
	}
	return fmt.Sprintf("cairn: %s (%d): %s", e.Code, e.Status, e.Message)
}

type idempotencyKeyCtx struct{}

// WithIdempotencyKey returns a context that makes CreateWorkspace, Save and
// Copy safe to retry: send the same key again (after a timeout, a lost
// connection or an engine restart) and the engine returns the original result
// instead of doing the work twice. Use a fresh key per intended operation.
func WithIdempotencyKey(ctx context.Context, key string) context.Context {
	return context.WithValue(ctx, idempotencyKeyCtx{}, key)
}

// IsCode reports whether err is an engine error with the given code.
func IsCode(err error, code string) bool {
	if e, ok := err.(*Error); ok {
		return e.Code == code
	}
	return false
}

type Capabilities struct {
	Isolation           bool `json:"isolation"`
	FullSave            bool `json:"full_save"`
	ResourceLimits      bool `json:"resource_limits"` // CPU, memory, process count
	DiskLimits          bool `json:"disk_limits"`
	NetworkControl      bool `json:"network_control"`
	PersistentProcesses bool `json:"persistent_processes"`
	Terminal            bool `json:"terminal"`
	Preview             bool `json:"preview"`          // preview links reach a workspace's ports (CreatePreview)
	Docker              bool `json:"docker"`           // a Docker daemon can run inside a workspace (CreateWorkspace.Docker)
	SharedTemplates     bool `json:"shared_templates"` // workspaces share their template's files read-only
}

type Info struct {
	Runtime        string       `json:"runtime"`
	RuntimeVersion string       `json:"runtime_version"`
	Capabilities   Capabilities `json:"capabilities"`
	SaveFormat     int          `json:"save_format"`
}

// Storage is what the engine's data uses on disk (allocated bytes) and the
// space left on its volume.
type Storage struct {
	VolumeFree   int64            `json:"volume_free_bytes"`
	VolumeTotal  int64            `json:"volume_total_bytes"`
	Workspaces   int64            `json:"workspaces_bytes"`
	Saves        int64            `json:"saves_bytes"`
	Templates    int64            `json:"templates_bytes"`
	PerWorkspace []WorkspaceUsage `json:"per_workspace"`
}

// WorkspaceUsage is one workspace's disk use; Storage lists the largest first.
type WorkspaceUsage struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	State string `json:"state"`
	Bytes int64  `json:"bytes"`
}

type Limits struct {
	CPUs     float64 `json:"cpus,omitempty"`
	MemoryMB int64   `json:"memory_mb,omitempty"`
	DiskMB   int64   `json:"disk_mb,omitempty"`
}

type CreateWorkspace struct {
	Name     string `json:"name,omitempty"`
	Limits   Limits `json:"limits,omitempty"`
	Network  bool   `json:"network,omitempty"`
	Template string `json:"template,omitempty"` // empty: the engine's default template
	// Egress limits outbound traffic to these names ("pypi.org",
	// "*.github.com") and IPv4 ranges; it switches the network on.
	Egress []string `json:"egress,omitempty"`
	// Secrets the workspace may use, by name: it gets a placeholder for each,
	// swapped for the value only on requests to the secret's hosts.
	Secrets []string `json:"secrets,omitempty"`
	// Docker lets a Docker daemon run inside the workspace (gVisor only; see
	// docs/compatibility.md for how to start it).
	Docker bool `json:"docker,omitempty"`
	// User is the company's user the workspace is for (their own ID for
	// them). A key bound to a user makes workspaces for that user only.
	User string `json:"user,omitempty"`
	// Labels are the app's own tags, to find workspaces by.
	Labels map[string]string `json:"labels,omitempty"`
	// MCP servers the workspace may use and the tools it may call on each;
	// declaring any limits its network to its allow-list plus these servers.
	MCP []MCPServer `json:"mcp,omitempty"`
	// Web rules hold the workspace's submissions to sites for a person
	// (docs/design/web-holds.md).
	Web *WebRules `json:"web,omitempty"`
	// Quota limits how long it may run; reaching it pauses the workspace
	// (its work saved) until the quota is raised (SetQuota).
	Quota *Quota `json:"quota,omitempty"`
}

// Quota limits a workspace. Zero fields are unlimited.
type Quota struct {
	RunSeconds int64 `json:"run_seconds,omitempty"` // how long its sandbox may run in all
}

// Template is a root filesystem new workspaces start from.
type Template struct {
	Name        string    `json:"name"`
	Size        int64     `json:"size"`
	SHA256      string    `json:"sha256"`
	CreatedAt   time.Time `json:"created_at"`
	Image       string    `json:"image,omitempty"`        // the container image it was pulled from
	ImageDigest string    `json:"image_digest,omitempty"` // that image's manifest digest
	Warmup      []string  `json:"warmup,omitempty"`       // what its warm workspaces have already run
}

// PullTemplate is a container image to build a template from.
type PullTemplate struct {
	Image string `json:"image"` // e.g. registry.internal/team/python:3.12
	// Registry login, used for this pull only (never stored by the engine).
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	Insecure bool   `json:"insecure,omitempty"` // plain HTTP to the registry
}

type Workspace struct {
	ID         string            `json:"id"`
	Name       string            `json:"name"`
	State      string            `json:"state"` // running, stopped (full-saved), paused (woken on next use), moved (adopted by another engine: delete only), ...
	Limits     Limits            `json:"limits"`
	Network    bool              `json:"network"`
	Egress     []string          `json:"egress,omitempty"`  // outbound allow-list, if any
	Secrets    []string          `json:"secrets,omitempty"` // secrets it uses, by name
	Docker     bool              `json:"docker,omitempty"`  // a Docker daemon can run inside
	User       string            `json:"user,omitempty"`    // the company's user it belongs to
	Labels     map[string]string `json:"labels,omitempty"`  // the app's own tags
	MCP        []MCPServer       `json:"mcp,omitempty"`     // MCP servers it may use
	Owner      string            `json:"owner,omitempty"`   // the API key that made it, if any
	Quota      *Quota            `json:"quota,omitempty"`
	RunSeconds float64           `json:"run_seconds"` // how long its sandbox has run
	Template   string            `json:"template,omitempty"`
	SourceSave string            `json:"source_save,omitempty"`
	BaseSave   string            `json:"base_save,omitempty"` // the save its state comes from: last saved, resumed or copied
	CreatedAt  time.Time         `json:"created_at"`
	UpdatedAt  time.Time         `json:"updated_at"`
}

type SaveKind string

const (
	QuickSave SaveKind = "quick"
	FullSave  SaveKind = "full"
)

type Save struct {
	ID          string     `json:"id"`
	WorkspaceID string     `json:"workspace_id"`
	Kind        SaveKind   `json:"kind"`
	State       string     `json:"state"` // ready, missing, corrupt, deleted
	Size        int64      `json:"size"`
	CreatedAt   time.Time  `json:"created_at"`
	DeletedAt   *time.Time `json:"deleted_at,omitempty"`
	PurgeAfter  *time.Time `json:"purge_after,omitempty"` // a deleted save can be undeleted until then
	Auto        bool       `json:"auto,omitempty"`        // made by the engine to pause the workspace
	Uploaded    bool       `json:"uploaded,omitempty"`    // a copy is in object storage
	// Parent is the save the workspace's state came from when this one was
	// made: a workspace's saves form a tree, and rewinding then saving branches.
	Parent string `json:"parent,omitempty"`
	// Pinned saves are kept by pruning; delete refuses them until unpinned.
	Pinned bool `json:"pinned,omitempty"`
}

// SaveDiff is what changed in the files from one save (From) to another (To).
// Memory and processes are not compared.
type SaveDiff struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Added    int    `json:"added"`
	Modified int    `json:"modified"`
	Removed  int    `json:"removed"`
	// Changes lists changed paths, sorted, up to the limit asked for;
	// Truncated says some were left out (the counts include them).
	Changes   []Change `json:"changes"`
	Truncated bool     `json:"truncated,omitempty"`
}

// Change is one path that differs between two saves. Change is "added",
// "modified" or "removed"; Type is "file", "dir" or "symlink"; Size is a
// file's size. A path is modified when its content, type, link target,
// permissions or owner differ (not its modification time alone).
type Change struct {
	Path   string `json:"path"`
	Change string `json:"change"`
	Type   string `json:"type"`
	Size   int64  `json:"size,omitempty"`
}

type Exec struct {
	Command   []string          `json:"command"`
	Env       map[string]string `json:"env,omitempty"`
	Dir       string            `json:"dir,omitempty"`
	Stdin     string            `json:"stdin,omitempty"`
	TimeoutMS int64             `json:"timeout_ms,omitempty"`
	// Purpose says why a tool runs the command (e.g. "sync"); `cairn log`
	// leaves such commands out unless --all. The audit keeps them all.
	Purpose string `json:"purpose,omitempty"`
}

// ExecResult is how a command ended. Stdout and Stderr hold the exact bytes the
// command wrote (binary output included), up to 4 MiB each.
type ExecResult struct {
	ExitCode        int    `json:"exit_code"`
	TimedOut        bool   `json:"timed_out"`
	Stdout          string `json:"stdout"`
	Stderr          string `json:"stderr"`
	StdoutEncoding  string `json:"stdout_encoding,omitempty"`
	StderrEncoding  string `json:"stderr_encoding,omitempty"`
	StdoutTruncated bool   `json:"stdout_truncated,omitempty"`
	StderrTruncated bool   `json:"stderr_truncated,omitempty"`
	DurationMS      int64  `json:"duration_ms"`
}

func (c *Client) Health(ctx context.Context) error {
	return c.do(ctx, http.MethodGet, "/healthz", nil, nil)
}

// Metrics returns the engine's Prometheus metrics, as text.
func (c *Client) Metrics(ctx context.Context) (string, error) {
	var buf bytes.Buffer
	err := c.doRaw(ctx, http.MethodGet, "/metrics", nil, &buf)
	return buf.String(), err
}

// Storage measures the engine's disk use. It walks every workspace: call it
// when a person asks, not per request.
func (c *Client) Storage(ctx context.Context) (*Storage, error) {
	var out Storage
	return &out, c.do(ctx, http.MethodGet, "/v1/storage", nil, &out)
}

func (c *Client) Info(ctx context.Context) (*Info, error) {
	var out Info
	return &out, c.do(ctx, http.MethodGet, "/v1/info", nil, &out)
}

func (c *Client) CreateWorkspace(ctx context.Context, req CreateWorkspace) (*Workspace, error) {
	var out Workspace
	return &out, c.do(ctx, http.MethodPost, "/v1/workspaces", req, &out)
}

func (c *Client) ListWorkspaces(ctx context.Context) ([]Workspace, error) {
	return c.FindWorkspaces(ctx, "", nil)
}

// FindWorkspaces lists the workspaces of one user and with all these labels
// ("" and nil match any).
func (c *Client) FindWorkspaces(ctx context.Context, user string, labels map[string]string) ([]Workspace, error) {
	var out struct {
		Workspaces []Workspace `json:"workspaces"`
	}
	v := url.Values{}
	if user != "" {
		v.Set("user", user)
	}
	for k, val := range labels {
		v.Add("label", k+"="+val)
	}
	path := "/v1/workspaces"
	if len(v) > 0 {
		path += "?" + v.Encode()
	}
	return out.Workspaces, c.do(ctx, http.MethodGet, path, nil, &out)
}

func (c *Client) GetWorkspace(ctx context.Context, id string) (*Workspace, error) {
	var out Workspace
	return &out, c.do(ctx, http.MethodGet, "/v1/workspaces/"+url.PathEscape(id), nil, &out)
}

// PauseWorkspace frees a workspace's memory now (a full save the engine keeps
// for itself); the next command or write wakes it with its processes. Pausing a
// paused or stopped workspace does nothing.
func (c *Client) PauseWorkspace(ctx context.Context, id string) (*Workspace, error) {
	var out Workspace
	return &out, c.do(ctx, http.MethodPost, "/v1/workspaces/"+url.PathEscape(id)+"/pause", nil, &out)
}

// Preview is a link that opens a port inside a workspace in a browser,
// without an API key, until it expires.
type Preview struct {
	Workspace string    `json:"workspace"`
	Port      int       `json:"port"`
	Expires   time.Time `json:"expires"`
	URL       string    `json:"url"`
}

// CreatePreview makes a link to port inside a workspace, valid for ttl (0:
// the engine's default, 8 hours; at most 7 days). Whoever holds the link can
// open that port until then, so hand it only to whom should see the app.
func (c *Client) CreatePreview(ctx context.Context, id string, port int, ttl time.Duration) (*Preview, error) {
	var out Preview
	in := map[string]int{"port": port, "ttl_seconds": int(ttl / time.Second)}
	return &out, c.do(ctx, http.MethodPost, "/v1/workspaces/"+url.PathEscape(id)+"/previews", in, &out)
}

func (c *Client) DeleteWorkspace(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/v1/workspaces/"+url.PathEscape(id), nil, nil)
}

func (c *Client) Exec(ctx context.Context, id string, req Exec) (*ExecResult, error) {
	var out ExecResult
	if err := c.do(ctx, http.MethodPost, "/v1/workspaces/"+url.PathEscape(id)+"/exec", req, &out); err != nil {
		return nil, err
	}
	// binary output arrives base64-encoded; hand back the exact bytes
	for _, f := range []struct {
		enc *string
		val *string
	}{{&out.StdoutEncoding, &out.Stdout}, {&out.StderrEncoding, &out.Stderr}} {
		if *f.enc == "base64" {
			b, err := base64.StdEncoding.DecodeString(*f.val)
			if err != nil {
				return nil, fmt.Errorf("decode output: %w", err)
			}
			*f.val, *f.enc = string(b), ""
		}
	}
	return &out, nil
}

// Session is an interpreter kept running in a workspace: variables, imports,
// loaded data and the working folder carry over between runs, and full saves
// keep it like any other process.
type Session struct {
	ID       string `json:"id"`
	Language string `json:"language"` // "python" or "shell"
	PID      int    `json:"pid"`
	Cells    int    `json:"cells"`
}

// RunResult is how a cell ended. In Python sessions the value of a final
// expression is printed, as in a notebook, and an exception's traceback goes
// to Stderr with ExitCode 1. TimedOut: the cell was interrupted at its
// timeout and the session carries on. Ended: the session's process died
// during the cell; start a new session.
type RunResult struct {
	ExecResult
	Ended bool `json:"ended,omitempty"`
}

// CreateSession starts a "python" or "shell" session in a workspace.
func (c *Client) CreateSession(ctx context.Context, id, language string) (*Session, error) {
	var out Session
	return &out, c.do(ctx, http.MethodPost, "/v1/workspaces/"+url.PathEscape(id)+"/sessions", map[string]string{"language": language}, &out)
}

// ListSessions lists a workspace's live sessions.
func (c *Client) ListSessions(ctx context.Context, id string) ([]Session, error) {
	var out struct {
		Sessions []Session `json:"sessions"`
	}
	return out.Sessions, c.do(ctx, http.MethodGet, "/v1/workspaces/"+url.PathEscape(id)+"/sessions", nil, &out)
}

// RunInSession runs code in a session; timeout 0 means the engine's default.
func (c *Client) RunInSession(ctx context.Context, id, session, code string, timeout time.Duration) (*RunResult, error) {
	var out RunResult
	body := map[string]any{"code": code}
	if timeout > 0 {
		body["timeout_ms"] = timeout.Milliseconds()
	}
	if err := c.do(ctx, http.MethodPost, "/v1/workspaces/"+url.PathEscape(id)+"/sessions/"+url.PathEscape(session)+"/run", body, &out); err != nil {
		return nil, err
	}
	for _, f := range []struct {
		enc *string
		val *string
	}{{&out.StdoutEncoding, &out.Stdout}, {&out.StderrEncoding, &out.Stderr}} {
		if *f.enc == "base64" {
			b, err := base64.StdEncoding.DecodeString(*f.val)
			if err != nil {
				return nil, fmt.Errorf("decode output: %w", err)
			}
			*f.val, *f.enc = string(b), ""
		}
	}
	return &out, nil
}

// DeleteSession stops a session and everything it started.
func (c *Client) DeleteSession(ctx context.Context, id, session string) error {
	return c.do(ctx, http.MethodDelete, "/v1/workspaces/"+url.PathEscape(id)+"/sessions/"+url.PathEscape(session), nil, nil)
}

// ExecEvent is one piece of a streamed command: output from Stream ("stdout" or
// "stderr") as it was written.
type ExecEvent struct {
	Stream string
	Data   []byte
}

// ExecStream runs a command and calls fn with its output as it is produced,
// then returns how it ended. ExecResult's Stdout and Stderr are empty: the
// output went to fn. fn is called from one goroutine, in order.
func (c *Client) ExecStream(ctx context.Context, id string, req Exec, fn func(ExecEvent)) (*ExecResult, error) {
	body := struct {
		Exec
		Stream bool `json:"stream"`
	}{req, true}
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/v1/workspaces/"+url.PathEscape(id)+"/exec", bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	hreq.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		hreq.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(hreq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, readError(resp)
	}

	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64<<10), 16<<20)
	for sc.Scan() {
		var ev struct {
			Type       string            `json:"type"`
			Data       []byte            `json:"data"`
			ExitCode   *int              `json:"exit_code"`
			TimedOut   bool              `json:"timed_out"`
			DurationMS int64             `json:"duration_ms"`
			Error      map[string]string `json:"error"`
		}
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			return nil, fmt.Errorf("bad stream event: %w", err)
		}
		switch ev.Type {
		case "stdout", "stderr":
			if fn != nil {
				fn(ExecEvent{Stream: ev.Type, Data: ev.Data})
			}
		case "exit":
			res := &ExecResult{TimedOut: ev.TimedOut, DurationMS: ev.DurationMS}
			if ev.ExitCode != nil {
				res.ExitCode = *ev.ExitCode
			}
			return res, nil
		case "error":
			return nil, &Error{Status: resp.StatusCode, Code: ev.Error["code"], Message: ev.Error["message"]}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("stream ended without an exit event")
}

// Run is Exec for the common case: run argv and return stdout, failing on a
// non-zero exit.
func (c *Client) Run(ctx context.Context, id string, argv ...string) (string, error) {
	res, err := c.Exec(ctx, id, Exec{Command: argv})
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 || res.TimedOut {
		return res.Stdout, fmt.Errorf("%q exited %d (timed out: %v): %s", strings.Join(argv, " "), res.ExitCode, res.TimedOut, res.Stderr)
	}
	return res.Stdout, nil
}

func (c *Client) WriteFile(ctx context.Context, id, path string, content []byte) error {
	q := url.Values{"path": {path}}
	return c.doRaw(ctx, http.MethodPut, "/v1/workspaces/"+url.PathEscape(id)+"/files?"+q.Encode(), bytes.NewReader(content), nil)
}

// WriteFileFrom streams r into a file in the workspace, for files too big to
// hold in memory.
func (c *Client) WriteFileFrom(ctx context.Context, id, path string, r io.Reader) error {
	q := url.Values{"path": {path}}
	return c.doRaw(ctx, http.MethodPut, "/v1/workspaces/"+url.PathEscape(id)+"/files?"+q.Encode(), r, nil)
}

// ReadFileTo streams a file out of the workspace into w.
func (c *Client) ReadFileTo(ctx context.Context, id, path string, w io.Writer) error {
	q := url.Values{"path": {path}}
	return c.doRaw(ctx, http.MethodGet, "/v1/workspaces/"+url.PathEscape(id)+"/files?"+q.Encode(), nil, w)
}

func (c *Client) ReadFile(ctx context.Context, id, path string) ([]byte, error) {
	q := url.Values{"path": {path}}
	var buf bytes.Buffer
	err := c.doRaw(ctx, http.MethodGet, "/v1/workspaces/"+url.PathEscape(id)+"/files?"+q.Encode(), nil, &buf)
	return buf.Bytes(), err
}

func (c *Client) Save(ctx context.Context, id string, kind SaveKind) (*Save, error) {
	return c.SaveWith(ctx, id, SaveOptions{Kind: kind})
}

// SaveOptions are a save's settings.
type SaveOptions struct {
	Kind SaveKind `json:"kind"`
	// KeepRunning: a full save brings the workspace straight back from the
	// save, memory and processes included, instead of leaving it stopped
	// until a resume. Quick saves always keep running.
	KeepRunning bool `json:"keep_running,omitempty"`
}

// SaveWith saves a workspace with options.
func (c *Client) SaveWith(ctx context.Context, id string, opts SaveOptions) (*Save, error) {
	var out Save
	return &out, c.do(ctx, http.MethodPost, "/v1/workspaces/"+url.PathEscape(id)+"/saves", opts, &out)
}

func (c *Client) ListSaves(ctx context.Context, workspaceID string) ([]Save, error) {
	var out struct {
		Saves []Save `json:"saves"`
	}
	return out.Saves, c.do(ctx, http.MethodGet, "/v1/workspaces/"+url.PathEscape(workspaceID)+"/saves", nil, &out)
}

func (c *Client) GetSave(ctx context.Context, id string) (*Save, error) {
	var out Save
	return &out, c.do(ctx, http.MethodGet, "/v1/saves/"+url.PathEscape(id), nil, &out)
}

// ImportTemplate uploads a root filesystem tar (for example
// `docker export $(docker create python:3.12-slim)`) as template name.
func (c *Client) ImportTemplate(ctx context.Context, name string, rootfsTar io.Reader) (*Template, error) {
	var buf bytes.Buffer
	if err := c.doRaw(ctx, http.MethodPut, "/v1/templates/"+url.PathEscape(name), rootfsTar, &buf); err != nil {
		return nil, err
	}
	var t Template
	return &t, json.Unmarshal(buf.Bytes(), &t)
}

// PullTemplate builds template name from a container image in a registry (the
// image for the engine's architecture, all layers applied).
func (c *Client) PullTemplate(ctx context.Context, name string, req PullTemplate) (*Template, error) {
	var out Template
	return &out, c.do(ctx, http.MethodPost, "/v1/templates/"+url.PathEscape(name)+"/pull", req, &out)
}

func (c *Client) ListTemplates(ctx context.Context) ([]Template, error) {
	var out struct {
		Templates []Template `json:"templates"`
	}
	return out.Templates, c.do(ctx, http.MethodGet, "/v1/templates", nil, &out)
}

// GetTemplate returns one template (not_found if the engine has none by that name).
func (c *Client) GetTemplate(ctx context.Context, name string) (*Template, error) {
	var out Template
	return &out, c.do(ctx, http.MethodGet, "/v1/templates/"+url.PathEscape(name), nil, &out)
}

// SetTemplateWarmup sets a template's warm-up command (nil clears it): with
// a warm pool (cairnd --warm), workspaces of the template arrive with it
// already run, processes still running. Needs an admin token.
func (c *Client) SetTemplateWarmup(ctx context.Context, name string, command []string) (*Template, error) {
	var out Template
	return &out, c.do(ctx, http.MethodPut, "/v1/templates/"+url.PathEscape(name)+"/warmup", map[string]any{"command": command}, &out)
}

// SetQuota sets a workspace's quota (zero fields: unlimited). A workspace
// paused at its quota wakes on its next use once it is under the new one.
func (c *Client) SetQuota(ctx context.Context, id string, q Quota) (*Workspace, error) {
	var out Workspace
	return &out, c.do(ctx, http.MethodPut, "/v1/workspaces/"+url.PathEscape(id)+"/quota", q, &out)
}

// SetMCP replaces the MCP servers a workspace may use and the tools on each,
// from its next request on, without restarting it. Only a workspace made
// with MCP servers can change them; a server's secret must be one it was
// made with; the key's policy must allow the new list.
func (c *Client) SetMCP(ctx context.Context, id string, servers []MCPServer) (*Workspace, error) {
	if servers == nil {
		servers = []MCPServer{}
	}
	var out Workspace
	return &out, c.do(ctx, http.MethodPut, "/v1/workspaces/"+url.PathEscape(id)+"/mcp", map[string]any{"mcp": servers}, &out)
}

// SetWeb replaces a workspace's web rules (one made with web rules only).
func (c *Client) SetWeb(ctx context.Context, id string, rules WebRules) (*Workspace, error) {
	var out Workspace
	return &out, c.do(ctx, http.MethodPut, "/v1/workspaces/"+url.PathEscape(id)+"/web", map[string]any{"web": rules}, &out)
}

func (c *Client) DeleteTemplate(ctx context.Context, name string) error {
	return c.do(ctx, http.MethodDelete, "/v1/templates/"+url.PathEscape(name), nil, nil)
}

// DeleteSave hides a save. It can be undeleted until its PurgeAfter time.
func (c *Client) DeleteSave(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/v1/saves/"+url.PathEscape(id), nil, nil)
}

// UndeleteSave brings back a deleted save within its retention window.
func (c *Client) UndeleteSave(ctx context.Context, id string) (*Save, error) {
	var out Save
	return &out, c.do(ctx, http.MethodPost, "/v1/saves/"+url.PathEscape(id)+"/undelete", nil, &out)
}

// DiffSaves lists the files added, modified and removed from save from to
// save to. With from empty it compares with the save to came from (its
// parent). limit caps the changes listed (0: the engine's default, 1000).
func (c *Client) DiffSaves(ctx context.Context, to, from string, limit int) (*SaveDiff, error) {
	q := url.Values{}
	if from != "" {
		q.Set("from", from)
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	p := "/v1/saves/" + url.PathEscape(to) + "/diff"
	if len(q) > 0 {
		p += "?" + q.Encode()
	}
	var out SaveDiff
	return &out, c.do(ctx, http.MethodGet, p, nil, &out)
}

// PinSave pins a save: the engine's pruning keeps it and delete refuses it.
func (c *Client) PinSave(ctx context.Context, id string) (*Save, error) {
	var out Save
	return &out, c.do(ctx, http.MethodPost, "/v1/saves/"+url.PathEscape(id)+"/pin", nil, &out)
}

// UnpinSave lets pruning and delete treat a save like any other again.
func (c *Client) UnpinSave(ctx context.Context, id string) (*Save, error) {
	var out Save
	return &out, c.do(ctx, http.MethodDelete, "/v1/saves/"+url.PathEscape(id)+"/pin", nil, &out)
}

// VerifySave re-checks a save's checksums on the engine and returns its state:
// "ready", or "corrupt" / "missing" if its files are damaged or gone.
func (c *Client) VerifySave(ctx context.Context, id string) (*Save, error) {
	var out Save
	return &out, c.do(ctx, http.MethodPost, "/v1/saves/"+url.PathEscape(id)+"/verify", nil, &out)
}

func (c *Client) Resume(ctx context.Context, saveID string) (*Workspace, error) {
	return c.ResumeWith(ctx, saveID, ResumeOptions{})
}

// ResumeOptions changes how a resume treats a workspace the engine does not
// know.
type ResumeOptions struct {
	// Adopt re-creates a workspace the engine knows only from its save (made
	// on another server, through object storage) under its own ID and name.
	// Ask for it only when that server is gone: the engine cannot tell.
	Adopt bool
}

// ResumeWith is Resume with options.
func (c *Client) ResumeWith(ctx context.Context, saveID string, opts ResumeOptions) (*Workspace, error) {
	var out Workspace
	var body any
	if opts.Adopt {
		body = map[string]any{"adopt": true}
	}
	return &out, c.do(ctx, http.MethodPost, "/v1/saves/"+url.PathEscape(saveID)+"/resume", body, &out)
}

func (c *Client) Copy(ctx context.Context, saveID string, count int) ([]Workspace, error) {
	var out struct {
		Workspaces []Workspace `json:"workspaces"`
	}
	return out.Workspaces, c.do(ctx, http.MethodPost, "/v1/saves/"+url.PathEscape(saveID)+"/copies", map[string]int{"count": count}, &out)
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	if out == nil {
		return c.doRaw(ctx, method, path, body, nil)
	}
	var buf bytes.Buffer
	if err := c.doRaw(ctx, method, path, body, &buf); err != nil {
		return err
	}
	return json.Unmarshal(buf.Bytes(), out)
}

func (c *Client) doRaw(ctx context.Context, method, path string, body io.Reader, out io.Writer) error {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if key, ok := ctx.Value(idempotencyKeyCtx{}).(string); ok && key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return readError(resp)
	}
	if out != nil {
		_, err = io.Copy(out, resp.Body)
	}
	return err
}

func readError(resp *http.Response) error {
	var e struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	id := resp.Header.Get("X-Request-Id")
	if json.Unmarshal(data, &e) != nil || e.Error.Code == "" {
		return &Error{Status: resp.StatusCode, Code: "http_error", Message: strings.TrimSpace(string(data)), RequestID: id}
	}
	return &Error{Status: resp.StatusCode, Code: e.Error.Code, Message: e.Error.Message, RequestID: id}
}

// Secret is a stored secret as the engine shows it: never its value.
type Secret struct {
	Name      string    `json:"name"`
	Hosts     []string  `json:"hosts"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// SetSecret creates or replaces a secret: its value, and the hosts it may be
// sent to ("github.com", "*.githubusercontent.com", IPv4 ranges). The engine
// never returns the value.
func (c *Client) SetSecret(ctx context.Context, name, value string, hosts []string) (*Secret, error) {
	var out Secret
	body := map[string]any{"value": value, "hosts": hosts}
	return &out, c.do(ctx, http.MethodPut, "/v1/secrets/"+url.PathEscape(name), body, &out)
}

// ListSecrets lists secrets, without values.
func (c *Client) ListSecrets(ctx context.Context) ([]Secret, error) {
	var out struct {
		Secrets []Secret `json:"secrets"`
	}
	return out.Secrets, c.do(ctx, http.MethodGet, "/v1/secrets", nil, &out)
}

// DeleteSecret removes a secret.
func (c *Client) DeleteSecret(ctx context.Context, name string) error {
	return c.do(ctx, http.MethodDelete, "/v1/secrets/"+url.PathEscape(name), nil, nil)
}

// Key is an API key as the engine shows it. Token is set only in the answer
// that created it: keep it then, it is never shown again.
type Key struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Scope     string     `json:"scope"`          // read, write or admin
	Own       bool       `json:"own,omitempty"`  // sees and uses only the workspaces it made
	User      string     `json:"user,omitempty"` // the company's user it acts for (CreateUserKey)
	CreatedAt time.Time  `json:"created_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	Token     string     `json:"token,omitempty"`
	// Quota limits its workspaces' run time together; RunSeconds is that
	// run time so far.
	Quota      *Quota  `json:"quota,omitempty"`
	RunSeconds float64 `json:"run_seconds"`
}

// SetKeyQuota sets a key's run-time quota, for all its workspaces together
// (zero: none). Over it, they pause with their work and the key cannot
// create more until it is raised. Needs an admin token.
func (c *Client) SetKeyQuota(ctx context.Context, id string, q Quota) (*Key, error) {
	var out Key
	return &out, c.do(ctx, http.MethodPut, "/v1/keys/"+url.PathEscape(id)+"/quota", q, &out)
}

// CreateKey makes an API key for one caller (needs an admin token).
func (c *Client) CreateKey(ctx context.Context, name, scope string) (*Key, error) {
	var out Key
	return &out, c.do(ctx, http.MethodPost, "/v1/keys", map[string]string{"name": name, "scope": scope}, &out)
}

// CreateOwnKey makes a key that sees and uses only the workspaces it makes
// (and their saves and copies): one agent cannot touch another's work.
func (c *Client) CreateOwnKey(ctx context.Context, name, scope string) (*Key, error) {
	return c.CreateUserKey(ctx, name, scope, "")
}

// CreateUserKey makes an own key that acts for one of the company's users:
// every workspace it makes belongs to that user, and it cannot name another.
func (c *Client) CreateUserKey(ctx context.Context, name, scope, user string) (*Key, error) {
	var out Key
	return &out, c.do(ctx, http.MethodPost, "/v1/keys", map[string]any{"name": name, "scope": scope, "own": true, "user": user}, &out)
}

// ListKeys lists API keys, revoked ones included, never tokens.
func (c *Client) ListKeys(ctx context.Context) ([]Key, error) {
	var out struct {
		Keys []Key `json:"keys"`
	}
	return out.Keys, c.do(ctx, http.MethodGet, "/v1/keys", nil, &out)
}

// RevokeKey stops a key working, at once.
func (c *Client) RevokeKey(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/v1/keys/"+url.PathEscape(id), nil, nil)
}

// Diagnostics writes the engine's diagnostics bundle (.tar.gz) to w: facts
// about the engine, host and state, never workspace contents. Needs an
// admin token.
func (c *Client) Diagnostics(ctx context.Context, w io.Writer) error {
	return c.doRaw(ctx, http.MethodGet, "/v1/diagnostics", nil, w)
}

// Credential is one of a user's credentials: where the company keeps it
// (Ref, e.g. k8s://namespace/secret/key) and the hosts it may go to. Cairn
// never holds the value.
type Credential struct {
	User      string    `json:"user"`
	Name      string    `json:"name"`
	Hosts     []string  `json:"hosts"`
	Ref       string    `json:"ref"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// SetCredential records where one of user's credentials is kept (admin). A
// workspace of that user that names it (CreateWorkspace.Secrets) gets a
// placeholder; requests to its hosts carry the value, fetched when needed.
func (c *Client) SetCredential(ctx context.Context, user, name, ref string, hosts []string) (*Credential, error) {
	var out Credential
	return &out, c.do(ctx, http.MethodPut, "/v1/credentials/"+url.PathEscape(name),
		map[string]any{"user": user, "ref": ref, "hosts": hosts}, &out)
}

// ListCredentials lists one user's credentials ("" for every user's).
func (c *Client) ListCredentials(ctx context.Context, user string) ([]Credential, error) {
	var out struct {
		Credentials []Credential `json:"credentials"`
	}
	path := "/v1/credentials"
	if user != "" {
		path += "?user=" + url.QueryEscape(user)
	}
	return out.Credentials, c.do(ctx, http.MethodGet, path, nil, &out)
}

// DeleteCredential forgets one of user's credentials.
func (c *Client) DeleteCredential(ctx context.Context, user, name string) error {
	return c.do(ctx, http.MethodDelete, "/v1/credentials/"+url.PathEscape(name)+"?user="+url.QueryEscape(user), nil, nil)
}

// MCPServer is an MCP server a workspace may use: its endpoint, the tools it
// may call (["*"] for all; every call is recorded either way) and the
// credential or secret its requests carry, if any.
type MCPServer struct {
	Name   string   `json:"name"`
	URL    string   `json:"url"`
	Tools  []string `json:"tools"`
	Secret string   `json:"secret,omitempty"`
	// Hold names tools in Tools whose calls wait for a person to approve
	// them (["*"]: all of them). See Holds.
	Hold []string `json:"hold,omitempty"`
}

// Hold is a tool call waiting for a person, or answered by one
// (docs/design/mcp-holds.md). State is pending, sending, done, failed,
// unknown, denied, dropped or expired.
type Hold struct {
	ID          string          `json:"id"`
	WorkspaceID string          `json:"workspace_id"`
	Server      string          `json:"server"`
	Tool        string          `json:"tool"`
	Arguments   json.RawMessage `json:"arguments"`
	State       string          `json:"state"`
	SaveID      string          `json:"save_id"`
	Result      string          `json:"result,omitempty"`
	// SentBefore: an identical call from this workspace already went out.
	SentBefore bool      `json:"sent_before,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// Holds lists held tool calls, oldest first: one workspace's, or all with
// an empty workspace. Admin keys only.
func (c *Client) Holds(ctx context.Context, workspace string) ([]Hold, error) {
	var out struct {
		Holds []Hold `json:"holds"`
	}
	path := "/v1/holds"
	if workspace != "" {
		path += "?workspace=" + url.QueryEscape(workspace)
	}
	return out.Holds, c.do(ctx, http.MethodGet, path, nil, &out)
}

// ApproveHold sends a held call, once, and returns how it went. A call
// already answered is a conflict. Admin keys only.
func (c *Client) ApproveHold(ctx context.Context, id string) (*Hold, error) {
	var out Hold
	return &out, c.do(ctx, http.MethodPost, "/v1/holds/"+url.PathEscape(id)+"/approve", nil, &out)
}

// DenyHold refuses a held call: it is never sent. Admin keys only.
func (c *Client) DenyHold(ctx context.Context, id string) (*Hold, error) {
	var out Hold
	return &out, c.do(ctx, http.MethodPost, "/v1/holds/"+url.PathEscape(id)+"/deny", nil, &out)
}

// DropHolds withdraws a workspace's waiting calls (its agent was stopped)
// and returns how many.
func (c *Client) DropHolds(ctx context.Context, workspace string) (int, error) {
	var out struct {
		Dropped int `json:"dropped"`
	}
	return out.Dropped, c.do(ctx, http.MethodDelete, "/v1/workspaces/"+url.PathEscape(workspace)+"/holds", nil, &out)
}

// WebRules are what a workspace's requests to sites may do
// (docs/design/web-holds.md).
type WebRules struct {
	Hold        bool      `json:"hold"`
	Allow       []string  `json:"allow,omitempty"`
	Drop        []string  `json:"drop,omitempty"`
	Background  string    `json:"background,omitempty"`
	Quiet       bool      `json:"quiet,omitempty"`
	PersonUntil time.Time `json:"person_until,omitempty"`
}

// PolicyDocument is what a platform team keeps in git and applies: what the
// workspaces each key and each company user may be given
// (docs/design/policy.md). The applied document is the only way to grant
// access; requests can only ask for less.
type PolicyDocument struct {
	Version int               `json:"version" yaml:"version"`
	Default *Policy           `json:"default,omitempty" yaml:"default,omitempty"`
	Users   map[string]Policy `json:"users,omitempty" yaml:"users,omitempty"`
	Keys    map[string]Policy `json:"keys,omitempty" yaml:"keys,omitempty"` // by key name or ID
}

// Policy is one entry: empty lists allow nothing; "*" allows anything (in
// Hosts, also a network with no allow-list).
type Policy struct {
	Hosts       []string      `json:"hosts,omitempty" yaml:"hosts,omitempty"`
	MCP         []MCPGrant    `json:"mcp,omitempty" yaml:"mcp,omitempty"`
	Credentials []string      `json:"credentials,omitempty" yaml:"credentials,omitempty"`
	Docker      bool          `json:"docker,omitempty" yaml:"docker,omitempty"`
	Limits      *PolicyLimits `json:"limits,omitempty" yaml:"limits,omitempty"`
}

// MCPGrant is an MCP server workspaces may declare (URL "*": any) and the
// tools they may list for it ("*": any, and declaring "*").
type MCPGrant struct {
	URL   string   `json:"url" yaml:"url"`
	Tools []string `json:"tools" yaml:"tools"`
}

// PolicyLimits are the most a workspace may have; a request naming none
// gets these.
type PolicyLimits struct {
	CPUs     float64 `json:"cpus,omitempty" yaml:"cpus,omitempty"`
	MemoryMB int64   `json:"memory_mb,omitempty" yaml:"memory_mb,omitempty"`
	DiskMB   int64   `json:"disk_mb,omitempty" yaml:"disk_mb,omitempty"`
	RunHours float64 `json:"run_hours,omitempty" yaml:"run_hours,omitempty"`
}

// AppliedPolicy is the policy in force and who applied it.
type AppliedPolicy struct {
	Document   *PolicyDocument `json:"document"`
	SHA256     string          `json:"sha256,omitempty"`
	AppliedBy  string          `json:"applied_by,omitempty"`
	AppliedAt  *time.Time      `json:"applied_at,omitempty"`
	Source     string          `json:"source,omitempty"`
	LegacyKeys []string        `json:"legacy_keys"`
}

// ApplyResult is what an apply changed, or would change.
type ApplyResult struct {
	Changed bool     `json:"changed"`
	Diff    []string `json:"diff"`
	SHA256  string   `json:"sha256"`
	Applied bool     `json:"applied"`
}

// Policy returns the policy in force (admin).
func (c *Client) Policy(ctx context.Context) (*AppliedPolicy, error) {
	var out AppliedPolicy
	return &out, c.do(ctx, http.MethodGet, "/v1/policy", nil, &out)
}

// DiffPolicy says what applying doc would change, without changing anything
// (admin).
func (c *Client) DiffPolicy(ctx context.Context, doc PolicyDocument) (*ApplyResult, error) {
	var out ApplyResult
	return &out, c.do(ctx, http.MethodPost, "/v1/policy/apply", map[string]any{"document": doc, "dry_run": true}, &out)
}

// ApplyPolicy makes doc the policy in force (admin). base, if set, is the
// SHA-256 a diff was made against: if someone applied since, it is a
// conflict. Applying the policy in force changes nothing.
func (c *Client) ApplyPolicy(ctx context.Context, doc PolicyDocument, base string) (*ApplyResult, error) {
	var out ApplyResult
	return &out, c.do(ctx, http.MethodPost, "/v1/policy/apply", map[string]any{"document": doc, "base": base}, &out)
}
