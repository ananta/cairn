package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"
)

// The MCP gateway (docs/design/mcp-gateway.md): a workspace declares the
// remote MCP servers it may use and, for each, the tools it may call. The
// workspace's proxy reads the JSON-RPC sent to a declared server: a call to
// a tool off the list is answered with an error and never forwarded,
// tools/list answers only list allowed tools, methods it does not know are
// refused, and every tool call is recorded (never its argument values). A
// declared server is reachable only through the proxy, and declaring any
// turns the workspace's allow-list on, so an undeclared server is not
// reachable at all.

// MCPServer is one MCP server a workspace may use.
type MCPServer struct {
	Name string `json:"name"`
	// URL is the server's MCP endpoint (streamable HTTP), e.g.
	// https://tickets.internal/mcp.
	URL string `json:"url"`
	// Tools it may call; ["*"] for every tool (each call still recorded).
	Tools []string `json:"tools"`
	// Secret names a credential or secret (G5.9, G5.13) the requests carry:
	// the workspace gets a placeholder for it, as for Secrets.
	Secret string `json:"secret,omitempty"`
	// Hold names tools in Tools that run only after a person approves the
	// call (["*"]: every tool it may call).
	Hold []string `json:"hold,omitempty"`
}

// mcpNone is the allow-list a workspace with MCP servers and no allow-list
// of its own gets: it matches nothing, so nothing is reachable directly.
const mcpNone = "0.0.0.0/32"

const maxMCPBody = 4 << 20

func validateMCP(servers []MCPServer) error {
	seen := map[string]bool{}
	for _, s := range servers {
		if !validSecretName(s.Name) {
			return fmt.Errorf("%w: MCP server name %q: letters, digits and _ only", ErrInvalid, s.Name)
		}
		if seen[s.Name] {
			return fmt.Errorf("%w: MCP server %s declared twice", ErrInvalid, s.Name)
		}
		seen[s.Name] = true
		u, err := url.Parse(s.URL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf("%w: MCP server %s: url %q must be http(s)://host[:port]/path", ErrInvalid, s.Name, s.URL)
		}
		if len(s.Tools) == 0 {
			return fmt.Errorf("%w: MCP server %s: list the tools it may call ([\"*\"] for all)", ErrInvalid, s.Name)
		}
		for _, t := range s.Tools {
			if strings.TrimSpace(t) == "" {
				return fmt.Errorf("%w: MCP server %s: an empty tool name", ErrInvalid, s.Name)
			}
		}
		for _, t := range s.Hold {
			if t != "*" && !s.allows(t) {
				return fmt.Errorf("%w: MCP server %s: held tool %q is not one it may call", ErrInvalid, s.Name, t)
			}
		}
	}
	return nil
}

func (s *MCPServer) holds(tool string) bool {
	return slices.Contains(s.Hold, "*") || slices.Contains(s.Hold, tool)
}

// canonicalRPC rewrites a request as the gateway reads it, so that what is
// checked is what the server gets: a key repeated is kept once, and a key
// that differs from one the gateway reads only by case is refused (Go would
// match it; the server may not).
func canonicalRPC(body []byte) ([]byte, error) {
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, fmt.Errorf("more than one JSON value")
	}
	exact := func(o any, keys ...string) error {
		m, _ := o.(map[string]any)
		for k := range m {
			for _, want := range keys {
				if k != want && strings.EqualFold(k, want) {
					return fmt.Errorf("key %q looks like %q", k, want)
				}
			}
		}
		return nil
	}
	msgs, batch := v.([]any)
	if !batch {
		msgs = []any{v}
	}
	for _, m := range msgs {
		if err := exact(m, "jsonrpc", "id", "method", "params"); err != nil {
			return nil, err
		}
		o, _ := m.(map[string]any)
		if err := exact(o["params"], "name", "arguments"); err != nil {
			return nil, err
		}
	}
	return json.Marshal(v)
}

// mcpServerFor is the declared server a request goes to, or nil: same
// scheme, host and port, and a path at or under the server's.
func (p *proxy) mcpServerFor(scheme, target, path string) *MCPServer {
	servers := p.mcpServers()
	for i := range servers {
		s := &servers[i]
		u, err := url.Parse(s.URL)
		if err != nil || u.Scheme != scheme {
			continue
		}
		if hostPort(u) != withPort(target, scheme) {
			continue
		}
		base := strings.TrimSuffix(u.EscapedPath(), "/")
		if path == base || path == base+"/" || strings.HasPrefix(path, base+"/") || base == "" {
			return s
		}
	}
	return nil
}

// mcpHost reports whether host is one of the declared servers' hosts.
func (p *proxy) mcpHost(host string) bool {
	for _, s := range p.mcpServers() {
		if u, err := url.Parse(s.URL); err == nil && u.Hostname() == host {
			return true
		}
	}
	return false
}

func hostPort(u *url.URL) string { return withPort(u.Host, u.Scheme) }

func withPort(hostport, scheme string) string {
	if _, _, err := net.SplitHostPort(hostport); err == nil {
		return hostport
	}
	if scheme == "https" {
		return net.JoinHostPort(hostport, "443")
	}
	return net.JoinHostPort(hostport, "80")
}

func (s *MCPServer) allows(tool string) bool {
	for _, t := range s.Tools {
		if t == "*" || t == tool {
			return true
		}
	}
	return false
}

// rpcMessage is a JSON-RPC message as far as the gateway reads it.
type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// mcpCall is a tools/call the gateway saw, for the audit.
type mcpCall struct {
	id      string
	tool    string
	args    []string // argument names only
	refused string   // why it was refused, if it was
}

// allowedMethod: what a workspace may send a declared server besides
// tools/call (checked by tool).
func allowedMethod(m string) bool {
	switch {
	case m == "initialize" || m == "ping" || m == "tools/list" || m == "tools/call":
		return true
	case strings.HasPrefix(m, "notifications/"):
		return true
	}
	return false
}

// checkMCP reads a request to a declared server. It returns the calls it
// saw, whether a tools/list is asked (its answer must be filtered), and, if
// any message is refused, the JSON-RPC answer to send instead of forwarding.
func checkMCP(s *MCPServer, body []byte) (calls []mcpCall, lists bool, refusal []byte, err error) {
	trimmed, err := canonicalRPC(body)
	if err != nil {
		return nil, false, nil, fmt.Errorf("not a JSON-RPC message: %v", err)
	}
	batch := len(trimmed) > 0 && trimmed[0] == '['
	var msgs []rpcMessage
	if batch {
		err = json.Unmarshal(trimmed, &msgs)
	} else {
		var m rpcMessage
		err = json.Unmarshal(trimmed, &m)
		msgs = []rpcMessage{m}
	}
	if err != nil || len(msgs) == 0 {
		return nil, false, nil, fmt.Errorf("not a JSON-RPC message")
	}
	var answers []map[string]any
	refused := false
	for _, m := range msgs {
		if m.JSONRPC != "2.0" || m.Method == "" {
			if len(m.ID) > 0 && m.Method == "" {
				continue // a response to a server's request (sampling, elicitation)
			}
			return nil, false, nil, fmt.Errorf("not a JSON-RPC 2.0 request")
		}
		reason := ""
		switch {
		case m.Method == "tools/call":
			var p struct {
				Name      string                     `json:"name"`
				Arguments map[string]json.RawMessage `json:"arguments"`
			}
			_ = json.Unmarshal(m.Params, &p)
			c := mcpCall{id: string(m.ID), tool: p.Name}
			for k := range p.Arguments {
				c.args = append(c.args, k)
			}
			sort.Strings(c.args)
			if !s.allows(p.Name) {
				reason = "tool " + p.Name + " is not allowed in this workspace"
				c.refused = reason
			}
			calls = append(calls, c)
		case m.Method == "tools/list":
			lists = true
		case !allowedMethod(m.Method):
			reason = "method " + m.Method + " is not allowed in this workspace"
		}
		if reason != "" {
			refused = true
		}
		if len(m.ID) > 0 {
			a := map[string]any{"jsonrpc": "2.0", "id": json.RawMessage(m.ID)}
			if reason != "" {
				a["error"] = map[string]any{"code": -32001, "message": reason}
			} else {
				a["error"] = map[string]any{"code": -32002, "message": "not sent: another request in this batch was refused"}
			}
			answers = append(answers, a)
		}
	}
	if !refused {
		return calls, lists, nil, nil
	}
	// a batch with a refused message is answered here whole: nothing in it
	// reaches the server
	if batch {
		refusal, _ = json.Marshal(answers)
	} else if len(answers) > 0 {
		refusal, _ = json.Marshal(answers[0])
	} else {
		refusal = []byte{}
	}
	return calls, lists, refusal, nil
}

// filterToolList removes tools the workspace may not call from tools/list
// answers in a response body: plain JSON (one object or a batch) or a
// server-sent event stream of them.
func filterToolList(s *MCPServer, contentType string, body []byte) []byte {
	if strings.HasPrefix(contentType, "text/event-stream") {
		var out bytes.Buffer
		for _, line := range bytes.SplitAfter(body, []byte("\n")) {
			if data, ok := bytes.CutPrefix(line, []byte("data:")); ok {
				nl := bytes.HasSuffix(data, []byte("\n"))
				filtered := filterJSONTools(s, bytes.TrimSpace(data))
				out.WriteString("data: ")
				out.Write(filtered)
				if nl {
					out.WriteString("\n")
				}
				continue
			}
			out.Write(line)
		}
		return out.Bytes()
	}
	return filterJSONTools(s, body)
}

func filterJSONTools(s *MCPServer, body []byte) []byte {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return body
	}
	if trimmed[0] == '[' {
		var msgs []map[string]any
		if json.Unmarshal(trimmed, &msgs) != nil {
			return body
		}
		for _, m := range msgs {
			filterOne(s, m)
		}
		b, _ := json.Marshal(msgs)
		return b
	}
	var m map[string]any
	if json.Unmarshal(trimmed, &m) != nil {
		return body
	}
	if !filterOne(s, m) {
		return body
	}
	b, _ := json.Marshal(m)
	return b
}

// filterOne drops disallowed tools from a tools/list result; it reports
// whether m was one.
func filterOne(s *MCPServer, m map[string]any) bool {
	res, _ := m["result"].(map[string]any)
	tools, ok := res["tools"].([]any)
	if !ok {
		return false
	}
	kept := []any{}
	for _, t := range tools {
		tm, _ := t.(map[string]any)
		if name, _ := tm["name"].(string); s.allows(name) {
			kept = append(kept, t)
		}
	}
	res["tools"] = kept
	return true
}

// mcpForward handles a request to a declared server: check, forward (with
// the request's secrets swapped in by the caller), filter, record.
func (p *proxy) mcpForward(w http.ResponseWriter, r *http.Request, out *http.Request, s *MCPServer, roundTrip func(*http.Request) (*http.Response, error)) {
	start := time.Now()
	var calls []mcpCall
	lists := false
	// only a POST is read: nothing else may carry a message past the checks
	if r.Method != http.MethodPost {
		if r.Method != http.MethodGet && r.Method != http.MethodDelete {
			p.noteMCP(r, s, nil, "refused", "method "+r.Method, time.Since(start))
			http.Error(w, "cairn proxy: "+r.Method+" is not allowed on an MCP server", http.StatusMethodNotAllowed)
			return
		}
		out.Body, out.ContentLength = http.NoBody, 0
	}
	if r.Method == http.MethodPost {
		body, err := io.ReadAll(io.LimitReader(r.Body, maxMCPBody+1))
		if err != nil || len(body) > maxMCPBody {
			p.noteMCP(r, s, nil, "refused", "request body too large or unreadable", time.Since(start))
			http.Error(w, "cairn proxy: MCP request too large", http.StatusRequestEntityTooLarge)
			return
		}
		var refusal []byte
		calls, lists, refusal, err = checkMCP(s, body)
		if err != nil {
			p.noteMCP(r, s, nil, "refused", err.Error(), time.Since(start))
			http.Error(w, "cairn proxy: "+err.Error(), http.StatusBadRequest)
			return
		}
		if refusal != nil {
			for _, c := range calls {
				status := "refused"
				if c.refused == "" {
					status = "not sent"
				}
				p.noteMCP(r, s, &c, status, c.refused, time.Since(start))
			}
			if len(calls) == 0 {
				p.noteMCP(r, s, nil, "refused", "a method this workspace may not use", time.Since(start))
			}
			if len(refusal) == 0 {
				w.WriteHeader(http.StatusAccepted) // a refused notification: nothing to answer
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(refusal)
			return
		}
		if body, err = canonicalRPC(body); err != nil {
			http.Error(w, "cairn proxy: "+err.Error(), http.StatusBadRequest)
			return
		}
		if p.holdCalls(w, r, s, body, calls) {
			return
		}
		out.Body = io.NopCloser(bytes.NewReader(body))
		out.ContentLength = int64(len(body))
	}
	resp, err := roundTrip(out)
	if err != nil {
		for _, c := range calls {
			p.noteMCP(r, s, &c, "error", err.Error(), time.Since(start))
		}
		http.Error(w, "cairn proxy: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	status := "ok"
	if resp.StatusCode >= 400 {
		status = "error"
	}
	for _, c := range calls {
		p.noteMCP(r, s, &c, status, "", time.Since(start))
	}
	removeHopHeaders(resp.Header)
	if !lists {
		for k, vs := range resp.Header {
			w.Header()[k] = vs
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
		return
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMCPBody))
	if err != nil {
		http.Error(w, "cairn proxy: "+err.Error(), http.StatusBadGateway)
		return
	}
	body = filterToolList(s, resp.Header.Get("Content-Type"), body)
	for k, vs := range resp.Header {
		if !strings.EqualFold(k, "Content-Length") {
			w.Header()[k] = vs
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(body)
}

// noteMCP records one tool call (or a refused request) in the activity log:
// server, tool, argument names, status, duration; never argument values.
func (p *proxy) noteMCP(r *http.Request, s *MCPServer, c *mcpCall, status, why string, took time.Duration) {
	data := map[string]any{"server": s.Name, "url": s.URL, "status": status, "ms": took.Milliseconds()}
	if p.spec.User != "" {
		data["user"] = p.spec.User
	}
	summary := fmt.Sprintf("%s: %s", s.Name, status)
	if c != nil {
		data["tool"], data["arguments"] = c.tool, c.args
		summary = fmt.Sprintf("%s.%s → %s in %dms", s.Name, c.tool, status, took.Milliseconds())
	}
	if why != "" {
		data["reason"] = why
		summary += " (" + why + ")"
	}
	var err error
	if status == "refused" {
		err = fmt.Errorf("%s", why)
	}
	p.e.note(p.e.asOwner(r.Context(), p.ws), p.ws, "mcp_call", summary, err, data)
}

// SetMCP replaces the MCP servers a workspace may use and the tools on each
// (G5.11.7). The declarations belong to the workspace: recorded first, they
// reach its proxy on the next request, without a restart; copies get them,
// restarts keep them, and a rewind leaves them as they are now. Only a
// workspace made with MCP servers runs behind the gateway, so only it can
// change them, and emptying the list never opens its network. A server's
// secret must be one the workspace was made with: its placeholder is in the
// workspace's environment from its start. The caller's policy is checked
// (G5.14.6).
func (e *Engine) SetMCP(ctx context.Context, id string, servers []MCPServer) (*Workspace, error) {
	if servers == nil {
		servers = []MCPServer{}
	}
	if len(servers) > 0 {
		if err := validateMCP(servers); err != nil {
			return nil, err
		}
	}
	e.specMu.Lock()
	defer e.specMu.Unlock()
	w, err := e.liveWorkspace(ctx, id)
	if err != nil {
		return nil, err
	}
	spec, err := specOf(w)
	if err != nil {
		return nil, err
	}
	if !spec.MCPGateway && len(spec.MCP) == 0 {
		return nil, fmt.Errorf("%w: workspace %s was made without MCP servers, so it does not run behind the MCP gateway: declare them when making a workspace", ErrConflict, id)
	}
	for _, s := range servers {
		if s.Secret != "" && !slices.Contains(spec.Secrets, s.Secret) {
			return nil, fmt.Errorf("%w: MCP server %s: credential %s is not one this workspace was made with (its credentials are fixed when it is made)", ErrInvalid, s.Name, s.Secret)
		}
	}
	if err := e.checkPolicy(ctx, "mcp_change", id, spec.User, asked{MCP: servers}, nil); err != nil {
		return nil, err
	}
	old := spec.MCP
	spec.MCP, spec.MCPGateway = servers, true
	raw, err := json.Marshal(spec)
	if err != nil {
		return nil, err
	}
	if err := e.store.SetSpec(ctx, id, raw); err != nil {
		return nil, err
	}
	e.liveMCP.Store(id, servers) // the running proxy's next request sees it
	names := func(l []MCPServer) []string {
		out := []string{}
		for _, s := range l {
			out = append(out, s.Name+"("+strings.Join(s.Tools, ",")+")")
		}
		return out
	}
	e.note(ctx, id, "mcp_change", fmt.Sprintf("MCP servers: %s → %s", strings.Join(names(old), " "), strings.Join(names(servers), " ")), nil,
		map[string]any{"before": names(old), "after": names(servers)})
	return e.GetWorkspace(ctx, id)
}

// mcpServers is what the workspace's proxy checks now: the declarations as
// last changed, or as it started with.
func (p *proxy) mcpServers() []MCPServer {
	if v, ok := p.e.liveMCP.Load(p.ws); ok {
		return v.([]MCPServer)
	}
	return p.spec.MCP
}
