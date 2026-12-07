package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/AQLD/cairn/internal/save"
	"github.com/AQLD/cairn/internal/store"
)

// Held tool calls (docs/design/mcp-holds.md): a call to a tool on a server's
// Hold list is not forwarded. The gateway saves the workspace, records the
// call, and answers at once that it waits for approval. Only an approval
// sends it, once.

const (
	HoldPending  = "pending"
	HoldSending  = "sending"
	HoldDone     = "done"
	HoldFailed   = "failed"  // the server answered that it did not work
	HoldUnknown  = "unknown" // it may or may not have arrived: never retried
	HoldDenied   = "denied"
	HoldExpired  = "expired"
	HoldDropped  = "dropped"
	holdLifetime = 24 * time.Hour
)

// Hold is a tool call held for a person.
type Hold struct {
	ID        string          `json:"id"`
	Workspace string          `json:"workspace_id"`
	Server    string          `json:"server"`
	Tool      string          `json:"tool"`
	Arguments json.RawMessage `json:"arguments"`
	State     string          `json:"state"`
	Save      string          `json:"save_id"`
	Result    string          `json:"result,omitempty"`
	// SentBefore: an identical call from this workspace already went out.
	SentBefore bool      `json:"sent_before,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// holdCalls answers a request that calls a held tool; false leaves the
// request to be forwarded.
func (p *proxy) holdCalls(w http.ResponseWriter, r *http.Request, s *MCPServer, body []byte, calls []mcpCall) bool {
	held := false
	for _, c := range calls {
		held = held || s.holds(c.tool)
	}
	if !held {
		return false
	}
	var msg struct {
		ID     json.RawMessage `json:"id"`
		Params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		} `json:"params"`
	}
	// one held call at a time, with an id to answer: a batch is not split
	if err := json.Unmarshal(body, &msg); err != nil || len(msg.ID) == 0 {
		p.noteMCP(r, s, &calls[0], "refused", "a held tool must be called on its own, with an id", 0)
		http.Error(w, "cairn proxy: call a tool that needs approval on its own, not in a batch", http.StatusBadRequest)
		return true
	}
	// the call is kept even if the agent hangs up
	ctx := p.e.asOwner(context.WithoutCancel(r.Context()), p.ws)
	h, err := p.e.addHold(ctx, p.ws, s.Name, msg.Params.Name, msg.Params.Arguments)
	text := ""
	if err != nil {
		p.noteMCP(r, s, &calls[0], "refused", "could not hold it: "+err.Error(), 0)
		text = "Not done: this call needs approval and could not be recorded. Nothing was sent."
	} else {
		p.noteMCP(r, s, &calls[0], "held", "", 0)
		text = "Not done yet: waiting for the user's approval (" + h.ID + "). Do not retry, and do not say it was done."
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg.ID,
		"result": map[string]any{"isError": err != nil, "content": []any{map[string]any{"type": "text", "text": text}}}})
	return true
}

func (e *Engine) addHold(ctx context.Context, ws, server, tool string, args json.RawMessage) (Hold, error) {
	e.holdMu.Lock()
	defer e.holdMu.Unlock()
	if len(args) == 0 {
		args = json.RawMessage("{}")
	}
	holds, err := e.Holds(ctx, "", ws)
	if err != nil {
		return Hold{}, err
	}
	for _, h := range holds { // an agent that retries gets the same card
		if h.State == HoldPending && h.Server == server && h.Tool == tool && bytes.Equal(h.Arguments, args) {
			return h, nil
		}
	}
	sv, err := e.SaveWith(ctx, ws, SaveOptions{Kind: save.Quick})
	if err != nil {
		return Hold{}, fmt.Errorf("save before holding: %w", err)
	}
	now := e.cfg.Now()
	h := store.Hold{ID: newID("hold"), WorkspaceID: ws, Server: server, Tool: tool, Arguments: string(args),
		State: HoldPending, SaveID: sv.ID, CreatedAt: now, ExpiresAt: now.Add(holdLifetime)}
	if err := e.store.AddHold(ctx, h); err != nil {
		return Hold{}, err
	}
	return holdOf(h), nil
}

func holdOf(h store.Hold) Hold {
	return Hold{ID: h.ID, Workspace: h.WorkspaceID, Server: h.Server, Tool: h.Tool, Arguments: json.RawMessage(h.Arguments),
		State: h.State, Save: h.SaveID, Result: h.Result, CreatedAt: h.CreatedAt, ExpiresAt: h.ExpiresAt}
}

// Holds lists held calls, all or one workspace's or one by id, expiring the
// ones nobody answered in time.
func (e *Engine) Holds(ctx context.Context, id, ws string) ([]Hold, error) {
	rows, err := e.store.Holds(ctx, id, ws)
	if err != nil {
		return nil, err
	}
	out := []Hold{}
	for _, row := range rows {
		if row.State == HoldPending && !e.cfg.Now().Before(row.ExpiresAt) {
			if _, err := e.store.MoveHold(ctx, row.ID, HoldPending, HoldExpired, "", e.cfg.Now()); err != nil {
				return nil, err
			}
			row.State = HoldExpired
		}
		out = append(out, holdOf(row))
	}
	sent := map[string]bool{}
	for i := range out {
		h := &out[i]
		key := h.Workspace + "\x00" + h.Server + "\x00" + h.Tool + "\x00" + string(h.Arguments)
		h.SentBefore = sent[key]
		if h.State == HoldDone || h.State == HoldUnknown {
			sent[key] = true
		}
	}
	return out, nil
}

func (e *Engine) hold(ctx context.Context, id string) (Hold, error) {
	if id == "" {
		return Hold{}, fmt.Errorf("%w: no hold named", ErrInvalid)
	}
	all, err := e.Holds(ctx, id, "")
	if err != nil {
		return Hold{}, err
	}
	if len(all) == 0 {
		return Hold{}, fmt.Errorf("%w: hold %s", ErrNotFound, id)
	}
	return all[0], nil
}

// answer moves a pending hold to state; a hold already answered is a conflict.
func (e *Engine) answer(ctx context.Context, id, state string) (Hold, error) {
	h, err := e.hold(ctx, id)
	if err != nil {
		return Hold{}, err
	}
	ok, err := e.store.MoveHold(ctx, id, HoldPending, state, "", e.cfg.Now())
	if err != nil {
		return Hold{}, err
	}
	if !ok {
		return Hold{}, fmt.Errorf("%w: hold %s is %s, not pending", ErrConflict, id, h.State)
	}
	h.State = state
	e.note(ctx, h.Workspace, "mcp_hold", fmt.Sprintf("%s.%s %s", h.Server, h.Tool, state), nil, map[string]any{"hold": id, "state": state})
	return h, nil
}

// DenyHold refuses a held call: it is never sent.
func (e *Engine) DenyHold(ctx context.Context, id string) (Hold, error) {
	return e.answer(ctx, id, HoldDenied)
}

// DropHolds withdraws every pending call of a workspace (its agent was
// stopped, or it is gone).
func (e *Engine) DropHolds(ctx context.Context, ws string) (int, error) {
	holds, err := e.Holds(ctx, "", ws)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, h := range holds {
		if h.State == HoldPending {
			if _, err := e.answer(ctx, h.ID, HoldDropped); err == nil {
				n++
			}
		}
	}
	return n, nil
}

// ApproveHold sends a held call, once. The state moves to sending before
// anything leaves, so a second approval, or an engine that dies mid-send,
// can never send it again.
func (e *Engine) ApproveHold(ctx context.Context, id string) (Hold, error) {
	ctx = context.WithoutCancel(ctx)
	h, err := e.hold(ctx, id)
	if err != nil {
		return Hold{}, err
	}
	// what the workspace may use now, not when the call was made
	w, err := e.liveWorkspace(ctx, h.Workspace)
	if err != nil {
		return Hold{}, err
	}
	spec, err := specOf(w)
	if err != nil {
		return Hold{}, err
	}
	var server *MCPServer
	for i := range spec.MCP {
		if spec.MCP[i].Name == h.Server && spec.MCP[i].allows(h.Tool) {
			server = &spec.MCP[i]
		}
	}
	if server == nil {
		return Hold{}, fmt.Errorf("%w: the workspace may no longer call %s.%s", ErrForbidden, h.Server, h.Tool)
	}
	if _, err := e.answer(ctx, id, HoldSending); err != nil {
		return Hold{}, err
	}
	state, result := e.send(ctx, &proxy{e: e, ws: h.Workspace, spec: spec}, *server, h)
	if _, err := e.store.MoveHold(ctx, id, HoldSending, state, result, e.cfg.Now()); err != nil {
		return Hold{}, err
	}
	e.note(ctx, h.Workspace, "mcp_hold", fmt.Sprintf("%s.%s %s", h.Server, h.Tool, state), nil, map[string]any{"hold": id, "state": state})
	h.State, h.Result = state, result
	return h, nil
}

// send opens its own MCP session (the agent's may be long gone) and makes the
// held call with the workspace owner's credential.
func (e *Engine) send(ctx context.Context, p *proxy, s MCPServer, h Hold) (state, result string) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	u, err := url.Parse(s.URL)
	if err != nil {
		return HoldFailed, err.Error()
	}
	session := ""
	post := func(msg map[string]any) (int, []byte, error) {
		body, err := json.Marshal(msg)
		if err != nil {
			return 0, nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.URL, bytes.NewReader(body))
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if session != "" {
			req.Header.Set("Mcp-Session-Id", session)
		}
		if ph := p.spec.Placeholders[s.Secret]; s.Secret != "" && ph != "" {
			req.Header.Set("Authorization", "Bearer "+ph)
			if _, err := p.swap(ctx, req.Header, u.Hostname()); err != nil {
				return 0, nil, err
			}
		}
		resp, err := e.proxyTransport().RoundTrip(req)
		if err != nil {
			return 0, nil, err
		}
		defer resp.Body.Close()
		if id := resp.Header.Get("Mcp-Session-Id"); id != "" {
			session = id
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, maxMCPBody))
		return resp.StatusCode, data, err
	}
	status, _, err := post(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{"protocolVersion": "2025-03-26", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "cairn", "version": "1"}}})
	if err != nil || status >= 300 {
		return HoldFailed, fmt.Sprintf("not sent: could not reach the server (status %d, %v)", status, err)
	}
	if _, _, err := post(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}); err != nil {
		return HoldFailed, "not sent: " + err.Error()
	}
	status, data, err := post(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{"name": h.Tool, "arguments": h.Arguments}})
	if err != nil || status >= 500 {
		return HoldUnknown, fmt.Sprintf("no clear answer (status %d, %v)", status, err)
	}
	if status >= 300 {
		return HoldFailed, fmt.Sprintf("the server answered %d", status)
	}
	// plain JSON, or the data lines of an event stream
	for _, line := range strings.Split(string(data), "\n") {
		var answer struct {
			ID     json.Number     `json:"id"`
			Error  json.RawMessage `json:"error"`
			Result *struct {
				IsError bool `json:"isError"`
			} `json:"result"`
		}
		if json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "data:"))), &answer) != nil || answer.ID != "2" {
			continue
		}
		if answer.Error != nil || (answer.Result != nil && answer.Result.IsError) {
			return HoldFailed, "the server said the call failed"
		}
		return HoldDone, ""
	}
	return HoldUnknown, "the server's answer could not be read"
}

// recoverHolds: a hold left sending by a dead engine may have arrived.
func (e *Engine) recoverHolds(ctx context.Context) error {
	holds, err := e.store.Holds(ctx, "", "")
	if err != nil {
		return err
	}
	for _, h := range holds {
		if h.State == HoldSending {
			if _, err := e.store.MoveHold(ctx, h.ID, HoldSending, HoldUnknown, "the engine stopped while sending", e.cfg.Now()); err != nil {
				return err
			}
		}
	}
	return nil
}
