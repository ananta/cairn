package engine

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AQLD/cairn/internal/runtime"
)

func TestHeldCalls(t *testing.T) {
	ctx := context.Background()
	var sent atomic.Int32
	mail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), "tools/call") {
			sent.Add(1)
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"sent as msg 42"}]}}`))
	}))
	defer mail.Close()

	now := time.Now()
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	dir := t.TempDir()
	open := func() *Engine {
		e, err := Open(ctx, Config{DataDir: dir, Runtime: runtime.NewHost(), Now: clock})
		if err != nil {
			t.Fatal(err)
		}
		e.proxyOnce.Do(func() { e.proxyTr = &http.Transport{} }) // the test server is on loopback
		return e
	}
	e := open()
	w, err := e.CreateWorkspace(ctx, CreateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	row, err := e.liveWorkspace(ctx, w.ID)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := specOf(row)
	if err != nil {
		t.Fatal(err)
	}
	server := MCPServer{Name: "mail", URL: mail.URL, Tools: []string{"read", "send"}, Hold: []string{"send"}}
	spec.MCP = []MCPServer{server}
	raw, _ := json.Marshal(spec)
	if err := e.store.SetSpec(ctx, w.ID, raw); err != nil {
		t.Fatal(err)
	}
	p := &proxy{e: e, ws: w.ID, spec: spec}

	call := func(args string) string {
		body := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"send","arguments":` + args + `}}`
		r := httptest.NewRequest(http.MethodPost, mail.URL, strings.NewReader(body))
		mu.Lock()
		now = now.Add(time.Second)
		mu.Unlock()
		rec := httptest.NewRecorder()
		p.mcpForward(rec, r, r.Clone(ctx), &server, nil, func(*http.Request) (*http.Response, error) {
			t.Fatal("a held call was forwarded")
			return nil, nil
		})
		return rec.Body.String()
	}
	last := func() Hold {
		h, err := e.Holds(ctx, "", w.ID)
		if err != nil || len(h) == 0 {
			t.Fatal(h, err)
		}
		return h[len(h)-1]
	}

	if a := call(`{"to":"dana"}`); !strings.Contains(a, "waiting for the user's approval") {
		t.Fatal(a)
	}
	call(`{"to":"dana"}`) // a retry is the same hold
	holds, _ := e.Holds(ctx, "", w.ID)
	saves, _ := e.ListSaves(ctx, w.ID)
	if len(holds) != 1 || len(saves) != 1 || holds[0].Save != saves[0].ID || sent.Load() != 0 {
		t.Fatalf("holds %v saves %v sent %d", holds, saves, sent.Load())
	}

	var wg sync.WaitGroup
	var wins atomic.Int32
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if h, err := e.ApproveHold(ctx, holds[0].ID); err == nil && h.State == HoldDone {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 || sent.Load() != 1 {
		t.Fatalf("approvals that won %d, sends %d", wins.Load(), sent.Load())
	}
	if h := last(); h.Result != "sent as msg 42" {
		t.Fatalf("the server's answer is not kept on the hold: %q", h.Result)
	}

	call(`{"to":"dana"}`) // the same again, after it went out
	if h := last(); !h.SentBefore {
		t.Fatal("not flagged as sent before")
	}
	if _, err := e.DenyHold(ctx, last().ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ApproveHold(ctx, last().ID); err == nil {
		t.Fatal("approved after deny")
	}

	call(`{"to":"lee"}`)
	mu.Lock()
	now = now.Add(25 * time.Hour)
	mu.Unlock()
	if _, err := e.ApproveHold(ctx, last().ID); err == nil || last().State != HoldExpired {
		t.Fatal("approved after a day", last().State)
	}

	call(`{"to":"mom"}`)
	if n, err := e.DropHolds(ctx, w.ID); err != nil || n != 1 {
		t.Fatal(n, err)
	}

	call(`{"to":"x"}`) // the engine dies while sending it
	id := last().ID
	if _, err := e.answer(ctx, id, HoldSending); err != nil {
		t.Fatal(err)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	e = open()
	defer e.Close()
	if h := last(); h.State != HoldUnknown {
		t.Fatal(h.State)
	}
	if _, err := e.ApproveHold(ctx, id); err == nil || sent.Load() != 1 {
		t.Fatal("sent again after a crash", sent.Load())
	}
}

// An approved call goes out with the headers the agent's call carried its
// credential in (here x-api-key, not Authorization), with the value swapped
// in; its save is kept pinned only while the call waits; and an answer says
// whether the same call already went out.
func TestHeldCallKeepsItsCredentialHeader(t *testing.T) {
	ctx := context.Background()
	var gotKey, gotAuth atomic.Value
	mail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), "tools/call") {
			gotKey.Store(r.Header.Get("X-Api-Key"))
			gotAuth.Store(r.Header.Get("Authorization"))
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"ok"}]}}`))
	}))
	defer mail.Close()
	e, err := Open(ctx, Config{DataDir: t.TempDir(), Runtime: runtime.NewHost(), SecretsKey: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	e.proxyOnce.Do(func() { e.proxyTr = &http.Transport{} })
	if _, err := e.SetSecret(ctx, "MAIL_KEY", []byte("real-mail-key"), []string{"127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	w, err := e.CreateWorkspace(ctx, CreateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	row, _ := e.liveWorkspace(ctx, w.ID)
	spec, _ := specOf(row)
	// what a runtime with network control gives it (the host runtime cannot)
	spec.Secrets, spec.Placeholders = []string{"MAIL_KEY"}, map[string]string{"MAIL_KEY": "cairn-secret-mailkey"}
	server := MCPServer{Name: "mail", URL: mail.URL, Tools: []string{"send"}, Hold: []string{"send"}, Secret: "MAIL_KEY"}
	spec.MCP = []MCPServer{server}
	raw, _ := json.Marshal(spec)
	if err := e.store.SetSpec(ctx, w.ID, raw); err != nil {
		t.Fatal(err)
	}
	p := &proxy{e: e, ws: w.ID, spec: spec}
	ph := spec.Placeholders["MAIL_KEY"]
	call := func() Hold {
		body := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"send","arguments":{"to":"dana"}}}`
		r := httptest.NewRequest(http.MethodPost, mail.URL, strings.NewReader(body))
		r.Header.Set("X-Api-Key", ph)
		r.Header.Set("User-Agent", "agent/1") // carries no placeholder: not kept
		p.mcpForward(httptest.NewRecorder(), r, r.Clone(ctx), &server, nil, func(*http.Request) (*http.Response, error) {
			t.Fatal("a held call was forwarded")
			return nil, nil
		})
		hs, _ := e.Holds(ctx, "", w.ID)
		return hs[len(hs)-1]
	}
	pinned := func(save string) bool {
		sv, err := e.GetSave(ctx, save)
		if err != nil {
			t.Fatal(err)
		}
		return sv.Pinned
	}

	h := call()
	if !pinned(h.Save) {
		t.Fatal("the save before a waiting call is not pinned")
	}
	if len(h.headers) != 1 || h.headers.Get("X-Api-Key") != ph {
		t.Fatalf("headers kept: %v", h.headers)
	}
	if a, err := e.ApproveHold(ctx, h.ID); err != nil || a.State != HoldDone {
		t.Fatal(a, err)
	}
	if k, _ := gotKey.Load().(string); k != "real-mail-key" {
		t.Fatalf("the server got x-api-key %q, want the value", k)
	}
	if a, _ := gotAuth.Load().(string); a != "" {
		t.Fatalf("the call gained an Authorization header the agent never sent: %q", a)
	}
	if pinned(h.Save) {
		t.Fatal("the save stays pinned after the call was answered")
	}

	again := call()
	if d, err := e.DenyHold(ctx, again.ID); err != nil || !d.SentBefore {
		t.Fatalf("a deny of a call already sent does not say so: %+v %v", d, err)
	}
	if pinned(again.Save) {
		t.Fatal("a denied call's save stays pinned")
	}
}
