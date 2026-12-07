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
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"content":[]}}`))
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
		p.mcpForward(rec, r, r.Clone(ctx), &server, func(*http.Request) (*http.Response, error) {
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
