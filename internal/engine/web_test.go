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

// A submission to a site waits for a person; page loads pass; an approval
// sends exactly the held request, once; card numbers never leave.
func TestWebHolds(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	var posts []string
	var gets atomic.Int32
	status := 200
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			gets.Add(1)
			_, _ = w.Write([]byte("<form method=post>"))
			return
		}
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		posts = append(posts, r.Header.Get("Cookie")+"|"+string(b))
		code := status
		mu.Unlock()
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Location", "/thanks")
		w.WriteHeader(code)
		_, _ = w.Write([]byte("booked table 7"))
	}))
	defer site.Close()
	target := strings.TrimPrefix(site.URL, "http://")
	sent := func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), posts...) }

	e, err := Open(ctx, Config{DataDir: t.TempDir(), Runtime: runtime.NewHost()})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	e.proxyOnce.Do(func() { e.proxyTr = &http.Transport{} }) // the test site is on loopback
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
	spec.Web = &WebRules{Hold: true}
	raw, _ := json.Marshal(spec)
	if err := e.store.SetSpec(ctx, w.ID, raw); err != nil {
		t.Fatal(err)
	}
	p := &proxy{e: e, ws: w.ID, spec: spec}
	do := func(method, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://"+target+"/book", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Cookie", "session=abc")
		rec := httptest.NewRecorder()
		p.forward(rec, r, "http", target)
		return rec
	}
	holds := func() []Hold {
		h, err := e.Holds(ctx, "", w.ID)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}

	if rec := do(http.MethodGet, ""); rec.Code != 200 || gets.Load() != 1 {
		t.Fatalf("a page load: %d, gets %d", rec.Code, gets.Load())
	}
	fetch := httptest.NewRequest(http.MethodPost, "http://"+target+"/repo.git/git-upload-pack", strings.NewReader("0032want 0123"))
	fetch.Header.Set("Content-Type", "application/x-git-upload-pack-request")
	rec0 := httptest.NewRecorder()
	p.forward(rec0, fetch, "http", target)
	if rec0.Code != 200 || len(sent()) != 1 {
		t.Fatalf("a git fetch was held: %d", rec0.Code)
	}
	mu.Lock()
	posts = nil
	mu.Unlock()
	const form = "name=Sam&guests=2&password=hunter2"
	rec := do(http.MethodPost, form)
	if rec.Code != http.StatusAccepted || rec.Header().Get("Cairn-Hold") == "" || len(sent()) != 0 {
		t.Fatalf("a submission was not held: %d %q, sent %v", rec.Code, rec.Body.String(), sent())
	}
	do(http.MethodPost, form) // the same again is the same card
	if h := holds(); len(h) != 1 || h[0].Server != webServer || h[0].Tool != "POST 127.0.0.1" {
		t.Fatalf("holds %+v", h)
	}
	var args webArguments
	if err := json.Unmarshal(holds()[0].Arguments, &args); err != nil {
		t.Fatal(err)
	}
	if args.Fields["name"] != "Sam" || args.Fields["guests"] != "2" || strings.Contains(args.Fields["password"], "hunter2") {
		t.Fatalf("the card shows %+v", args.Fields)
	}
	if b, _ := json.Marshal(holds()[0]); strings.Contains(string(b), "session=abc") {
		t.Fatal("the held request's cookie is in the API's answer")
	}

	if rec := do(http.MethodPost, "card=4111 1111 1111 1111&exp=12/30"); rec.Code != http.StatusForbidden || len(holds()) != 1 {
		t.Fatalf("a card number: %d, holds %d", rec.Code, len(holds()))
	}

	if _, err := e.SetWeb(ctx, w.ID, WebRules{Hold: true, Drop: []string{"127.0.0.1"}}); err != nil {
		t.Fatal(err)
	}
	if rec := do(http.MethodPost, "event=view"); rec.Code != http.StatusNoContent || len(sent()) != 0 || len(holds()) != 1 {
		t.Fatalf("a dropped site: %d, sent %v", rec.Code, sent())
	}
	if _, err := e.SetWeb(ctx, w.ID, WebRules{Hold: true, Quiet: true}); err != nil {
		t.Fatal(err)
	}
	beaconReq := httptest.NewRequest(http.MethodPost, "http://"+target+"/events", strings.NewReader("[{}]"))
	beaconReq.Header.Set("Sec-Fetch-Mode", "no-cors")
	beaconReq.Header.Set("Sec-Fetch-Dest", "empty")
	rec = httptest.NewRecorder()
	p.forward(rec, beaconReq, "http", target)
	if rec.Code != http.StatusNoContent || len(sent()) != 0 || len(holds()) != 1 {
		t.Fatalf("a beacon: %d, sent %v, holds %d", rec.Code, sent(), len(holds()))
	}
	if rec := do(http.MethodPost, "name=Quiet"); rec.Code != http.StatusAccepted {
		t.Fatalf("quiet dropped a real submission: %d", rec.Code)
	}
	xhr := httptest.NewRequest(http.MethodPost, "http://"+target+"/api/like", strings.NewReader(`{"id":1}`))
	xhr.Header.Set("Sec-Fetch-Mode", "cors")
	xhr.Header.Set("Sec-Fetch-Dest", "empty")
	xhr.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	p.forward(rec, xhr, "http", target)
	if rec.Code != http.StatusForbidden || rec.Header().Get("Cairn-Blocked") == "" || len(sent()) != 0 || len(holds()) != 2 {
		t.Fatalf("a page's background request: %d, sent %v, holds %d", rec.Code, sent(), len(holds()))
	}
	nav := httptest.NewRequest(http.MethodPost, "http://"+target+"/book", strings.NewReader("name=Nav"))
	nav.Header.Set("Sec-Fetch-Mode", "navigate")
	nav.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	p.forward(rec, nav, "http", target)
	if rec.Code != http.StatusAccepted || len(holds()) != 3 {
		t.Fatalf("a form submission: %d, holds %d", rec.Code, len(holds()))
	}
	if _, err := e.SetWeb(ctx, w.ID, WebRules{Hold: true, Allow: []string{"127.0.0.1"}}); err != nil {
		t.Fatal(err)
	}
	if rec := do(http.MethodPost, "q=1"); rec.Code != 200 || len(sent()) != 1 {
		t.Fatalf("an allowed site: %d, sent %v", rec.Code, sent())
	}
	if _, err := e.SetWeb(ctx, w.ID, WebRules{Hold: true, PersonUntil: time.Now().Add(10 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if rec := do(http.MethodPost, "user=sam&password=x"); rec.Code != 200 || len(sent()) != 2 {
		t.Fatalf("the person at the wheel: %d, sent %v", rec.Code, sent())
	}
	if _, err := e.SetWeb(ctx, w.ID, WebRules{Hold: true, PersonUntil: time.Now().Add(2 * time.Hour)}); err == nil {
		t.Fatal("a two-hour person window was accepted")
	}
	if _, err := e.SetWeb(ctx, w.ID, WebRules{Hold: true}); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	var wins atomic.Int32
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if h, err := e.ApproveHold(ctx, holds()[0].ID); err == nil && h.State == HoldDone {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	all := sent()
	if wins.Load() != 1 || len(all) != 3 || all[2] != "session=abc|"+form {
		t.Fatalf("approvals that won %d; sent %v", wins.Load(), all)
	}
	if h := holds()[0]; !strings.Contains(h.Result, "HTTP 200") || !strings.Contains(h.Result, "/thanks") || !strings.Contains(h.Result, "booked table 7") {
		t.Fatalf("result %q", h.Result)
	}

	mu.Lock()
	status = 502
	mu.Unlock()
	do(http.MethodPost, "name=Lee")
	last := holds()[len(holds())-1]
	if h, err := e.ApproveHold(ctx, last.ID); err != nil || h.State != HoldUnknown {
		t.Fatalf("a 502 after sending: %+v %v", h, err)
	}
	if _, err := e.ApproveHold(ctx, last.ID); err == nil {
		t.Fatal("an unclear send was sent again")
	}
}

func TestCardNumbers(t *testing.T) {
	for s, want := range map[string]bool{
		"4111111111111111":             true,
		"card=4111-1111-1111-1111&x":   true,
		"5500 0000 0000 0004":          true,
		"phone=4155550123":             false, // too short
		"order=1234567890123456":       false, // fails Luhn
		"id=0000000000000000":          false,
		"ts=17330000000000000000000":   false,
		`{"amount":42,"currency":"$"}`: false,
	} {
		if got := cardNumber([]byte(s)); got != want {
			t.Errorf("%q: %v, want %v", s, got, want)
		}
	}
}

func TestWebEgressNeverCarriesSecrets(t *testing.T) {
	e, err := Open(context.Background(), Config{DataDir: t.TempDir(), Runtime: runtime.NewHost(), SecretsKey: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if _, err := e.SetSecret(context.Background(), "T", []byte("v"), []string{"web"}); err == nil {
		t.Fatal(`a secret may be sent to "web"`)
	}
}
