package acceptance

import (
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/AQLD/cairn/client"
)

// G13.7: a workspace that may browse anywhere ("web") with web rules has its
// submissions held for a person; page loads pass; a page's background send is
// blocked; an approval sends exactly the held request, once.

const webSite = `
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
log = sys.argv[2]
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", "5"); self.end_headers(); self.wfile.write(b"hello")
    def do_POST(self):
        b = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        open(log, "a").write(self.path + " " + b.decode() + "\n")
        self.send_response(303); self.send_header("Location", "/thanks"); self.send_header("Content-Length", "0"); self.end_headers()
ThreadingHTTPServer((sys.argv[1], 80), H).serve_forever()
`

const webClient = `
import sys, urllib.request, urllib.error
method, url = sys.argv[1], sys.argv[2]
headers = dict(h.split(": ", 1) for h in sys.argv[4:])
data = sys.argv[3].encode() if sys.argv[3] else None
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a): return None
try:
    r = urllib.request.build_opener(NoRedirect).open(urllib.request.Request(url, data=data, method=method, headers=headers), timeout=20)
    print(r.status, r.headers.get("Cairn-Hold", ""))
except urllib.error.HTTPError as e:
    print(e.code, e.headers.get("Cairn-Hold", "") or e.headers.get("Cairn-Blocked", ""))
`

func init() {
	register("G13.7", func(e *Env) {
		world := newEgressNet(e)
		dir := e.T.TempDir()
		script, log := filepath.Join(dir, "site.py"), filepath.Join(dir, "posts.log")
		e.Must(os.WriteFile(script, []byte(webSite), 0o644))
		e.Must(os.WriteFile(log, nil, 0o644))
		srv := exec.Command("ip", "netns", "exec", world.ns, "python3", script, world.otherIP, log)
		e.Must(srv.Start())
		e.T.Cleanup(func() { _ = srv.Process.Kill(); _ = srv.Wait() })
		deadline := time.Now().Add(30 * time.Second)
		for {
			c, err := net.DialTimeout("tcp", world.otherIP+":80", time.Second)
			if err == nil {
				c.Close()
				break
			}
			if time.Now().After(deadline) {
				e.T.Fatal("test site did not start")
			}
			time.Sleep(100 * time.Millisecond)
		}
		ws, err := e.C.CreateWorkspace(e.Ctx, client.CreateWorkspace{Name: "web-holds", Egress: []string{"web"},
			Web: &client.WebRules{Hold: true}})
		e.Must(err)
		e.Must(e.C.WriteFile(e.Ctx, ws.ID, "/tmp/c.py", []byte(webClient)))
		site := "http://" + world.otherIP + "/form"
		call := func(method, body string, headers ...string) (code, mark string) {
			out, err := e.C.Run(e.Ctx, ws.ID, append([]string{"python3", "/tmp/c.py", method, site, body}, headers...)...)
			e.Must(err)
			f := strings.Fields(out)
			if len(f) == 0 {
				e.T.Fatalf("no answer: %q", out)
			}
			if len(f) > 1 {
				mark = f[1]
			}
			return f[0], mark
		}
		posts := func() []string {
			b, _ := os.ReadFile(log)
			return strings.Fields(strings.TrimSpace(string(b)))
		}

		if code, _ := call("GET", ""); code != "200" {
			e.T.Fatalf("a page load through the proxy: %s", code)
		}
		code, hold := call("POST", "name=Sam&guests=2")
		if code != "202" || !strings.HasPrefix(hold, "hold_") || len(posts()) != 0 {
			e.T.Fatalf("a program's submission: %s %q, site got %v", code, hold, posts())
		}
		if code, _ := call("POST", "x=1", "Sec-Fetch-Mode: cors", "Sec-Fetch-Dest: empty"); code != "403" || len(posts()) != 0 {
			e.T.Fatalf("a page's background send: %s, site got %v", code, posts())
		}
		holds, err := e.C.Holds(e.Ctx, ws.ID)
		e.Must(err)
		if len(holds) != 1 || holds[0].Server != "web" || holds[0].Tool != "POST "+world.otherIP || holds[0].State != "pending" {
			e.T.Fatalf("holds: %+v", holds)
		}
		var args struct {
			Fields map[string]string `json:"fields"`
		}
		e.Must(json.Unmarshal(holds[0].Arguments, &args))
		if args.Fields["name"] != "Sam" || args.Fields["guests"] != "2" {
			e.T.Fatalf("the card shows %s", holds[0].Arguments)
		}
		h, err := e.C.ApproveHold(e.Ctx, holds[0].ID)
		e.Must(err)
		if h.State != "done" || !strings.Contains(h.Result, "303") {
			e.T.Fatalf("approved: %+v", h)
		}
		if _, err := e.C.ApproveHold(e.Ctx, holds[0].ID); err == nil {
			e.T.Fatal("approved twice")
		}
		if p := posts(); len(p) != 2 || p[0] != "/form" || p[1] != "name=Sam&guests=2" {
			e.T.Fatalf("the site got %v, want the held request once", p)
		}
	})
}
