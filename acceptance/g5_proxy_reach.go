package acceptance

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/AQLD/cairn/client"
)

// G5.9.10 and G5.9.11: the proxy for programs that ignore it, and for
// answers that echo a secret.

// noProxyClient makes a request from inside the workspace with every proxy
// setting removed, as a program that ignores them would. Modes:
//
//	url URL [AUTH]              urllib, no proxy; AUTH names an env var sent as Bearer
//	tls ADDR NAME               TLS to ADDR:443 asking for NAME, then GET / with Host NAME
//	http ADDR HOST              plain GET / to ADDR:80 with Host HOST
const noProxyClient = `
import os, socket, ssl, sys, urllib.request
for k in list(os.environ):
    if k.lower().endswith("_proxy"):
        del os.environ[k]
mode = sys.argv[1]
try:
    if mode == "url":
        h = {"Authorization": "Bearer " + os.environ[sys.argv[3]]} if len(sys.argv) > 3 else {}
        op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        print(op.open(urllib.request.Request(sys.argv[2], headers=h), timeout=15).read().decode())
    else:
        addr, name = sys.argv[2], sys.argv[3]
        s = socket.create_connection((addr, 443 if mode == "tls" else 80), 10)
        if mode == "tls":
            s = ssl.create_default_context().wrap_socket(s, server_hostname=name)
        s.sendall(("GET / HTTP/1.0\r\nHost: " + name + "\r\n\r\n").encode())
        data = b""
        while True:
            d = s.recv(4096)
            if not d:
                break
            data += d
        print(data.decode(errors="replace"))
except Exception as x:
    print("ERROR", type(x).__name__, x)
    sys.exit(1)
`

// waitListening waits for test servers to accept connections.
func waitListening(e *Env, addrs ...string) {
	e.T.Helper()
	deadline := time.Now().Add(30 * time.Second) // a loaded CI host starts Python slowly
	for _, addr := range addrs {
		for {
			c, err := net.DialTimeout("tcp", addr, time.Second)
			if err == nil {
				c.Close()
				break
			}
			if time.Now().After(deadline) {
				e.T.Fatalf("test server %s did not start: %v", addr, err)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
}

func runNoProxy(e *Env, ws string, args ...string) (string, bool) {
	e.T.Helper()
	res, err := e.C.Exec(e.Ctx, ws, client.Exec{Command: append([]string{"python3", "-c", noProxyClient}, args...), TimeoutMS: 40_000})
	e.Must(err)
	return strings.TrimSpace(res.Stdout + res.Stderr), res.ExitCode == 0
}

// wsEchoServer answers GET with what Authorization it got (gzipped when
// asked), and a WebSocket handshake with a message saying the same, split
// across two frames, then echoes one message. It says, in a header, whether
// it was offered an extension (compression).
const wsEchoServer = `
import base64, gzip, hashlib, http.server, ssl, struct, sys
cert, key, ip, port = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
def frame(fin, op, data):
    b = bytes([(0x80 if fin else 0) | op])
    n = len(data)
    if n < 126:
        b += bytes([n])
    elif n < 65536:
        b += bytes([126]) + struct.pack(">H", n)
    else:
        b += bytes([127]) + struct.pack(">Q", n)
    return b + data
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def do_GET(self):
        said = ("you sent " + self.headers.get("Authorization", "")).encode()
        if self.headers.get("Upgrade", "").lower() == "websocket":
            acc = base64.b64encode(hashlib.sha1((self.headers["Sec-WebSocket-Key"] + GUID).encode()).digest()).decode()
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", acc)
            self.send_header("X-Offered-Extensions", "yes" if self.headers.get("Sec-WebSocket-Extensions") else "no")
            self.end_headers()
            cut = len(said) - 5  # inside the value
            self.wfile.write(frame(False, 1, said[:cut]) + frame(True, 0, said[cut:]))
            self.wfile.flush()
            h = self.rfile.read(2)
            n = h[1] & 0x7f
            if n == 126:
                n = struct.unpack(">H", self.rfile.read(2))[0]
            mk = self.rfile.read(4)
            p = bytes(c ^ mk[i % 4] for i, c in enumerate(self.rfile.read(n)))
            self.wfile.write(frame(True, 1, b"echo " + p))
            self.wfile.flush()
            self.close_connection = True
            return
        body = said
        self.send_response(200)
        if "gzip" in self.headers.get("Accept-Encoding", ""):
            body = gzip.compress(body)
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
srv = http.server.ThreadingHTTPServer((ip, port), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
`

// wsClient opens a WebSocket through the workspace's proxy (HTTPS_PROXY),
// sending $API_TOKEN as Bearer and offering compression, prints the status
// line, whether the server was offered an extension, the first message, and
// the echo of "hello".
const wsClient = `
import base64, os, socket, ssl, struct, sys, urllib.parse
host, port = sys.argv[1], int(sys.argv[2])
px = urllib.parse.urlparse(os.environ["HTTPS_PROXY"])
s = socket.create_connection((px.hostname, px.port), 10)
s.sendall(("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n" % (host, port, host, port)).encode())
r = b""
while not r.endswith(b"\r\n\r\n"):
    r += s.recv(1)
if b" 200 " not in r.split(b"\r\n")[0]:
    print("CONNECT refused", r); sys.exit(1)
t = ssl.create_default_context().wrap_socket(s, server_hostname=host)
t.settimeout(15)
key = base64.b64encode(os.urandom(16)).decode()
t.sendall(("GET /ws HTTP/1.1\r\nHost: %s:%d\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\n"
           "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: permessage-deflate\r\nAuthorization: Bearer %s\r\n\r\n"
           % (host, port, key, os.environ["API_TOKEN"])).encode())
f = t.makefile("rb")
head = b""
while not head.endswith(b"\r\n\r\n"):
    head += f.read(1)
print("STATUS", head.split(b"\r\n")[0].decode())
print("OFFERED", "x-offered-extensions: yes" in head.decode().lower())
def message():
    out = b""
    while True:
        h = f.read(2)
        n = h[1] & 0x7f
        if n == 126:
            n = struct.unpack(">H", f.read(2))[0]
        elif n == 127:
            n = struct.unpack(">Q", f.read(8))[0]
        p = f.read(n)
        if h[0] & 0x0f >= 8:
            continue
        out += p
        if h[0] & 0x80:
            return out.decode()
print("FIRST", message())
mk, data = os.urandom(4), b"hello"
t.sendall(bytes([0x81, 0x80 | len(data)]) + mk + bytes(c ^ mk[i % 4] for i, c in enumerate(data)))
print("SECOND", message())
`

func init() {
	register("G5.9.10", func(e *Env) {
		w := newSecretWorld(e)
		value := secretValue()
		_, err := e.C.SetSecret(e.Ctx, "API_TOKEN", value, []string{"allowed.test"})
		e.Must(err)
		// on the allowed address: HTTPS on 443 (certificate for both names) and HTTP on 80
		cert, key := filepath.Join(w.dir, "names.crt"), filepath.Join(w.dir, "names.key")
		w.ca.issueFor(e, cert, key, w.allowedIP, "allowed.test", "other.test")
		tlsSrv := exec.Command("ip", "netns", "exec", w.ns, "python3", filepath.Join(w.dir, "echo.py"), cert, key, w.allowedIP, filepath.Join(w.dir, "names.log"))
		tlsSrv.Env = append(os.Environ(), "PORT=443")
		e.Must(tlsSrv.Start())
		e.T.Cleanup(func() { _ = tlsSrv.Process.Kill(); _ = tlsSrv.Wait() })
		site := filepath.Join(w.dir, "site")
		e.Must(os.MkdirAll(site, 0o755))
		e.Must(os.WriteFile(filepath.Join(site, "hello.txt"), []byte("hello from allowed\n"), 0o644))
		plain := exec.Command("ip", "netns", "exec", w.ns, "python3", "-m", "http.server", "80", "--bind", w.allowedIP, "--directory", site)
		e.Must(plain.Start())
		e.T.Cleanup(func() { _ = plain.Process.Kill(); _ = plain.Wait() })
		waitListening(e, w.allowedIP+":443", w.allowedIP+":80")

		ws, err := e.C.CreateWorkspace(e.Ctx, client.CreateWorkspace{Name: "ignores-proxy", Secrets: []string{"API_TOKEN"}, Egress: []string{"allowed.test"}})
		e.Must(err)

		// HTTPS by name, no proxy settings: through the proxy, secret swapped in
		out, ok := runNoProxy(e, ws.ID, "url", "https://allowed.test/", "API_TOKEN")
		if !ok || !strings.Contains(out, sha("Bearer "+value)) {
			e.T.Fatalf("HTTPS to an allowed name without proxy settings: %s", out)
		}
		// plain HTTP by name
		if out, ok := runNoProxy(e, ws.ID, "url", "http://allowed.test/hello.txt"); !ok || !strings.Contains(out, "hello from allowed") {
			e.T.Fatalf("HTTP to an allowed name without proxy settings: %s", out)
		}
		// a name off the allow-list: refused, by TLS name and by Host
		if out, ok := runNoProxy(e, ws.ID, "tls", w.allowedIP, "other.test"); ok && !strings.Contains(out, "ERROR") {
			e.T.Fatalf("TLS naming a host off the allow-list got an answer: %s", out)
		}
		if out, _ := runNoProxy(e, ws.ID, "http", w.allowedIP, "other.test"); !strings.Contains(out, "403") {
			e.T.Fatalf("HTTP naming a host off the allow-list: %s, want the proxy's 403", out)
		}
		// connecting to the other address while naming the allowed one reaches
		// the allowed one: the proxy dials the name, not the address
		out, ok = runNoProxy(e, ws.ID, "tls", w.otherIP, "allowed.test")
		if !ok || !strings.Contains(out, "200") || strings.Contains(out, "Directory listing") {
			e.T.Fatalf("a TLS connection to %s naming allowed.test: %s, want the allowed host's answer", w.otherIP, out)
		}
	})

	register("G5.9.11", func(e *Env) {
		w := newSecretWorld(e)
		value := secretValue()
		_, err := e.C.SetSecret(e.Ctx, "API_TOKEN", value, []string{w.allowedIP})
		e.Must(err)
		script := filepath.Join(w.dir, "ws.py")
		e.Must(os.WriteFile(script, []byte(wsEchoServer), 0o644))
		srv := exec.Command("ip", "netns", "exec", w.ns, "python3", script, w.certFile, w.keyFile, w.allowedIP, "8444")
		e.Must(srv.Start())
		e.T.Cleanup(func() { _ = srv.Process.Kill(); _ = srv.Wait() })
		waitListening(e, w.allowedIP+":8444")
		ws, err := e.C.CreateWorkspace(e.Ctx, client.CreateWorkspace{Name: "echoes", Secrets: []string{"API_TOKEN"}})
		e.Must(err)
		ph := strings.TrimSpace(e.Sh(ws.ID, `printf %s "$API_TOKEN"`))

		url := "https://" + w.allowedIP + ":8444/echo"
		for _, h := range []map[string]string{
			{"Authorization": "Bearer $API_TOKEN"},
			{"Authorization": "Bearer $API_TOKEN", "Accept-Encoding": "gzip"},
		} {
			out, ok := call(e, ws.ID, url, h)
			if !ok || strings.Contains(out, value) || !strings.Contains(out, "you sent Bearer "+ph) {
				e.T.Fatalf("an answer echoing the value (%v): %q, want the placeholder in its place", h, out)
			}
		}

		res, err := e.C.Exec(e.Ctx, ws.ID, client.Exec{Command: []string{"python3", "-c", wsClient, w.allowedIP, "8444"}, TimeoutMS: 40_000})
		e.Must(err)
		out := res.Stdout + res.Stderr
		if res.ExitCode != 0 || !strings.Contains(out, "STATUS HTTP/1.1 101") {
			e.T.Fatalf("WebSocket through the proxy: %s", out)
		}
		if strings.Contains(out, value) {
			e.T.Fatalf("the value echoed in a WebSocket message reached the workspace: %s", out)
		}
		if !strings.Contains(out, "FIRST you sent Bearer "+strings.Repeat("*", len(value))+"\n") {
			e.T.Fatalf("the first message: %s, want the value as asterisks", out)
		}
		if !strings.Contains(out, "OFFERED False") {
			e.T.Fatalf("the server was offered compression, which the proxy cannot check: %s", out)
		}
		if !strings.Contains(out, "SECOND echo hello") {
			e.T.Fatalf("messages do not flow both ways: %s", out)
		}
	})
}
