package runtime

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A program that ignores the proxy and dials port 443 itself is handed to the
// proxy as a CONNECT for the name it asked for; a refusal closes it.
func TestRedirectedTLSBecomesConnect(t *testing.T) {
	cert := httptest.NewTLSServer(http.NotFoundHandler()).TLS.Certificates[0]
	asked := make(chan string, 4)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked <- r.Method + " " + r.Host
		if r.Host != "allowed.test:443" {
			http.Error(w, "not on the allow-list", http.StatusForbidden)
			return
		}
		conn, buf, _ := w.(http.Hijacker).Hijack()
		io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
		// what the server read past the CONNECT is the program's TLS hello
		early := make([]byte, buf.Reader.Buffered())
		buf.Read(early)
		tc := tls.Server(&prefixed{Conn: conn, r: io.MultiReader(strings.NewReader(string(early)), conn)}, &tls.Config{Certificates: []tls.Certificate{cert}})
		br := bufio.NewReader(tc)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		io.WriteString(tc, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhi "+req.URL.Path[1:3])
		tc.Close()
	})}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	defer ln.Close()
	go serveRedirectedTLS(ln, srv)

	dial := func(name string) (*http.Response, error) {
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", ln.Addr().String(),
			&tls.Config{ServerName: name, InsecureSkipVerify: true})
		if err != nil {
			return nil, err
		}
		defer c.Close()
		io.WriteString(c, "GET /ok HTTP/1.1\r\nHost: "+name+"\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body = io.NopCloser(strings.NewReader(string(b)))
		}
		return resp, err
	}

	resp, err := dial("allowed.test")
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(resp.Body); string(b) != "hi ok" {
		t.Errorf("body %q", b)
	}
	if got := <-asked; got != "CONNECT allowed.test:443" {
		t.Errorf("proxy got %q", got)
	}
	if _, err := dial("blocked.test"); err == nil {
		t.Error("a refused name still connected")
	}
	if got := <-asked; got != "CONNECT blocked.test:443" {
		t.Errorf("proxy got %q", got)
	}
}

func TestRedirectedPlainHTTPTakesProxyForm(t *testing.T) {
	var got string
	h := plainHTTP(func(w http.ResponseWriter, r *http.Request) { got = r.URL.String() })
	h(httptest.NewRecorder(), httptest.NewRequest("GET", "/a?b=1", nil))
	if got != "http://example.com/a?b=1" {
		t.Errorf("got %q", got)
	}
	got = ""
	r := httptest.NewRequest("GET", "/", nil)
	r.Host = "bad host\r\nX: y"
	w := httptest.NewRecorder()
	h(w, r)
	if got != "" || w.Code != http.StatusBadRequest {
		t.Errorf("a bad Host went through: %q %d", got, w.Code)
	}
}

type prefixed struct {
	net.Conn
	r io.Reader
}

func (p *prefixed) Read(b []byte) (int, error) { return p.r.Read(b) }
