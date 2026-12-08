package engine

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/AQLD/cairn/internal/runtime"
)

// A WebSocket handshake reaches the upstream with its Upgrade headers, a
// placeholder in it is swapped, and bytes then flow both ways.
func TestProxyPassesWebSockets(t *testing.T) {
	ctx := context.Background()
	e, err := Open(ctx, Config{DataDir: t.TempDir(), Runtime: runtime.NewHost(), SecretsKey: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	// the real transport refuses loopback; this test's upstream is on it
	e.proxyOnce.Do(func() {})
	e.proxyTr = &http.Transport{}

	gotAuth := make(chan string, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if webSocketUpgrade(r.Header) == "" {
			http.Error(w, "not a websocket", http.StatusBadRequest)
			return
		}
		gotAuth <- r.Header.Get("Authorization")
		conn, buf, _ := w.(http.Hijacker).Hijack()
		defer conn.Close()
		buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		buf.Flush()
		line, _ := buf.ReadString('\n')
		buf.WriteString("echo " + line)
		buf.Flush()
	}))
	defer upstream.Close()
	target := strings.TrimPrefix(upstream.URL, "http://")

	if _, err := e.SetSecret(ctx, "TOKEN", []byte("real-value"), []string{"127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	p := &proxy{e: e, ws: "ws_test", spec: Spec{Placeholders: map[string]string{"TOKEN": "cairn-secret-abc"}}}
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.forward(w, r, "http", target)
	}))
	defer front.Close()

	conn, err := net.Dial("tcp", strings.TrimPrefix(front.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "GET /socket HTTP/1.1\r\nHost: "+target+"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nAuthorization: Bearer cairn-secret-abc\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d, want 101", resp.StatusCode)
	}
	if a := <-gotAuth; a != "Bearer real-value" {
		t.Errorf("upstream got Authorization %q, want the swapped value", a)
	}
	io.WriteString(conn, "hello\n")
	line, err := br.ReadString('\n')
	if err != nil || line != "echo hello\n" {
		t.Errorf("stream: got %q, %v", line, err)
	}
}
