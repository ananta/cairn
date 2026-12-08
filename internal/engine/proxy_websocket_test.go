package engine

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/AQLD/cairn/internal/runtime"
)

// wsFrame encodes one frame; a client's frames are masked, a server's not.
func wsFrame(fin bool, op byte, payload []byte, masked bool) []byte {
	b0 := op
	if fin {
		b0 |= 0x80
	}
	out := []byte{b0}
	m := byte(0)
	if masked {
		m = 0x80
	}
	switch n := len(payload); {
	case n < 126:
		out = append(out, m|byte(n))
	case n < 1<<16:
		out = append(out, m|126, byte(n>>8), byte(n))
	default:
		out = append(out, m|127)
		out = binary.BigEndian.AppendUint64(out, uint64(n))
	}
	if !masked {
		return append(out, payload...)
	}
	key := []byte{1, 2, 3, 4}
	out = append(out, key...)
	for i, c := range payload {
		out = append(out, c^key[i%4])
	}
	return out
}

// readMessage reads frames until a whole data message, returning its payload
// (control frames are skipped).
func readMessage(t *testing.T, r *bufio.Reader) string {
	t.Helper()
	var msg []byte
	for {
		var h [2]byte
		if _, err := io.ReadFull(r, h[:]); err != nil {
			t.Fatalf("reading a frame: %v", err)
		}
		n := uint64(h[1] & 0x7f)
		switch n {
		case 126:
			var x [2]byte
			io.ReadFull(r, x[:])
			n = uint64(binary.BigEndian.Uint16(x[:]))
		case 127:
			var x [8]byte
			io.ReadFull(r, x[:])
			n = binary.BigEndian.Uint64(x[:])
		}
		p := make([]byte, n)
		if _, err := io.ReadFull(r, p); err != nil {
			t.Fatalf("reading a payload: %v", err)
		}
		if h[0]&0x0f >= 8 {
			continue
		}
		msg = append(msg, p...)
		if h[0]&0x80 != 0 {
			return string(msg)
		}
	}
}

// A WebSocket handshake reaches the upstream with its Upgrade headers and
// with a placeholder swapped; bytes then flow both ways, and a secret value
// the server echoes, even split across two frames, never reaches the client.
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

	type seen struct{ auth, ext string }
	got := make(chan seen, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if webSocketUpgrade(r.Header) == "" {
			http.Error(w, "not a websocket", http.StatusBadRequest)
			return
		}
		auth := r.Header.Get("Authorization")
		got <- seen{auth, r.Header.Get("Sec-WebSocket-Extensions")}
		conn, buf, _ := w.(http.Hijacker).Hijack()
		defer conn.Close()
		buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		// the credential echoed, split mid-value across two frames, with a ping between
		echo := "you sent " + auth + "!"
		cut := strings.Index(echo, "real-") + len("real-")
		buf.Write(wsFrame(false, 1, []byte(echo[:cut]), false))
		buf.Write(wsFrame(true, 9, []byte("ping"), false))
		buf.Write(wsFrame(true, 0, []byte(echo[cut:]), false))
		buf.Flush()
		// then echo what the client sends
		var h [6]byte
		if _, err := io.ReadFull(buf, h[:]); err != nil {
			return
		}
		p := make([]byte, h[1]&0x7f)
		io.ReadFull(buf, p)
		for i := range p {
			p[i] ^= h[2+i%4]
		}
		buf.Write(wsFrame(true, 1, append([]byte("echo "), p...), false))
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
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"+
		"Sec-WebSocket-Extensions: permessage-deflate\r\nAuthorization: Bearer cairn-secret-abc\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d, want 101", resp.StatusCode)
	}
	s := <-got
	if s.auth != "Bearer real-value" {
		t.Errorf("upstream got Authorization %q, want the swapped value", s.auth)
	}
	if s.ext != "" {
		t.Errorf("compression was offered upstream (%q): the proxy could not check the frames", s.ext)
	}
	if m := readMessage(t, br); m != "you sent Bearer **********!" {
		t.Errorf("the echoed value reached the client: %q", m)
	}
	conn.Write(wsFrame(true, 1, []byte("hello"), true))
	if m := readMessage(t, br); m != "echo hello" {
		t.Errorf("stream: got %q", m)
	}
}

// Without a secret in the handshake the stream is passed through as is.
func TestProxyPassesWebSocketsUnread(t *testing.T) {
	ctx := context.Background()
	e, err := Open(ctx, Config{DataDir: t.TempDir(), Runtime: runtime.NewHost()})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	e.proxyOnce.Do(func() {})
	e.proxyTr = &http.Transport{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	p := &proxy{e: e, ws: "ws_test"}
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { p.forward(w, r, "http", target) }))
	defer front.Close()
	conn, err := net.Dial("tcp", strings.TrimPrefix(front.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+target+"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
	br := bufio.NewReader(conn)
	if resp, err := http.ReadResponse(br, nil); err != nil || resp.StatusCode != 101 {
		t.Fatal(resp, err)
	}
	io.WriteString(conn, "not even frames\n")
	if line, err := br.ReadString('\n'); err != nil || line != "echo not even frames\n" {
		t.Errorf("got %q, %v", line, err)
	}
}
