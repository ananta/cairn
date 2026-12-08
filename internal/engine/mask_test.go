package engine

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/AQLD/cairn/internal/runtime"
)

// A value is masked wherever the reads split it, and nothing else changes.
func TestMaskCopy(t *testing.T) {
	values := map[string]string{"s3cr3t-value": "cairn-secret-1", "other": "cairn-secret-2"}
	for _, in := range []string{
		"", "plain text", "token=s3cr3t-value;", "s3cr3t-values and other things", "s3cr3t-valu", "trailing s3cr3t-",
	} {
		want := strings.NewReplacer("s3cr3t-value", "cairn-secret-1", "other", "cairn-secret-2").Replace(in)
		var out bytes.Buffer
		// one byte per read: every split there is
		if err := maskCopy(&out, iotest.OneByteReader(strings.NewReader(in)), values); err != nil {
			t.Fatal(err)
		}
		if out.String() != want {
			t.Errorf("%q: got %q, want %q", in, out.String(), want)
		}
	}
}

// What is written as it comes is all but a tail that could start a value:
// an event stream is not held back.
func TestMaskCopyDoesNotHoldOrdinaryData(t *testing.T) {
	pr, pw := io.Pipe()
	out := &syncBuf{c: make(chan string, 4)}
	go func() { _ = maskCopy(out, pr, map[string]string{"s3cr3t": "ph"}) }()
	pw.Write([]byte("data: hello\n\n"))
	if got := <-out.c; got != "data: hello\n\n" {
		t.Fatalf("got %q", got)
	}
	pw.Write([]byte("data: s3c"))
	if got := <-out.c; got != "data: " {
		t.Fatalf("got %q, want the part that cannot start the value", got)
	}
	pw.Write([]byte("r3t\n"))
	if got := <-out.c; got != "ph\n" {
		t.Fatalf("got %q", got)
	}
	pw.Close()
}

type syncBuf struct{ c chan string }

func (b *syncBuf) Write(p []byte) (int, error) { b.c <- string(p); return len(p), nil }

// Frames keep their sizes; a value split across a message's frames, around a
// control frame, is masked; a compressed or masked frame ends the stream.
func TestMaskWebSocket(t *testing.T) {
	values := map[string]string{"real-value": "cairn-secret-abc"}
	var in bytes.Buffer
	in.Write(wsFrame(false, 1, []byte("a real-"), false))
	in.Write(wsFrame(true, 10, []byte("real-value"), false)) // a pong saying it
	in.Write(wsFrame(false, 0, []byte("va"), false))
	in.Write(wsFrame(true, 0, []byte("lue b"), false))
	in.Write(wsFrame(true, 2, bytes.Repeat([]byte("x"), 70000), false))
	var out bytes.Buffer
	if err := maskWebSocket(&out, iotest.HalfReader(&in), values); err != nil {
		t.Fatal(err)
	}
	// same headers, payloads masked in place
	var want bytes.Buffer
	want.Write(wsFrame(false, 1, []byte("a *****"), false))
	want.Write(wsFrame(true, 10, []byte("**********"), false))
	want.Write(wsFrame(false, 0, []byte("**"), false))
	want.Write(wsFrame(true, 0, []byte("*** b"), false))
	want.Write(wsFrame(true, 2, bytes.Repeat([]byte("x"), 70000), false))
	if !bytes.Equal(out.Bytes(), want.Bytes()) {
		t.Fatalf("got %q\nwant %q", out.Bytes()[:min(80, out.Len())], want.Bytes()[:80])
	}
	for name, frame := range map[string][]byte{
		"compressed": append([]byte{0x80 | 0x40 | 1, 1}, 'x'),
		"masked":     wsFrame(true, 1, []byte("x"), true),
	} {
		if err := maskWebSocket(io.Discard, bytes.NewReader(frame), values); err == nil {
			t.Errorf("a %s frame was passed on", name)
		}
	}
}

// Through the proxy: an answer echoing the value, plain or gzipped (the
// client asked for gzip), reaches the client with the placeholder; one the
// proxy cannot unpack is refused.
func TestProxyMasksEchoedValues(t *testing.T) {
	ctx := context.Background()
	e, err := Open(ctx, Config{DataDir: t.TempDir(), Runtime: runtime.NewHost(), SecretsKey: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	e.proxyOnce.Do(func() {})
	e.proxyTr = &http.Transport{} // the upstream is on loopback
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		said := []byte("you sent " + r.Header.Get("Authorization"))
		switch {
		case r.URL.Path == "/br":
			w.Header().Set("Content-Encoding", "br") // never asked for
		case strings.Contains(r.Header.Get("Accept-Encoding"), "gzip"):
			var b bytes.Buffer
			z := gzip.NewWriter(&b)
			z.Write(said)
			z.Close()
			said = b.Bytes()
			w.Header().Set("Content-Encoding", "gzip")
		}
		w.Header().Set("X-Echo", r.Header.Get("Authorization"))
		w.Write(said)
	}))
	defer upstream.Close()
	target := strings.TrimPrefix(upstream.URL, "http://")
	if _, err := e.SetSecret(ctx, "TOKEN", []byte("real-value"), []string{"127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	p := &proxy{e: e, ws: "ws_test", spec: Spec{Placeholders: map[string]string{"TOKEN": "cairn-secret-abc"}}}
	get := func(path string, gz bool) (int, string, string) {
		r := httptest.NewRequest(http.MethodGet, "http://"+target+path, nil)
		r.Header.Set("Authorization", "Bearer cairn-secret-abc")
		if gz {
			r.Header.Set("Accept-Encoding", "gzip")
		}
		rec := httptest.NewRecorder()
		p.forward(rec, r, "http", target)
		return rec.Code, rec.Body.String(), rec.Header().Get("X-Echo")
	}
	for _, gz := range []bool{false, true} {
		code, body, echo := get("/", gz)
		if code != 200 || body != "you sent Bearer cairn-secret-abc" || echo != "Bearer cairn-secret-abc" {
			t.Errorf("gzip %v: %d %q (header %q), want the placeholder in place of the value", gz, code, body, echo)
		}
	}
	if code, body, _ := get("/br", false); code != http.StatusBadGateway || strings.Contains(body, "real-value") {
		t.Errorf("an answer the proxy cannot read: %d %q, want 502", code, body)
	}
}
