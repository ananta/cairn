package engine

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/AQLD/cairn/internal/runtime"
)

// Only a POST is read, so nothing else may carry a message to the server.
func TestMCPOnlyPostCarriesABody(t *testing.T) {
	ctx := context.Background()
	e, err := Open(ctx, Config{DataDir: t.TempDir(), Runtime: runtime.NewHost()})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	s := &MCPServer{Name: "mail", URL: "http://mail.test/mcp", Tools: []string{"read"}}
	p := &proxy{e: e, ws: "ws_test"}
	const call = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send"}}`
	for _, method := range []string{http.MethodPut, http.MethodPatch, http.MethodGet, http.MethodDelete} {
		r := httptest.NewRequest(method, s.URL, strings.NewReader(call))
		forwarded := ""
		p.mcpForward(httptest.NewRecorder(), r, r.Clone(ctx), s, nil, func(out *http.Request) (*http.Response, error) {
			b, _ := io.ReadAll(out.Body)
			forwarded = "yes:" + string(b)
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: http.NoBody}, nil
		})
		want := "" // refused
		if method == http.MethodGet || method == http.MethodDelete {
			want = "yes:" // forwarded, without the body
		}
		if forwarded != want {
			t.Errorf("%s: forwarded %q, want %q", method, forwarded, want)
		}
	}
}
