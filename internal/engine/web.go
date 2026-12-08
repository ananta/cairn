package engine

// Web holds (docs/design/web-holds.md): a workspace made with web rules has
// every request that sends data to a site (any method but GET, HEAD and
// OPTIONS) held at its proxy, like a held tool call. The proxy records the
// exact request, answers the browser at once that it waits for approval, and
// only an approval sends that request, once. Page loads pass. Card numbers
// never leave.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/AQLD/cairn/internal/runtime"
)

// webServer is the Server of a held web request; its Tool is "METHOD host".
const webServer = "web"

// maxWebBody bounds a held request's body; a bigger one is refused.
const maxWebBody = 4 << 20

// maxPersonWindow bounds how long a person may be at the wheel at once.
const maxPersonWindow = 30 * time.Minute

// WebRules are what a workspace's requests to sites may do.
type WebRules struct {
	// Hold: a request that sends data waits for a person, unless its site is
	// in Allow or a person is at the wheel.
	Hold bool `json:"hold"`
	// Allow: sites whose submissions go without asking (names, "*." names,
	// addresses; not "web").
	Allow []string `json:"allow,omitempty"`
	// Drop: sites whose submissions are never sent and make no card
	// (trackers and analytics); recorded only.
	Drop []string `json:"drop,omitempty"`
	// Background: what happens to a page's own requests that send data
	// (fetch and XHR: the browser marks them with a Sec-Fetch-Mode other
	// than "navigate") to a site not in Allow. "block" (the default): not
	// sent, refused with 403 and recorded, no card. "hold": a card each.
	// Form submissions (navigations) and programs (no Sec-Fetch marks) are
	// always held. A forged mark only gets a request blocked.
	Background string `json:"background,omitempty"`
	// Quiet: beacons (navigator.sendBeacon, hyperlink pings) are never sent
	// and make no card. They are recognised only by what the browser marks
	// them with, so a page's real submission is never mistaken for one; a
	// program that forges the marks only gets its request dropped.
	Quiet bool `json:"quiet,omitempty"`
	// PersonUntil: a person is at the wheel (signing in, say) until then;
	// their submissions pass and are recorded as theirs. At most 30 minutes
	// ahead.
	PersonUntil time.Time `json:"person_until,omitempty"`
}

func (r *WebRules) validate(now time.Time) error {
	if r == nil {
		return nil
	}
	for _, list := range [][]string{r.Allow, r.Drop} {
		if len(list) == 0 {
			continue
		}
		eg, err := runtime.ParseEgress(list)
		if err != nil {
			return fmt.Errorf("%w: web: %v", ErrInvalid, err)
		}
		if eg.Web {
			return fmt.Errorf("%w: web: allow and drop name sites, not %q", ErrInvalid, runtime.WebEntry)
		}
	}
	if r.Background != "" && r.Background != "block" && r.Background != "hold" {
		return fmt.Errorf("%w: web: background is \"block\" or \"hold\"", ErrInvalid)
	}
	if !r.PersonUntil.IsZero() && r.PersonUntil.After(now.Add(maxPersonWindow+time.Minute)) {
		return fmt.Errorf("%w: web: a person may be at the wheel for at most %s at once", ErrInvalid, maxPersonWindow)
	}
	return nil
}

func siteIn(list []string, host string) bool {
	if len(list) == 0 {
		return false
	}
	eg, err := runtime.ParseEgress(list)
	return err == nil && !eg.Web && hostAllowed(eg, host)
}

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// SetWeb replaces a workspace's web rules. The running proxy uses them from
// its next request.
func (e *Engine) SetWeb(ctx context.Context, id string, rules WebRules) (*Workspace, error) {
	if err := rules.validate(e.cfg.Now()); err != nil {
		return nil, err
	}
	e.specMu.Lock()
	defer e.specMu.Unlock()
	w, err := e.liveWorkspace(ctx, id)
	if err != nil {
		return nil, err
	}
	spec, err := specOf(w)
	if err != nil {
		return nil, err
	}
	if spec.Web == nil {
		return nil, fmt.Errorf("%w: workspace %s was made without web rules, so its requests do not go through a proxy that can hold them: give them when making a workspace", ErrConflict, id)
	}
	spec.Web = &rules
	raw, err := json.Marshal(spec)
	if err != nil {
		return nil, err
	}
	if err := e.store.SetSpec(ctx, id, raw); err != nil {
		return nil, err
	}
	e.liveWeb.Store(id, &rules)
	summary := fmt.Sprintf("web rules: hold %v, allow %v, drop %v", rules.Hold, rules.Allow, rules.Drop)
	if rules.PersonUntil.After(e.cfg.Now()) {
		summary += ", a person at the wheel until " + rules.PersonUntil.UTC().Format(time.RFC3339)
	}
	e.note(ctx, id, "web_rules", summary, nil, map[string]any{"web": rules})
	return e.GetWorkspace(ctx, id)
}

func (p *proxy) webRules() *WebRules { return p.e.currentWeb(p.ws, p.spec) }

// currentWeb is a workspace's web rules as its proxy uses them now.
func (e *Engine) currentWeb(id string, spec Spec) *WebRules {
	if v, ok := e.liveWeb.Load(id); ok {
		return v.(*WebRules)
	}
	return spec.Web
}

// webRequest is a held request as it will be sent: secrets still as
// placeholders (swapped when it goes), cookies and all. Never shown.
type webRequest struct {
	Method string      `json:"method"`
	URL    string      `json:"url"`
	Header http.Header `json:"header"`
	Body   []byte      `json:"body"`
}

// webArguments are what the person's card shows of a held request.
type webArguments struct {
	Method      string            `json:"method"`
	URL         string            `json:"url"`
	ContentType string            `json:"content_type,omitempty"`
	Size        int               `json:"size"`
	SHA256      string            `json:"sha256"`
	Fields      map[string]string `json:"fields,omitempty"`
	Files       []string          `json:"files,omitempty"`
	Text        string            `json:"text,omitempty"`
}

var secretField = regexp.MustCompile(`(?i)pass|pwd|secret|token|otp|cvv|cvc|pin\b`)

// describeBody turns a body into what a person can judge: form fields, the
// top level of a JSON object, or the start of a text.
func describeBody(contentType string, body []byte, a *webArguments) {
	shown := func(k, v string) string {
		if secretField.MatchString(k) {
			return fmt.Sprintf("•••• (%d characters)", len(v))
		}
		return clip(v, 500)
	}
	mt, params, _ := mime.ParseMediaType(contentType)
	switch {
	case mt == "application/x-www-form-urlencoded":
		if vals, err := url.ParseQuery(string(body)); err == nil {
			a.Fields = map[string]string{}
			for k, vs := range vals {
				a.Fields[k] = shown(k, strings.Join(vs, ", "))
			}
			return
		}
	case mt == "multipart/form-data" && params["boundary"] != "":
		mr := multipart.NewReader(bytes.NewReader(body), params["boundary"])
		a.Fields = map[string]string{}
		for {
			part, err := mr.NextPart()
			if err != nil {
				break
			}
			if part.FileName() != "" {
				n, _ := io.Copy(io.Discard, part)
				a.Files = append(a.Files, fmt.Sprintf("%s: %s (%d bytes)", part.FormName(), part.FileName(), n))
				continue
			}
			v, _ := io.ReadAll(io.LimitReader(part, 4096))
			a.Fields[part.FormName()] = shown(part.FormName(), string(v))
		}
		return
	case mt == "application/json" || strings.HasSuffix(mt, "+json"):
		var obj map[string]json.RawMessage
		if json.Unmarshal(body, &obj) == nil {
			a.Fields = map[string]string{}
			for k, v := range obj {
				s := string(v)
				var str string
				if json.Unmarshal(v, &str) == nil {
					s = str
				}
				a.Fields[k] = shown(k, s)
			}
			return
		}
	}
	if strings.HasPrefix(mt, "text/") || mt == "application/json" || mt == "" {
		a.Text = clip(string(body), 2000)
	}
}

// cardNumber finds a payment card number (13 to 19 digits, spaces or dashes
// allowed, passing the Luhn check) in a request body.
var digitRun = regexp.MustCompile(`\d(?:[ -]?\d){12,18}`)

func cardNumber(body []byte) bool {
	for _, m := range digitRun.FindAll(body, -1) {
		var d []int
		for _, c := range m {
			if c >= '0' && c <= '9' {
				d = append(d, int(c-'0'))
			}
		}
		sum := 0
		for i := range d {
			v := d[len(d)-1-i]
			if i%2 == 1 {
				if v *= 2; v > 9 {
					v -= 9
				}
			}
			sum += v
		}
		if sum%10 == 0 && !allSame(d) {
			return true
		}
	}
	return false
}

func allSame(d []int) bool {
	for _, v := range d[1:] {
		if v != d[0] {
			return false
		}
	}
	return true
}

// holdWeb answers a request that sends data to a site under the workspace's
// web rules; false leaves it to be forwarded.
func (p *proxy) holdWeb(w http.ResponseWriter, r *http.Request, out *http.Request, host string) bool {
	rules := p.webRules()
	if rules == nil || !rules.Hold || safeMethod(r.Method) || gitFetch(r) {
		return false
	}
	ctx := p.e.asOwner(context.WithoutCancel(r.Context()), p.ws)
	data := map[string]any{"method": r.Method, "host": host, "path": r.URL.EscapedPath()}
	note := func(kind, summary string) {
		p.e.note(ctx, p.ws, kind, summary, nil, data)
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxWebBody+1))
	if err != nil {
		http.Error(w, "cairn proxy: could not read the request", http.StatusBadRequest)
		return true
	}
	// card numbers never leave, whoever is at the wheel and whatever site
	if cardNumber(body) || cardNumber([]byte(r.URL.RawQuery)) {
		note("web_refused", fmt.Sprintf("%s %s%s refused: it carries a payment card number", r.Method, host, r.URL.EscapedPath()))
		http.Error(w, "cairn: refused: this request carries a payment card number, and payments are off", http.StatusForbidden)
		return true
	}
	out.Body = io.NopCloser(bytes.NewReader(body))
	out.ContentLength = int64(len(body))
	if rules.PersonUntil.After(p.e.cfg.Now()) {
		note("web_person", fmt.Sprintf("%s %s%s by the person at the wheel", r.Method, host, r.URL.EscapedPath()))
		return false
	}
	if siteIn(rules.Allow, host) {
		return false
	}
	if rules.Quiet && beacon(r.Header) {
		note("web_dropped", fmt.Sprintf("%s %s%s not sent (a beacon)", r.Method, host, r.URL.EscapedPath()))
		w.WriteHeader(http.StatusNoContent)
		return true
	}
	if siteIn(rules.Drop, host) {
		note("web_dropped", fmt.Sprintf("%s %s%s not sent (a dropped site)", r.Method, host, r.URL.EscapedPath()))
		w.WriteHeader(http.StatusNoContent)
		return true
	}
	if mode := r.Header.Get("Sec-Fetch-Mode"); mode != "" && !strings.EqualFold(mode, "navigate") && rules.Background != "hold" {
		note("web_blocked", fmt.Sprintf("%s %s%s not sent (a page's background request to a site not allowed)", r.Method, host, r.URL.EscapedPath()))
		w.Header().Set("Cairn-Blocked", host)
		http.Error(w, "cairn: not sent: this page's background request would send data to "+host+
			", which the person has not allowed", http.StatusForbidden)
		return true
	}
	if len(body) > maxWebBody {
		note("web_refused", fmt.Sprintf("%s %s%s refused: over %d MiB", r.Method, host, r.URL.EscapedPath(), maxWebBody>>20))
		http.Error(w, "cairn: refused: too large to hold for approval", http.StatusRequestEntityTooLarge)
		return true
	}
	sum := sha256.Sum256(body)
	args := webArguments{Method: r.Method, URL: clip(out.URL.String(), 2000), ContentType: r.Header.Get("Content-Type"),
		Size: len(body), SHA256: hex.EncodeToString(sum[:])}
	describeBody(args.ContentType, body, &args)
	header := out.Header.Clone()
	raw, err := json.Marshal(webRequest{Method: r.Method, URL: out.URL.String(), Header: header, Body: body})
	if err != nil {
		http.Error(w, "cairn proxy: could not record the request", http.StatusInternalServerError)
		return true
	}
	argJSON, _ := json.Marshal(args)
	h, err := p.e.addHold(ctx, p.ws, webServer, r.Method+" "+host, argJSON, nil, string(raw))
	if err != nil {
		note("web_refused", fmt.Sprintf("%s %s%s refused: could not hold it: %v", r.Method, host, r.URL.EscapedPath(), err))
		http.Error(w, "cairn: not sent: this needs approval and could not be recorded", http.StatusServiceUnavailable)
		return true
	}
	data["hold"] = h.ID
	note("web_held", fmt.Sprintf("%s %s%s held for approval (%s)", r.Method, host, r.URL.EscapedPath(), h.ID))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cairn-Hold", h.ID)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusAccepted)
	_, _ = fmt.Fprintf(w, `<!doctype html><title>Waiting for approval</title><h1>Waiting for approval</h1>
<p>Sending this to %s needs the person's approval (%s). Nothing was sent.</p>
<p>Do not submit it again, and do not say it was done.</p>`, html.EscapeString(host), html.EscapeString(h.ID))
	return true
}

// sendWeb sends a held request, once. A connection that never opened is a
// failure; anything after that without a clear answer is unknown.
func (e *Engine) sendWeb(ctx context.Context, spec Spec, h Hold) (state, result string) {
	var wr webRequest
	if err := json.Unmarshal([]byte(h.request), &wr); err != nil {
		return HoldFailed, "not sent: the held request could not be read"
	}
	u, err := url.Parse(wr.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return HoldFailed, "not sent: a bad address"
	}
	p := &proxy{e: e, ws: h.Workspace, spec: spec}
	if eg := effectiveEgress(spec); len(eg) > 0 {
		if parsed, err := runtime.ParseEgress(eg); err == nil {
			p.egress = &parsed
		}
	}
	if msg := p.refuseHost(u.Hostname()); msg != "" {
		return HoldFailed, "not sent: " + msg
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, wr.Method, wr.URL, bytes.NewReader(wr.Body))
	if err != nil {
		return HoldFailed, "not sent: " + err.Error()
	}
	req.Header = wr.Header
	values, err := p.swap(ctx, req.Header, u.Hostname())
	if err != nil {
		return HoldFailed, "not sent: " + err.Error()
	}
	resp, err := e.proxyTransport().RoundTrip(req)
	if err != nil {
		var op *net.OpError
		if errors.As(err, &op) && op.Op == "dial" {
			return HoldFailed, "not sent: could not reach " + u.Host
		}
		return HoldUnknown, "no clear answer: " + err.Error()
	}
	defer resp.Body.Close()
	if len(values) > 0 {
		p.noteCall(req, u.Hostname(), resp.StatusCode, values)
	}
	said := fmt.Sprintf("HTTP %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	if loc := resp.Header.Get("Location"); loc != "" {
		said += " → " + mask(loc, values)
	}
	if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); strings.HasPrefix(mt, "text/plain") || mt == "application/json" {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 600))
		if t := strings.TrimSpace(mask(string(b), values)); t != "" {
			said += ": " + clip(t, 500)
		}
	}
	switch {
	case resp.StatusCode < 400:
		return HoldDone, said
	case resp.StatusCode < 500:
		return HoldFailed, said
	default:
		return HoldUnknown, said
	}
}

// beacon: a request the browser marks as a beacon, a hyperlink ping or one
// of its own reports (fire-and-forget: the page never sees an answer).
func beacon(h http.Header) bool {
	if h.Get("Ping-To") != "" || h.Get("Ping-From") != "" {
		return true
	}
	// the browser's own reports (Reporting API, CSP violations)
	if mt, _, _ := mime.ParseMediaType(h.Get("Content-Type")); mt == "application/reports+json" || mt == "application/csp-report" {
		return true
	}
	return strings.EqualFold(h.Get("Sec-Fetch-Mode"), "no-cors") && h.Get("Sec-Fetch-Dest") == "empty"
}

// gitFetch: git asking a server for objects (clone, fetch, pull) over smart
// HTTP. A POST, but a read: it names commits it wants and has. Pushing is
// git-receive-pack, which stays held.
func gitFetch(r *http.Request) bool {
	return r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git-upload-pack") &&
		r.Header.Get("Content-Type") == "application/x-git-upload-pack-request"
}
