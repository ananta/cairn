package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/AQLD/cairn/internal/runtime"
)

// The egress proxy of workspaces that use secrets (docs/design/secrets.md).
// The workspace holds a placeholder per secret; the proxy swaps it for the
// value in the headers of requests to the secret's hosts, refuses it on
// requests anywhere else, and terminates TLS with the workspace's own CA to
// see those headers. Upstream it is an ordinary verifying client.

// Workspace-side paths of the proxy's CA (Spec.MountDir is /run/cairn).
const (
	caInWorkspace     = "/run/cairn/ca.pem"
	bundleInWorkspace = "/run/cairn/ca-bundle.pem"
)

// newPlaceholder is a value that means nothing outside this engine.
func newPlaceholder() string {
	b := make([]byte, 20)
	_, _ = rand.Read(b)
	return "cairn-secret-" + hex.EncodeToString(b)
}

// proxyDir holds the workspace's CA (host side) and what the workspace sees
// of it (mount/, shown at /run/cairn).
func (e *Engine) proxyDir(id string) string { return filepath.Join(e.workspaceDir(id), "proxy") }

// workspaceCA loads the workspace's CA, making it on first use.
func (e *Engine) workspaceCA(id string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	dir := e.proxyDir(id)
	certFile, keyFile := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca.key")
	if pair, err := tls.LoadX509KeyPair(certFile, keyFile); err == nil {
		cert, err := x509.ParseCertificate(pair.Certificate[0])
		key, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
		if err == nil && ok {
			return cert, key, nil
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "Cairn workspace proxy " + id},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	mount := filepath.Join(dir, "mount")
	if err := os.MkdirAll(mount, 0o755); err != nil {
		return nil, nil, err
	}
	// the bundle: this CA and the host's own roots, for clients that replace
	// the system bundle with SSL_CERT_FILE
	bundle := append([]byte{}, certPEM...)
	for _, p := range []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"} {
		if b, err := os.ReadFile(p); err == nil {
			bundle = append(append(bundle, '\n'), b...)
			break
		}
	}
	for name, data := range map[string][]byte{
		filepath.Join(mount, "ca.pem"):        certPEM,
		filepath.Join(mount, "ca-bundle.pem"): bundle,
		keyFile:                               pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}),
		certFile:                              certPEM, // last: its presence means the set is complete
	} {
		mode := os.FileMode(0o644)
		if name == keyFile {
			mode = 0o600
		}
		if err := writeFileSync(name, data, mode); err != nil {
			return nil, nil, err
		}
	}
	cert, err := x509.ParseCertificate(der)
	return cert, key, err
}

func writeFileSync(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// secretEnv is what a workspace with secrets sees: placeholders, and where
// its proxy's CA is for the tools that do not read the system bundle.
func secretEnv(spec Spec) map[string]string {
	env := map[string]string{
		"SSL_CERT_FILE":       bundleInWorkspace,
		"REQUESTS_CA_BUNDLE":  bundleInWorkspace,
		"CURL_CA_BUNDLE":      bundleInWorkspace,
		"GIT_SSL_CAINFO":      bundleInWorkspace,
		"NODE_EXTRA_CA_CERTS": caInWorkspace,
	}
	for name, ph := range spec.Placeholders {
		env[name] = ph
	}
	return env
}

// proxy is one workspace's proxy handler.
type proxy struct {
	e      *Engine
	ws     string
	spec   Spec
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	egress *runtime.Egress // the workspace's allow-list, if it has one

	mu     sync.Mutex
	leaves map[string]*tls.Certificate
}

// proxyHandler returns the proxy for a workspace with secrets.
func (e *Engine) proxyHandler(id string, spec Spec) (http.Handler, error) {
	cert, key, err := e.workspaceCA(id)
	if err != nil {
		return nil, fmt.Errorf("workspace proxy CA: %w", err)
	}
	p := &proxy{e: e, ws: id, spec: spec, caCert: cert, caKey: key, leaves: map[string]*tls.Certificate{}}
	if spec.MCPGateway || len(spec.MCP) > 0 {
		// as recorded when this sandbox started, unless SetMCP has already
		// put a newer list there (it records before it stores)
		e.liveMCP.LoadOrStore(id, spec.MCP)
	}
	if eg := effectiveEgress(spec); len(eg) > 0 {
		eg, err := runtime.ParseEgress(eg)
		if err != nil {
			return nil, err
		}
		p.egress = &eg
	}
	return p, nil
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.connect(w, r)
		return
	}
	// a plain-HTTP request in proxy form: http://host/path
	if r.URL.Scheme != "http" || r.URL.Host == "" {
		http.Error(w, "cairn proxy: only proxy requests", http.StatusBadRequest)
		return
	}
	p.forward(w, r, "http", r.URL.Host)
}

// connect terminates the client's TLS with a leaf for the host it asked for
// and serves the requests inside as https requests to that host.
func (p *proxy) connect(w http.ResponseWriter, r *http.Request) {
	target := r.Host
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		http.Error(w, "cairn proxy: bad CONNECT target", http.StatusBadRequest)
		return
	}
	if msg := p.refuseHost(host); msg != "" {
		p.e.noteRefused(p.ws, p.spec.User, host, "proxy")
		http.Error(w, msg, http.StatusForbidden)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "cairn proxy: cannot take over the connection", http.StatusInternalServerError)
		return
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		return
	}
	var client net.Conn = conn
	if buf.Reader.Buffered() > 0 {
		client = &prefixConn{Conn: conn, r: io.MultiReader(io.LimitReader(buf.Reader, int64(buf.Reader.Buffered())), conn)}
	}
	tlsConn := tls.Server(client, &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return p.leaf(host)
		},
	})
	if err := tlsConn.Handshake(); err != nil {
		p.e.log.Debug("proxy: client TLS failed", "workspace", p.ws, "host", host, "err", err)
		return
	}
	srv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { p.forward(w, r, "https", target) }),
		ReadHeaderTimeout: 30 * time.Second,
	}
	_ = srv.Serve(&oneConnListener{conn: tlsConn})
}

// forward sends one request on with secrets swapped in, or refuses it.
func (p *proxy) forward(w http.ResponseWriter, r *http.Request, scheme, target string) {
	host := target
	if h, _, err := net.SplitHostPort(target); err == nil {
		host = h
	}
	if msg := p.refuseHost(host); msg != "" {
		p.e.noteRefused(p.ws, p.spec.User, host, "proxy")
		http.Error(w, msg, http.StatusForbidden)
		return
	}
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.URL.Scheme, out.URL.Host, out.Host = scheme, target, target
	upgrade := webSocketUpgrade(r.Header)
	removeHopHeaders(out.Header)
	mcp := p.mcpServerFor(scheme, target, r.URL.EscapedPath())
	if upgrade != "" && mcp == nil {
		// a WebSocket: the handshake is a request like any other (checked,
		// secrets swapped); what follows is a stream passed through as is
		out.Header.Set("Connection", "Upgrade")
		out.Header.Set("Upgrade", upgrade)
	}
	if mcp == nil && p.mcpHost(host) && (p.egress == nil || !hostAllowed(*p.egress, host)) {
		// reachable only for its declared MCP endpoint
		p.e.noteRefused(p.ws, p.spec.User, host+r.URL.EscapedPath(), "proxy")
		http.Error(w, "cairn proxy: "+host+" is reachable from this workspace only at its MCP endpoint", http.StatusForbidden)
		return
	}
	if mcp == nil && upgrade == "" && p.holdWeb(w, r, out, host) {
		return
	}
	values, err := p.swap(r.Context(), out.Header, host)
	if err != nil {
		var refused errSecretRefused
		if errors.As(err, &refused) {
			p.e.note(p.e.asOwner(context.WithoutCancel(r.Context()), p.ws), p.ws, "secret_refused",
				fmt.Sprintf("secret %s refused for %s: not one of its hosts", refused.name, host), nil, map[string]any{"secret": refused.name, "host": host, "user": p.spec.User})
			http.Error(w, fmt.Sprintf("cairn proxy: secret %s may not be sent to %s", refused.name, host), http.StatusForbidden)
			return
		}
		http.Error(w, "cairn proxy: "+err.Error(), http.StatusBadGateway)
		return
	}
	if len(values) > 0 {
		// an answer to a request that carried secrets is read for them: ask
		// for it uncompressed (the transport asks for gzip and unpacks it
		// itself) and, for a WebSocket, without compressed frames
		out.Header.Del("Accept-Encoding")
		out.Header.Del("Sec-WebSocket-Extensions")
	}
	if mcp != nil {
		p.mcpForward(w, r, out, mcp, values, func(req *http.Request) (*http.Response, error) {
			resp, err := p.e.proxyTransport().RoundTrip(req)
			if err == nil && len(values) > 0 {
				p.noteCall(r, host, resp.StatusCode, values)
			}
			return resp, err
		})
		return
	}
	resp, err := p.e.proxyTransport().RoundTrip(out)
	if err != nil {
		http.Error(w, "cairn proxy: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if len(values) > 0 {
		p.noteCall(r, host, resp.StatusCode, values)
	}
	if resp.StatusCode == http.StatusSwitchingProtocols {
		p.switchProtocols(w, resp, values)
		return
	}
	relay(w, resp, nil, values)
}

// relay writes an upstream's answer (or body in place of its own, when the
// caller rewrote it) with any secret value it echoes masked.
func relay(w http.ResponseWriter, resp *http.Response, body []byte, values map[string]string) {
	if len(values) > 0 && !resp.Uncompressed && encoded(resp.Header) {
		http.Error(w, "cairn proxy: the server sent a compressed answer the proxy cannot check for secrets", http.StatusBadGateway)
		return
	}
	removeHopHeaders(resp.Header)
	for k, vs := range resp.Header {
		if (len(values) > 0 || body != nil) && strings.EqualFold(k, "Content-Length") { // masking can change it
			continue
		}
		for _, v := range vs {
			w.Header().Add(k, mask(v, values))
		}
	}
	w.WriteHeader(resp.StatusCode)
	switch {
	case body != nil:
		_, _ = w.Write([]byte(mask(string(body), values)))
	case len(values) == 0:
		_, _ = io.Copy(w, resp.Body)
	default:
		_ = maskCopy(w, resp.Body, values)
	}
}

// encoded reports a Content-Encoding other than identity.
func encoded(h http.Header) bool {
	for _, v := range h.Values("Content-Encoding") {
		for _, enc := range strings.Split(v, ",") {
			if e := strings.TrimSpace(enc); e != "" && !strings.EqualFold(e, "identity") {
				return true
			}
		}
	}
	return false
}

// noteCall records a request that carried secrets: the calls a workspace
// made with credentials are the ones that can change things elsewhere, which
// no rewind undoes (`cairn resume` lists those made since the save). Method,
// host and path only: the query, headers and body can hold values.
func (p *proxy) noteCall(r *http.Request, host string, status int, values map[string]string) {
	var names []string
	for name, ph := range p.spec.Placeholders {
		for _, used := range values {
			if used == ph {
				names = append(names, name)
				break
			}
		}
	}
	sort.Strings(names)
	path := r.URL.EscapedPath()
	// which credential each was: the user's own (and where it is kept) or a
	// shared secret; never a value
	var used []map[string]string
	var said []string
	for _, name := range names {
		src, _, err := p.e.resolveSecret(context.WithoutCancel(r.Context()), p.spec.User, name)
		c := map[string]string{"name": name, "kind": "shared"}
		label := name
		if err == nil && src.Ref != "" {
			c["kind"], c["user"], c["ref"] = "user", src.User, src.Ref
			label = name + " of " + src.User
		}
		used = append(used, c)
		said = append(said, label)
	}
	data := map[string]any{"method": r.Method, "host": host, "path": path, "status": status, "secrets": names, "credentials": used}
	if p.spec.User != "" {
		data["user"] = p.spec.User
	}
	p.e.note(p.e.asOwner(context.WithoutCancel(r.Context()), p.ws), p.ws, "secret_call",
		fmt.Sprintf("%s %s%s → %d (with %s)", r.Method, host, path, status, strings.Join(said, ", ")), nil, data)
}

type errSecretRefused struct{ name string }

func (e errSecretRefused) Error() string { return "secret " + e.name + " refused" }

// swap replaces placeholders in header values with their secrets' values,
// for the secrets that may go to host. It returns the values it used (to mask
// them in the response) or errSecretRefused for a placeholder off its list.
func (p *proxy) swap(ctx context.Context, h http.Header, host string) (map[string]string, error) {
	used := map[string]string{} // value → placeholder
	for name, ph := range p.spec.Placeholders {
		present := false
		for k, vs := range h {
			for _, v := range vs {
				if strings.Contains(v, ph) || (strings.EqualFold(k, "Authorization") && basicContains(v, ph)) {
					present = true
				}
			}
		}
		if !present {
			continue
		}
		src, hosts, err := p.e.resolveSecret(ctx, p.spec.User, name)
		if err != nil {
			return nil, fmt.Errorf("secret %s: %w", name, err)
		}
		eg, err := runtime.ParseEgress(hosts)
		if err != nil || eg.Web || !hostAllowed(eg, host) { // a secret never goes "anywhere"
			return nil, errSecretRefused{name}
		}
		value, err := p.e.credentialValue(ctx, src, name)
		if err != nil {
			return nil, fmt.Errorf("secret %s: %w", name, err)
		}
		v := string(value)
		used[v] = ph
		for k, vs := range h {
			for i, hv := range vs {
				if strings.EqualFold(k, "Authorization") && basicContains(hv, ph) {
					hv = basicReplace(hv, ph, v)
				}
				vs[i] = strings.ReplaceAll(hv, ph, v)
			}
		}
	}
	return used, nil
}

// mask puts placeholders back where an upstream echoes a value.
func mask(s string, values map[string]string) string {
	for v, ph := range values {
		s = strings.ReplaceAll(s, v, ph)
	}
	return s
}

func basicContains(v, ph string) bool {
	user, ok := basicDecode(v)
	return ok && strings.Contains(user, ph)
}

func basicReplace(v, ph, value string) string {
	user, ok := basicDecode(v)
	if !ok {
		return v
	}
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(strings.ReplaceAll(user, ph, value)))
}

func basicDecode(v string) (string, bool) {
	scheme, rest, ok := strings.Cut(v, " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return "", false
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rest))
	return string(b), err == nil
}

// hostAllowed: host matches a name or suffix, or is an address in a range.
func hostAllowed(eg runtime.Egress, host string) bool {
	if eg.Web {
		return true // any site; the dialer still refuses the host's own and internal addresses
	}
	if a, err := netip.ParseAddr(host); err == nil {
		for _, p := range eg.Prefixes {
			if p.Contains(a.Unmap()) {
				return true
			}
		}
		return false
	}
	return eg.Allows(host)
}

// refuseHost says why the proxy will not go to host, or "".
func (p *proxy) refuseHost(host string) string {
	if p.egress != nil && !hostAllowed(*p.egress, host) && !p.mcpHost(host) {
		return "cairn proxy: " + host + " is not on this workspace's allow-list"
	}
	return ""
}

// leaf is a certificate for host signed by the workspace's CA.
func (p *proxy) leaf(host string) (*tls.Certificate, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if c := p.leaves[host]; c != nil {
		return c, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(7 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &key.PublicKey, p.caKey)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{der, p.caCert.Raw}, PrivateKey: key}
	p.leaves[host] = c
	return c, nil
}

// proxyTransport is how every workspace proxy reaches the outside: verifying
// TLS (Config.ProxyRoots replaces the host's roots, for tests) and never to
// an address a workspace may not reach directly.
func (e *Engine) proxyTransport() *http.Transport {
	e.proxyOnce.Do(func() {
		dialer := &net.Dialer{Timeout: 15 * time.Second, Control: refuseInternal}
		if dns := e.cfg.ProxyDNS; dns != "" {
			dialer.Resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer // not refuseInternal: the test's DNS server is on loopback
				return d.DialContext(ctx, network, dns)
			}}
		}
		e.proxyTr = &http.Transport{
			DialContext:           dialer.DialContext,
			TLSClientConfig:       &tls.Config{RootCAs: e.cfg.ProxyRoots, MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 5 * time.Minute,
			MaxIdleConnsPerHost:   4,
			ForceAttemptHTTP2:     false,
		}
	})
	return e.proxyTr
}

// internalPrefixes are addresses the proxy never connects to: what the host's
// firewall keeps workspaces from (metadata, the host itself, other
// workspaces), checked on the address actually dialed, after DNS.
var internalPrefixes = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("100.100.100.200/32"),
	netip.MustParsePrefix("10.200.0.0/16"), // workspace links
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fe80::/10"),
}

func refuseInternal(network, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	a := ap.Addr().Unmap()
	for _, p := range internalPrefixes {
		if p.Contains(a) {
			return fmt.Errorf("%s is not reachable from a workspace", a)
		}
	}
	if isHostAddr(a) {
		return fmt.Errorf("%s is this host's own address, not reachable from a workspace", a)
	}
	return nil
}

func isHostAddr(a netip.Addr) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return true // fail closed
	}
	for _, x := range addrs {
		if n, ok := x.(*net.IPNet); ok {
			if h, ok := netip.AddrFromSlice(n.IP); ok && h.Unmap() == a {
				return true
			}
		}
	}
	return false
}

var hopHeaders = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

// webSocketUpgrade returns the Upgrade header of a WebSocket handshake, or "".
func webSocketUpgrade(h http.Header) string {
	if !strings.EqualFold(h.Get("Upgrade"), "websocket") {
		return ""
	}
	for _, f := range h.Values("Connection") {
		for _, k := range strings.Split(f, ",") {
			if strings.EqualFold(strings.TrimSpace(k), "upgrade") {
				return h.Get("Upgrade")
			}
		}
	}
	return ""
}

// switchProtocols hands the client the upstream's 101 and then copies bytes
// both ways until either side closes. Secrets were swapped in the handshake
// only. When the handshake carried any, the server's frames are read and the
// values masked (maskWebSocket); otherwise the stream is passed through.
func (p *proxy) switchProtocols(w http.ResponseWriter, resp *http.Response, values map[string]string) {
	up, ok := resp.Body.(io.ReadWriteCloser)
	hj, ok2 := w.(http.Hijacker)
	if !ok || !ok2 {
		http.Error(w, "cairn proxy: cannot switch protocols here", http.StatusBadGateway)
		return
	}
	if len(values) > 0 && resp.Header.Get("Sec-WebSocket-Extensions") != "" {
		// it chose compression the proxy did not offer: frames it cannot check
		_ = up.Close()
		http.Error(w, "cairn proxy: the server chose a WebSocket extension the proxy cannot check for secrets", http.StatusBadGateway)
		return
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	var head strings.Builder
	fmt.Fprintf(&head, "HTTP/1.1 101 %s\r\n", http.StatusText(http.StatusSwitchingProtocols))
	for k, vs := range resp.Header {
		for _, v := range vs {
			fmt.Fprintf(&head, "%s: %s\r\n", k, mask(v, values))
		}
	}
	head.WriteString("\r\n")
	if _, err := buf.WriteString(head.String()); err != nil {
		return
	}
	if err := buf.Flush(); err != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(up, buf) // buf holds anything the client sent early
		_ = up.Close()
		close(done)
	}()
	if len(values) > 0 {
		_ = maskWebSocket(conn, up, values) // a frame it cannot check ends the stream
	} else {
		_, _ = io.Copy(conn, up)
	}
	_ = up.Close()
	_ = conn.Close()
	<-done
}

func removeHopHeaders(h http.Header) {
	for _, f := range h.Values("Connection") {
		for _, k := range strings.Split(f, ",") {
			h.Del(strings.TrimSpace(k))
		}
	}
	for _, k := range hopHeaders {
		h.Del(k)
	}
}

// oneConnListener serves exactly one connection.
type oneConnListener struct {
	conn net.Conn
	once sync.Once
	done chan struct{}
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	var c net.Conn
	l.once.Do(func() {
		c = l.conn
		l.done = make(chan struct{})
	})
	if c != nil {
		return &closeNotifyConn{Conn: c, done: l.done}, nil
	}
	<-l.done // until the one connection closes
	return nil, net.ErrClosed
}

func (l *oneConnListener) Close() error   { return nil }
func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

type closeNotifyConn struct {
	net.Conn
	done chan struct{}
	once sync.Once
}

func (c *closeNotifyConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.Conn.Close()
}

// prefixConn reads what the HTTP server had already buffered first.
type prefixConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixConn) Read(b []byte) (int, error) { return c.r.Read(b) }
