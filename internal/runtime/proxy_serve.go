package runtime

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"sync"
	"sync/atomic"
	"time"
)

// proxyServer serves a workspace's proxy (Spec.Proxy) on the host side of its
// link. The handler is swapped on every firewall pass, so it is always the
// engine's current one.
type proxyServer struct {
	srv     *http.Server
	plain   *http.Server // port 80, redirected
	tlsLn   net.Listener // port 443, redirected
	handler atomic.Pointer[http.Handler]
}

func (p *proxyServer) close() {
	p.srv.Close()
	if p.plain != nil {
		p.plain.Close()
	}
	if p.tlsLn != nil {
		p.tlsLn.Close()
	}
}

// proxyRules: the workspace reaches its proxy on the host, and no web port
// directly (above the host DROP and the FORWARD accepts, which -I 1 puts after).
func proxyRules(spec Spec) [][]string {
	hostIf := "ch" + shortHash(spec.ID, 10)
	hostIP, _ := subnet(spec)
	return [][]string{
		{"INPUT", "-i", hostIf, "-d", hostIP, "-p", "tcp", "--dport", fmt.Sprint(ProxyPort), "-j", "ACCEPT"},
		{"INPUT", "-i", hostIf, "-d", hostIP, "-p", "tcp", "--dport", fmt.Sprint(TransparentTLSPort), "-j", "ACCEPT"},
		{"INPUT", "-i", hostIf, "-d", hostIP, "-p", "tcp", "--dport", fmt.Sprint(TransparentHTTPPort), "-j", "ACCEPT"},
		{"FORWARD", "-i", hostIf, "-p", "tcp", "--dport", "443", "-j", "DROP"},
		{"FORWARD", "-i", hostIf, "-p", "tcp", "--dport", "80", "-j", "DROP"},
	}
}

// redirectRules (nat table) send the workspace's web connections to the
// proxy's redirected ports; the DROPs above stay as the backstop.
func redirectRules(spec Spec) [][]string {
	hostIf := "ch" + shortHash(spec.ID, 10)
	hostIP, _ := subnet(spec)
	return [][]string{
		{"PREROUTING", "-i", hostIf, "-p", "tcp", "--dport", "443", "-j", "DNAT", "--to-destination", fmt.Sprintf("%s:%d", hostIP, TransparentTLSPort)},
		{"PREROUTING", "-i", hostIf, "-p", "tcp", "--dport", "80", "-j", "DNAT", "--to-destination", fmt.Sprintf("%s:%d", hostIP, TransparentHTTPPort)},
	}
}

func (r *Runsc) serveProxyLocked(spec Spec) error {
	if p := r.proxies[spec.ID]; p != nil {
		p.handler.Store(&spec.Proxy)
		return nil
	}
	hostIP, _ := subnet(spec)
	ln, err := net.Listen("tcp4", net.JoinHostPort(hostIP, fmt.Sprint(ProxyPort)))
	if err != nil {
		return fmt.Errorf("workspace proxy: %w", err)
	}
	p := &proxyServer{}
	p.handler.Store(&spec.Proxy)
	p.srv = &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { (*p.handler.Load()).ServeHTTP(w, req) }),
		ReadHeaderTimeout: 30 * time.Second,
	}
	go func() { _ = p.srv.Serve(ln) }()
	serve := func(w http.ResponseWriter, req *http.Request) { (*p.handler.Load()).ServeHTTP(w, req) }
	plainLn, err := net.Listen("tcp4", net.JoinHostPort(hostIP, fmt.Sprint(TransparentHTTPPort)))
	if err != nil {
		p.srv.Close()
		return fmt.Errorf("workspace proxy: %w", err)
	}
	p.plain = &http.Server{Handler: http.HandlerFunc(plainHTTP(serve)), ReadHeaderTimeout: 30 * time.Second}
	go func() { _ = p.plain.Serve(plainLn) }()
	if p.tlsLn, err = net.Listen("tcp4", net.JoinHostPort(hostIP, fmt.Sprint(TransparentTLSPort))); err != nil {
		p.close()
		return fmt.Errorf("workspace proxy: %w", err)
	}
	go serveRedirectedTLS(p.tlsLn, p.srv)
	if r.proxies == nil {
		r.proxies = map[string]*proxyServer{}
	}
	r.proxies[spec.ID] = p
	return nil
}

// plainHTTP turns a redirected port-80 request (origin form, "GET /path")
// into the proxy form the handler takes, by its Host header: the proxy then
// checks that host and dials it itself, so the address the program
// connected to does not matter.
func plainHTTP(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodConnect || req.URL.Host != "" || !validHost(req.Host) {
			http.Error(w, "cairn proxy: not a web request", http.StatusBadRequest)
			return
		}
		req.URL.Scheme, req.URL.Host = "http", req.Host
		next(w, req)
	}
}

var hostRE = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?$`)

func validHost(h string) bool { return hostRE.MatchString(h) }

// serveRedirectedTLS takes port-443 connections, reads the name the program
// asked for (TLS SNI) and hands each to srv as if the program had sent
// "CONNECT name:443" to the proxy. The proxy then checks the name, dials it
// itself and terminates TLS as for any CONNECT, so the address the program
// connected to does not matter. A connection without a name is closed.
func serveRedirectedTLS(ln net.Listener, srv *http.Server) {
	conns := &chanListener{addr: ln.Addr(), c: make(chan net.Conn), done: make(chan struct{})}
	go func() { _ = srv.Serve(conns) }()
	defer conns.Close()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
			name, hello, err := peekSNI(c)
			_ = c.SetReadDeadline(time.Time{})
			if err != nil || !validHost(name) {
				c.Close()
				return
			}
			select {
			case conns.c <- newConnectConn(c, name, hello):
			case <-conns.done:
				c.Close()
			}
		}()
	}
}

var errPeeked = errors.New("peeked")

// peekSNI reads a TLS ClientHello and returns its server name and the bytes
// read, to be replayed.
func peekSNI(c net.Conn) (string, []byte, error) {
	var buf bytes.Buffer
	var name string
	_ = tls.Server(readOnlyConn{r: io.TeeReader(c, &buf), Conn: c}, &tls.Config{
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			name = h.ServerName
			return nil, errPeeked
		},
	}).Handshake()
	if name == "" {
		return "", nil, errors.New("no server name")
	}
	return name, buf.Bytes(), nil
}

type readOnlyConn struct {
	r io.Reader
	net.Conn
}

func (c readOnlyConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c readOnlyConn) Write(p []byte) (int, error) { return 0, io.ErrClosedPipe }

// connectConn reads as a CONNECT request followed by what the program sent,
// and swallows the proxy's reply to that CONNECT: a 200 lets the stream go on,
// anything else (a refusal) closes the connection.
type connectConn struct {
	net.Conn
	r     io.Reader
	mu    sync.Mutex
	reply []byte
	open  bool
}

func newConnectConn(c net.Conn, name string, hello []byte) *connectConn {
	head := fmt.Sprintf("CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", name, name)
	return &connectConn{Conn: c, r: io.MultiReader(bytes.NewReader([]byte(head)), bytes.NewReader(hello), c)}
}

func (c *connectConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func (c *connectConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.open {
		c.mu.Unlock()
		return c.Conn.Write(p)
	}
	c.reply = append(c.reply, p...)
	end := bytes.Index(c.reply, []byte("\r\n\r\n"))
	if end < 0 {
		c.mu.Unlock()
		if len(c.reply) > 4096 {
			c.Conn.Close()
			return 0, io.ErrClosedPipe
		}
		return len(p), nil
	}
	ok := bytes.HasPrefix(c.reply, []byte("HTTP/1.1 200 "))
	rest := c.reply[end+4:]
	c.open, c.reply = ok, nil
	c.mu.Unlock()
	if !ok {
		c.Conn.Close()
		return 0, io.ErrClosedPipe
	}
	if len(rest) > 0 {
		if _, err := c.Conn.Write(rest); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// chanListener hands an http.Server connections from a channel.
type chanListener struct {
	addr net.Addr
	c    chan net.Conn
	done chan struct{}
	once sync.Once
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.c:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return l.addr }
