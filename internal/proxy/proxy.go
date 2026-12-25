// Package proxy is the HTTP and HTTPS proxy agents send their traffic to. It
// decides each request against the rules and attaches the secret afterwards.
package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vanguard-lint/vanguard-lend/internal/ca"
	"github.com/vanguard-lint/vanguard-lend/internal/redact"
	"github.com/vanguard-lint/vanguard-lend/internal/rule"
	"github.com/vanguard-lint/vanguard-lend/internal/session"
	"github.com/vanguard-lint/vanguard-lend/internal/vault"
)

// Reasons the proxy adds to those of package rule.
const (
	ReasonBadRequest     = "malformed_request"
	ReasonHostMismatch   = "host_mismatch"
	ReasonMethodOverride = "method_override"
	ReasonTrace          = "trace_not_allowed"
	ReasonUpgrade        = "upgrade_with_secret"
	ReasonSecret         = "secret_unavailable"
	ReasonSessionEnded   = "session_ended"
	ReasonAudit          = "audit_unavailable"
	ReasonUpstream       = "upstream_error"
	ReasonEncoding       = "unreadable_encoding"
)

const (
	handshakeTimeout = 10 * time.Second
	headerTimeout    = 30 * time.Second
	maxAuditPath     = 2048
	tlsHandshake     = 0x16 // first byte of a TLS connection
)

// Store is the part of the vault the proxy needs.
type Store interface {
	Secret(ctx context.Context, name string) (string, error)
	Record(ctx context.Context, e vault.Entry) (int64, error)
	Finish(ctx context.Context, id int64, status int) error
}

// Proxy implements http.Handler for the proxy listener.
type Proxy struct {
	Sessions *session.Manager
	Rules    func(sessionID string) *rule.Set
	Store    Store
	CA       *ca.Authority
	// Transport builds the upstream transport for a set of roots; nil means
	// the system roots.
	Transport func(roots *x509.CertPool) *http.Transport
	Log       *log.Logger

	transports sync.Map // *x509.CertPool -> *http.Transport
}

// transport keeps connections that were verified against different roots
// apart, so a connection is never reused under another trust decision.
func (p *Proxy) transport(s *session.Session, t target) *http.Transport {
	var roots *x509.CertPool
	if t.scheme == "https" {
		roots = p.Rules(s.ID).Roots(t.host, t.port)
	}
	if tr, ok := p.transports.Load(roots); ok {
		return tr.(*http.Transport)
	}
	tr, _ := p.transports.LoadOrStore(roots, p.Transport(roots))
	return tr.(*http.Transport)
}

// NewTransport returns the upstream transport. It ignores proxy variables and
// verifies certificates against roots, or the system roots if nil.
func NewTransport(roots *x509.CertPool) *http.Transport {
	return &http.Transport{
		DialContext:         (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout: handshakeTimeout,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        100,
		IdleConnTimeout:     90 * time.Second,
	}
}

// target is the destination the client asked the proxy for.
type target struct {
	scheme string
	host   string
	port   int
}

// authority omits the default port, as clients and upstreams expect.
func (t target) authority() string {
	if t.port == rule.DefaultPort(t.scheme) {
		return t.host
	}
	return net.JoinHostPort(t.host, strconv.Itoa(t.port))
}

func parseTarget(scheme, authority string) (target, bool) {
	host, port := authority, rule.DefaultPort(scheme)
	if h, p, err := net.SplitHostPort(authority); err == nil {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return target{}, false
		}
		host, port = h, n
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" || strings.ContainsAny(host, " /@[]") {
		return target{}, false
	}
	return target{scheme, host, port}, true
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s := p.authenticate(r)
	if s == nil {
		w.Header().Set("Proxy-Authenticate", `Basic realm="vanguard-lend"`)
		reply(w, http.StatusProxyAuthRequired, "session_required")
		return
	}
	if r.Method == http.MethodConnect {
		p.connect(w, r, s)
		return
	}
	t, ok := parseTarget("http", r.URL.Host)
	if !ok || r.URL.Scheme != "http" {
		reply(w, http.StatusBadRequest, ReasonBadRequest)
		return
	}
	p.forward(w, r, s, t)
}

func (p *Proxy) authenticate(r *http.Request) *session.Session {
	encoded, ok := strings.CutPrefix(r.Header.Get("Proxy-Authorization"), "Basic ")
	if !ok {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil
	}
	_, token, _ := strings.Cut(string(raw), ":")
	return p.Sessions.Lookup(token)
}

func (p *Proxy) connect(w http.ResponseWriter, r *http.Request, s *session.Session) {
	t, ok := parseTarget("https", r.Host)
	if !ok {
		reply(w, http.StatusBadRequest, ReasonBadRequest)
		return
	}
	rules := p.Rules(s.ID)
	if !rules.Reachable(s.Agent, "https", t.host, t.port) && !rules.Reachable(s.Agent, "http", t.host, t.port) {
		p.deny(w, r, s, t, "", rule.Decision{Reason: rule.ReasonNoMatch})
		return
	}
	conn, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		reply(w, http.StatusInternalServerError, ReasonBadRequest)
		return
	}
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		conn.Close()
		return
	}
	client := &bufferedConn{Conn: conn, r: buf.Reader}
	// Some clients, such as fetch in Node, open a tunnel for plain HTTP too.
	_ = conn.SetReadDeadline(time.Now().Add(handshakeTimeout))
	first, err := client.r.Peek(1)
	if err != nil {
		conn.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	if first[0] != tlsHandshake {
		t.scheme = "http"
		p.serveTunnel(client, s, t)
		return
	}
	if tlsConn := p.handshake(client, s, t); tlsConn != nil {
		p.serveTunnel(tlsConn, s, t)
	}
}

// handshake terminates TLS with a certificate for the requested host. It
// returns nil after a failure.
func (p *Proxy) handshake(conn net.Conn, s *session.Session, t target) net.Conn {
	tlsConn := tls.Server(conn, &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return p.CA.Leaf(t.host)
		},
	})
	ctx, cancel := context.WithTimeout(s.Context(), handshakeTimeout)
	defer cancel()
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		p.Log.Printf("tls handshake with agent %s for %s failed: %v", s.Agent, t.host, err)
		conn.Close()
		return nil
	}
	return tlsConn
}

// serveTunnel serves the requests inside a tunnel.
func (p *Proxy) serveTunnel(conn net.Conn, s *session.Session, t target) {
	l := newSingleListener(conn)
	srv := &http.Server{
		ReadHeaderTimeout: headerTimeout,
		ErrorLog:          p.Log,
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed || state == http.StateHijacked {
				l.Close()
			}
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// The rule was matched against the tunnel host, so the request
			// must name the same one.
			if inner, ok := parseTarget(t.scheme, r.Host); !ok || inner != t || r.URL.IsAbs() {
				p.deny(w, r, s, t, r.URL.EscapedPath(), rule.Decision{Reason: ReasonHostMismatch})
				return
			}
			p.forward(w, r, s, t)
		}),
	}
	_ = srv.Serve(l) // always ends with the listener's own error
}

func (p *Proxy) decide(r *http.Request, s *session.Session, t target) rule.Decision {
	if !s.Active() {
		return rule.Decision{Reason: ReasonSessionEnded}
	}
	if r.Method == http.MethodTrace || r.Method == http.MethodConnect {
		return rule.Decision{Reason: ReasonTrace}
	}
	// Some upstreams let a header replace the method the rule approved.
	for _, h := range []string{"X-Http-Method-Override", "X-Http-Method", "X-Method-Override"} {
		if r.Header.Get(h) != "" {
			return rule.Decision{Reason: ReasonMethodOverride}
		}
	}
	d := p.Rules(s.ID).Decide(rule.Request{
		Agent: s.Agent, Method: r.Method, Scheme: t.scheme, Host: t.host, Port: t.port, Path: r.URL.EscapedPath(),
	})
	if d.Allow && d.Inject != nil && r.Header.Get("Upgrade") != "" {
		return rule.Decision{Rule: d.Rule, Reason: ReasonUpgrade}
	}
	return d
}

func (p *Proxy) forward(w http.ResponseWriter, r *http.Request, s *session.Session, t target) {
	d := p.decide(r, s, t)
	var value string
	if d.Allow && d.Inject != nil {
		var err error
		if value, err = p.Store.Secret(r.Context(), d.Inject.Secret); err != nil {
			p.Log.Printf("secret %s: %v", d.Inject.Secret, err)
			d = rule.Decision{Rule: d.Rule, Reason: ReasonSecret}
		}
	}
	if !d.Allow {
		p.deny(w, r, s, t, r.URL.EscapedPath(), d)
		return
	}
	// The decision is on record before the upstream sees the request.
	id, err := p.record(r, s, t, r.URL.EscapedPath(), d, 0)
	if err != nil {
		reply(w, http.StatusInternalServerError, ReasonAudit)
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	defer context.AfterFunc(s.Context(), cancel)()
	if d.Inject != nil {
		w = finalOnly{w}
	}
	p.upstream(s, t, d.Inject, value, id).ServeHTTP(w, r.WithContext(ctx))
}

// finalOnly drops interim (1xx) responses. ReverseProxy forwards them without
// calling ModifyResponse, so their headers would skip the masking.
type finalOnly struct{ http.ResponseWriter }

func (w finalOnly) WriteHeader(status int) {
	if status >= 200 {
		w.ResponseWriter.WriteHeader(status)
	}
}

// Unwrap lets http.ResponseController reach Flush.
func (w finalOnly) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (p *Proxy) upstream(s *session.Session, t target, in *rule.Inject, value string, id int64) *httputil.ReverseProxy {
	finish := func(status int) {
		// The client may already be gone; the audit row still gets its status.
		if err := p.Store.Finish(context.Background(), id, status); err != nil {
			p.Log.Printf("audit entry %d: %v", id, err)
		}
	}
	rp := &httputil.ReverseProxy{
		Transport:     p.transport(s, t),
		FlushInterval: -1,
		ErrorLog:      p.Log,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme, pr.Out.URL.Host = t.scheme, t.authority()
			pr.Out.Host = t.authority()
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			if in != nil {
				attach(pr.Out.Header, in, value)
				// Without this header the transport negotiates gzip itself
				// and hands back readable text, which can be masked.
				pr.Out.Header.Del("Accept-Encoding")
			}
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			reason := ReasonUpstream
			if err == errEncoding {
				reason = ReasonEncoding
			}
			p.Log.Printf("upstream %s: %v", t.authority(), err)
			finish(http.StatusBadGateway)
			reply(w, http.StatusBadGateway, reason)
		},
	}
	rp.ModifyResponse = func(resp *http.Response) error {
		if in != nil {
			if enc := resp.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
				return errEncoding
			}
			m := masker(in, value)
			m.Header(resp.Header)
			resp.Body = m.Body(resp.Body, func() { m.Header(resp.Trailer) })
		}
		finish(resp.StatusCode)
		return nil
	}
	return rp
}

type encodingError struct{}

func (encodingError) Error() string { return "response uses a content encoding that cannot be masked" }

var errEncoding error = encodingError{}

// attach replaces whatever the agent sent in the header the rule controls.
func attach(h http.Header, in *rule.Inject, value string) {
	switch in.Type {
	case "bearer":
		h.Set("Authorization", "Bearer "+value)
	case "basic":
		h.Set("Authorization", "Basic "+basic(in.Username, value))
	case "header":
		h.Set(in.Header, in.Prefix+value)
	}
}

func basic(user, value string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + value))
}

func masker(in *rule.Inject, value string) *redact.Masker {
	if in.Type == "basic" {
		return redact.New(value, basic(in.Username, value))
	}
	return redact.New(value)
}

func (p *Proxy) deny(w http.ResponseWriter, r *http.Request, s *session.Session, t target, path string, d rule.Decision) {
	if _, err := p.record(r, s, t, path, d, http.StatusForbidden); err != nil {
		reply(w, http.StatusInternalServerError, ReasonAudit)
		return
	}
	reply(w, http.StatusForbidden, d.Reason)
}

func (p *Proxy) record(r *http.Request, s *session.Session, t target, path string, d rule.Decision, status int) (int64, error) {
	e := vault.Entry{
		Session: s.ID, Agent: s.Agent, Method: r.Method, Scheme: t.scheme, Host: t.authority(),
		Path: path[:min(len(path), maxAuditPath)], Decision: rule.Deny, Reason: d.Reason, Rule: d.Rule, Status: status,
	}
	if d.Allow {
		e.Decision = rule.Allow
		if d.Inject != nil {
			e.Secret = d.Inject.Secret
		}
	}
	id, err := p.Store.Record(context.WithoutCancel(r.Context()), e)
	if err != nil {
		p.Log.Printf("audit: %v", err)
	}
	return id, err
}

// reply sends an error the agent can act on. The header separates it from an
// answer the upstream gave.
func reply(w http.ResponseWriter, status int, reason string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Vanguard-Lend", reason)
	w.WriteHeader(status)
	body := map[string]string{"error": "vanguard-lend: " + reason}
	if reason == rule.ReasonNoMatch {
		body["hint"] = "to ask the operator for this access, run: vanguard-lend request METHOD URL --reason TEXT"
	}
	_ = json.NewEncoder(w).Encode(body)
}

// URL returns the proxy address an agent uses, including its token.
func URL(addr, token string) string {
	return (&url.URL{Scheme: "http", User: url.UserPassword("lend", token), Host: addr}).String()
}

// bufferedConn returns bytes the HTTP server read ahead of the hijack.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// singleListener hands one connection to an http.Server, then blocks until
// that connection ends.
type singleListener struct {
	conn chan net.Conn
	addr net.Addr
	done chan struct{}
	once sync.Once
}

func newSingleListener(c net.Conn) *singleListener {
	l := &singleListener{conn: make(chan net.Conn, 1), addr: c.LocalAddr(), done: make(chan struct{})}
	l.conn <- c
	return l
}

func (l *singleListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conn:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *singleListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *singleListener) Addr() net.Addr { return l.addr }
