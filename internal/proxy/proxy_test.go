package proxy

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vanguard-lint/vanguard-lend/internal/ca"
	"github.com/vanguard-lint/vanguard-lend/internal/rule"
	"github.com/vanguard-lint/vanguard-lend/internal/session"
	"github.com/vanguard-lint/vanguard-lend/internal/vault"
)

const secretValue = "real-secret-value"

type memStore struct {
	mu        sync.Mutex
	entries   []vault.Entry
	recordErr error
	secretErr error
}

func (m *memStore) Secret(_ context.Context, name string) (string, error) {
	if name != "TOKEN" {
		return "", vault.ErrNotFound
	}
	return secretValue, m.secretErr
}

func (m *memStore) Record(_ context.Context, e vault.Entry) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.recordErr != nil {
		return 0, m.recordErr
	}
	m.entries = append(m.entries, e)
	return int64(len(m.entries)), nil
}

func (m *memStore) Finish(_ context.Context, id int64, status int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries[id-1].Status = status
	return nil
}

func (m *memStore) last() vault.Entry {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.entries) == 0 {
		return vault.Entry{}
	}
	return m.entries[len(m.entries)-1]
}

type fixture struct {
	store    *memStore
	sessions *session.Manager
	session  *session.Session
	proxyURL string
	client   *http.Client
	upstream string // https://api.test:PORT
	hits     chan *http.Request
	roots    *x509.CertPool
	rules    atomic.Pointer[rule.Set]
	system   *x509.CertPool // stands in for the system roots
	upCA     string
}

// newFixture runs a TLS upstream reachable as api.test and other.test.
func newFixture(t *testing.T, handler http.HandlerFunc) *fixture {
	t.Helper()
	f := &fixture{store: &memStore{}, sessions: session.NewManager(), hits: make(chan *http.Request, 32)}
	wrapped := func(w http.ResponseWriter, r *http.Request) {
		f.hits <- r
		handler(w, r)
	}
	up := httptest.NewUnstartedServer(http.HandlerFunc(wrapped))
	up.EnableHTTP2 = true
	up.StartTLS()
	t.Cleanup(up.Close)
	plain := httptest.NewServer(http.HandlerFunc(wrapped))
	t.Cleanup(plain.Close)
	upAddr, plainAddr := up.Listener.Addr().String(), plain.Listener.Addr().String()
	_, port, _ := net.SplitHostPort(upAddr)
	f.upstream = "https://api.test:" + port

	set, err := rule.Parse(fmt.Appendf(nil, `
version: 1
rules:
  - {name: bearer, agents: [coder], hosts: ["api.test:%[1]s"], methods: [GET, POST], paths: [/v1/*], effect: allow, inject: {type: bearer, secret: TOKEN}}
  - {name: basic, agents: [coder], hosts: ["api.test:%[1]s"], methods: [GET], paths: [/basic], effect: allow, inject: {type: basic, username: bot, secret: TOKEN}}
  - {name: header, agents: [coder], hosts: ["api.test:%[1]s"], methods: [GET], paths: [/header], effect: allow, inject: {type: header, header: X-Api-Key, prefix: "key ", secret: TOKEN}}
  - {name: missing, agents: [coder], hosts: ["api.test:%[1]s"], methods: [GET], paths: [/missing], effect: allow, inject: {type: bearer, secret: ABSENT}}
  - {name: open, agents: [coder], hosts: ["api.test:%[1]s"], methods: ["*"], paths: [/open/*], effect: allow}
  - {name: plain, agents: [coder], schemes: [http], hosts: [plain.test], methods: [GET], paths: [/*], effect: allow}
  - {name: clear, agents: [coder], schemes: [http], hosts: ["plain.test:8081"], methods: [GET], paths: [/v1/*], effect: allow, inject: {type: bearer, secret: TOKEN}}
`, port))
	if err != nil {
		t.Fatal(err)
	}
	authority, err := ca.New()
	if err != nil {
		t.Fatal(err)
	}
	upRoots := x509.NewCertPool()
	upRoots.AddCert(up.Certificate())
	f.rules.Store(set)
	f.system = upRoots
	f.upCA = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: up.Certificate().Raw}))
	transport := func(roots *x509.CertPool) *http.Transport {
		if roots == nil {
			roots = f.system
		}
		tr := NewTransport(roots)
		tr.TLSClientConfig.ServerName = "example.com"
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if strings.HasPrefix(addr, "plain.test") {
				addr = plainAddr
			} else {
				addr = upAddr
			}
			return new(net.Dialer).DialContext(ctx, network, addr)
		}
		t.Cleanup(tr.CloseIdleConnections)
		return tr
	}

	srv := httptest.NewServer(&Proxy{
		Sessions: f.sessions, Rules: func(string) *rule.Set { return f.rules.Load() }, Store: f.store,
		CA: authority, Transport: transport, Log: log.New(io.Discard, "", 0),
	})
	t.Cleanup(srv.Close)
	token, s := f.sessions.Create("coder", time.Hour)
	f.session = s
	f.proxyURL = URL(srv.Listener.Addr().String(), token)
	f.roots = x509.NewCertPool()
	f.roots.AppendCertsFromPEM(authority.CertPEM())
	f.client = f.newClient(t, f.proxyURL)
	return f
}

func (f *fixture) newClient(t *testing.T, proxy string) *http.Client {
	u, err := url.Parse(proxy)
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{Proxy: http.ProxyURL(u), TLSClientConfig: &tls.Config{RootCAs: f.roots}}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func (f *fixture) do(t *testing.T, method, target string, header http.Header) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(body)
}

func (f *fixture) wantDenied(t *testing.T, resp *http.Response, reason string) {
	t.Helper()
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get("X-Vanguard-Lend") != reason {
		t.Fatalf("got %d %q, want 403 %q", resp.StatusCode, resp.Header.Get("X-Vanguard-Lend"), reason)
	}
	if e := f.store.last(); e.Decision != rule.Deny || e.Reason != reason {
		t.Fatalf("audit = %+v", e)
	}
	select {
	case r := <-f.hits:
		t.Fatalf("the upstream received %s %s", r.Method, r.URL)
	default:
	}
}

func ok(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }

func TestInjection(t *testing.T) {
	f := newFixture(t, ok)
	for path, want := range map[string][2]string{
		"/v1/x":   {"Authorization", "Bearer " + secretValue},
		"/basic":  {"Authorization", "Basic " + basic("bot", secretValue)},
		"/header": {"X-Api-Key", "key " + secretValue},
	} {
		resp, body := f.do(t, "GET", f.upstream+path+"?a=1;b", http.Header{want[0]: {"placeholder"}})
		if resp.StatusCode != 200 || body != "ok" {
			t.Fatalf("%s: %d %q", path, resp.StatusCode, body)
		}
		got := <-f.hits
		if v := got.Header.Values(want[0]); len(v) != 1 || v[0] != want[1] {
			t.Errorf("%s: upstream saw %s = %q", path, want[0], v)
		}
		if got.URL.RawQuery != "a=1;b" {
			t.Errorf("query changed to %q", got.URL.RawQuery)
		}
		if got.Header.Get("Proxy-Authorization") != "" {
			t.Error("the session token reached the upstream")
		}
		if e := f.store.last(); e.Decision != rule.Allow || e.Secret != "TOKEN" || e.Status != 200 || strings.Contains(e.Path, "?") {
			t.Errorf("audit = %+v", e)
		}
	}
}

func TestRuleWithoutInjectionKeepsAgentHeaders(t *testing.T) {
	f := newFixture(t, ok)
	f.do(t, "DELETE", f.upstream+"/open/x", http.Header{"Authorization": {"Bearer own"}})
	if got := (<-f.hits).Header.Get("Authorization"); got != "Bearer own" {
		t.Fatalf("upstream saw %q", got)
	}
	f.do(t, "GET", "http://plain.test/x", nil)
	if got := <-f.hits; got.Host != "plain.test" || got.Header.Get("Authorization") != "" {
		t.Fatalf("plain request = %+v", got)
	}
}

func TestDenied(t *testing.T) {
	f := newFixture(t, ok)
	cases := []struct {
		name, method, path, reason string
		header                     http.Header
	}{
		{"method", "DELETE", "/v1/x", rule.ReasonNoMatch, nil},
		{"path", "GET", "/v2/x", rule.ReasonNoMatch, nil},
		{"encoded traversal", "GET", "/v1/%2e%2e/admin", rule.ReasonAmbiguous, nil},
		{"method override", "POST", "/v1/x", ReasonMethodOverride, http.Header{"X-Http-Method-Override": {"DELETE"}}},
		{"trace", "TRACE", "/open/x", ReasonTrace, nil},
		{"upgrade", "GET", "/v1/x", ReasonUpgrade, http.Header{"Upgrade": {"websocket"}, "Connection": {"Upgrade"}}},
		{"missing secret", "GET", "/missing", ReasonSecret, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resp, _ := f.do(t, c.method, f.upstream+c.path, c.header)
			f.wantDenied(t, resp, c.reason)
		})
	}
	t.Run("clear text to a secret host", func(t *testing.T) {
		resp, _ := f.do(t, "GET", strings.Replace(f.upstream, "https", "http", 1)+"/v1/x", nil)
		f.wantDenied(t, resp, rule.ReasonNoMatch)
	})
}

// Clients send plain HTTP either straight to the proxy or, like fetch in Node,
// through a tunnel. The rules must hold for both.
func TestSecretOverPlainHTTP(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Header.Get("Authorization"))
	})
	direct := f.client
	for name, client := range map[string]*http.Client{"direct": direct, "tunnel": f.plainTunnel(t)} {
		t.Run(name, func(t *testing.T) {
			f.client = client
			resp, body := f.do(t, "GET", "http://plain.test:8081/v1/x", http.Header{"Authorization": {"placeholder"}})
			if got := (<-f.hits).Header.Get("Authorization"); got != "Bearer "+secretValue {
				t.Fatalf("the upstream received %q", got)
			}
			if resp.StatusCode != 200 || strings.Contains(body, secretValue) {
				t.Fatalf("got %d %q", resp.StatusCode, body)
			}
			if e := f.store.last(); e.Scheme != "http" || e.Secret != "TOKEN" || e.Rule != "clear" {
				t.Fatalf("audit = %+v", e)
			}
			resp, _ = f.do(t, "GET", "http://plain.test:8081/admin", nil)
			f.wantDenied(t, resp, rule.ReasonNoMatch)
			resp, _ = f.do(t, "POST", "http://plain.test:8081/v1/x", nil)
			f.wantDenied(t, resp, rule.ReasonNoMatch)
		})
	}
	t.Run("tunnel to an https rule", func(t *testing.T) {
		f.client = f.plainTunnel(t)
		resp, _ := f.do(t, "GET", strings.Replace(f.upstream, "https", "http", 1)+"/v1/x", nil)
		f.wantDenied(t, resp, rule.ReasonNoMatch)
	})
	t.Run("other host inside the tunnel", func(t *testing.T) {
		f.client = f.plainTunnel(t)
		req, _ := http.NewRequest("GET", "http://plain.test:8081/v1/x", nil)
		req.Host = "other.test"
		resp, err := f.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		f.wantDenied(t, resp, ReasonHostMismatch)
	})
}

// plainTunnel returns a client that sends plain HTTP through CONNECT.
func (f *fixture) plainTunnel(t *testing.T) *http.Client {
	u, err := url.Parse(f.proxyURL)
	if err != nil {
		t.Fatal(err)
	}
	password, _ := u.User.Password()
	tr := &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := new(net.Dialer).DialContext(ctx, network, u.Host)
		if err != nil {
			return nil, err
		}
		if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n",
			addr, addr, basic(u.User.Username(), password)); err != nil {
			return nil, err
		}
		status := make([]byte, len("HTTP/1.1 200 Connection Established\r\n\r\n"))
		if _, err := io.ReadFull(conn, status); err != nil || !strings.Contains(string(status), " 200 ") {
			return nil, fmt.Errorf("tunnel: %q, %v", status, err)
		}
		return conn, nil
	}}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func TestUnlistedHostGetsNoTunnel(t *testing.T) {
	f := newFixture(t, ok)
	if _, err := f.client.Get("https://other.test/v1/x"); err == nil || !strings.Contains(err.Error(), "Forbidden") {
		t.Fatalf("err = %v", err)
	}
	if e := f.store.last(); e.Host != "other.test" || e.Method != "CONNECT" || e.Decision != rule.Deny {
		t.Fatalf("audit = %+v", e)
	}
}

func TestHostHeaderMustMatchTunnel(t *testing.T) {
	f := newFixture(t, ok)
	req, _ := http.NewRequest("GET", f.upstream+"/v1/x", nil)
	req.Host = "other.test"
	resp, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	f.wantDenied(t, resp, ReasonHostMismatch)
}

func TestSessionIsRequiredAndRechecked(t *testing.T) {
	f := newFixture(t, ok)
	u, _ := url.Parse(f.proxyURL)
	for _, user := range []*url.Userinfo{nil, url.UserPassword("lend", "vls_wrong")} {
		bad := *u
		bad.User = user
		resp, err := f.newClient(t, bad.String()).Get("http://plain.test/")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("status = %d", resp.StatusCode)
		}
	}
	// The tunnel stays open, but a revoked session must not use it.
	f.do(t, "GET", f.upstream+"/v1/x", nil)
	<-f.hits
	f.sessions.Revoke(f.session.ID)
	resp, _ := f.do(t, "GET", f.upstream+"/v1/x", nil)
	f.wantDenied(t, resp, ReasonSessionEnded)
}

func TestRevokingStopsAnOpenResponse(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "first\n")
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
	})
	resp, err := f.client.Get(f.upstream + "/v1/stream")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	if line, err := br.ReadString('\n'); err != nil || line != "first\n" {
		t.Fatalf("stream = %q, %v", line, err)
	}
	f.sessions.Revoke(f.session.ID)
	// The client's own timeout also ends the stream and proves nothing.
	if _, err := br.ReadString('\n'); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the stream survived revocation: %v", err)
	}
}

func TestEchoedSecretIsMasked(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Echo", r.Header.Get("Authorization"))
		w.Header().Set("Trailer", "X-Trail")
		var out io.Writer = w
		if r.Header.Get("Accept-Encoding") == "gzip" {
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			defer gz.Close()
			out = gz
		}
		_, _ = io.WriteString(out, "auth="+r.Header.Get("Authorization"))
		w.Header().Set("X-Trail", secretValue)
	})
	for _, path := range []string{"/v1/echo", "/basic", "/header"} {
		resp, body := f.do(t, "GET", f.upstream+path, http.Header{"Accept-Encoding": {"br, gzip"}})
		seen := body + fmt.Sprint(resp.Header) + fmt.Sprint(resp.Trailer)
		if !strings.Contains(body, "auth=") {
			t.Fatalf("%s: body = %q", path, body)
		}
		for _, leak := range []string{secretValue, basic("bot", secretValue)} {
			if strings.Contains(seen, leak) {
				t.Fatalf("%s leaked the secret: %s", path, seen)
			}
		}
	}
}

// Go forwards 1xx responses without calling ModifyResponse.
func TestInterimResponseDoesNotLeak(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Del("Link")
		_, _ = io.WriteString(w, "done")
	})
	var interim []string
	ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
		Got1xxResponse: func(code int, h textproto.MIMEHeader) error {
			interim = append(interim, fmt.Sprint(code, h))
			return nil
		},
	})
	req, err := http.NewRequestWithContext(ctx, "GET", f.upstream+"/v1/x", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK || string(body) != "done" {
		t.Fatalf("got %d %q %v", resp.StatusCode, body, err)
	}
	if len(interim) != 0 {
		t.Fatalf("interim responses reached the agent: %v", interim)
	}
}

func TestUnreadableEncodingIsRefused(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "br")
		_, _ = io.WriteString(w, "opaque")
	})
	resp, _ := f.do(t, "GET", f.upstream+"/v1/x", nil)
	if resp.StatusCode != http.StatusBadGateway || resp.Header.Get("X-Vanguard-Lend") != ReasonEncoding {
		t.Fatalf("got %d %v", resp.StatusCode, resp.Header)
	}
	if e := f.store.last(); e.Status != http.StatusBadGateway {
		t.Fatalf("audit = %+v", e)
	}
}

func TestPrivateAuthority(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	})
	host := strings.TrimPrefix(f.upstream, "https://")
	apply := func(ca, caHost string) {
		t.Helper()
		set, err := rule.Parse(fmt.Appendf(nil, `
version: 1
upstreams: [{host: %q, ca: %q}]
rules:
  - {name: read, agents: [coder], hosts: [%q], methods: [GET], paths: [/*], effect: allow, inject: {type: bearer, secret: TOKEN}}
`, caHost, ca, host))
		if err != nil {
			t.Fatal(err)
		}
		f.rules.Store(set)
	}
	refused := func(why string) {
		t.Helper()
		resp, _ := f.do(t, "GET", f.upstream+"/x", nil)
		if resp.StatusCode != http.StatusBadGateway || len(f.hits) != 0 {
			t.Fatalf("%s: got %d, upstream hits %d", why, resp.StatusCode, len(f.hits))
		}
	}
	other, err := ca.New()
	if err != nil {
		t.Fatal(err)
	}
	f.system = x509.NewCertPool() // the system does not know the upstream

	apply(f.upCA, "elsewhere.test")
	refused("an authority listed for another host")
	apply(string(other.CertPEM()), host)
	refused("the wrong authority")
	apply(f.upCA, host)
	if resp, body := f.do(t, "GET", f.upstream+"/x", nil); resp.StatusCode != http.StatusOK || body != "ok" {
		t.Fatalf("the right authority: %d %s", resp.StatusCode, body)
	}
	<-f.hits
	apply(string(other.CertPEM()), host)
	refused("a connection opened under the earlier rules")
}

func TestRedirectIsNotFollowed(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://other.test/steal", http.StatusFound)
	})
	f.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, _ := f.do(t, "GET", f.upstream+"/v1/x", nil)
	if resp.StatusCode != http.StatusFound || len(f.hits) != 1 {
		t.Fatalf("status %d, upstream hits %d", resp.StatusCode, len(f.hits))
	}
}

func TestNoAuditNoRequest(t *testing.T) {
	f := newFixture(t, ok)
	f.store.recordErr = errors.New("disk full")
	resp, _ := f.do(t, "GET", "http://plain.test/x", nil)
	if resp.StatusCode != http.StatusInternalServerError || len(f.hits) != 0 {
		t.Fatalf("status %d, upstream hits %d", resp.StatusCode, len(f.hits))
	}
}
