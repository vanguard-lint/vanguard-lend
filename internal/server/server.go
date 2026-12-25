// Package server runs the operator API and the listeners for agents.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vanguard-lint/vanguard-lend/internal/ca"
	"github.com/vanguard-lint/vanguard-lend/internal/mongo"
	"github.com/vanguard-lint/vanguard-lend/internal/proposal"
	"github.com/vanguard-lint/vanguard-lend/internal/proxy"
	"github.com/vanguard-lint/vanguard-lend/internal/rule"
	"github.com/vanguard-lint/vanguard-lend/internal/session"
	"github.com/vanguard-lint/vanguard-lend/internal/vault"
	"github.com/vanguard-lint/vanguard-lend/internal/web"
)

const (
	maxBody    = 1 << 20
	maxAudit   = 1000
	rulesKey   = "rules"
	caKey      = "ca"
	emptyRules = "version: 1\nrules: []\n"
	loginTTL   = 2 * time.Hour
)

// Server owns the vault, the active rules and the live sessions.
type Server struct {
	Version string // reported by the health route

	vault     *vault.Vault
	sessions  *session.Manager
	logins    *session.Manager // operators signed in to the web page
	proposals *proposal.Manager
	ca        *ca.Authority
	rules     atomic.Pointer[rule.Set]
	proxyAddr string
	mongoAddr string
	log       *log.Logger
	stop      chan struct{} // receives one value per shutdown request

	writeMu sync.Mutex // keeps rules and the secrets they name consistent
}

// New loads rules and the CA from an unlocked vault.
func New(ctx context.Context, v *vault.Vault, logger *log.Logger) (*Server, error) {
	s := &Server{vault: v, sessions: session.NewManager(), logins: session.NewManager(), proposals: proposal.NewManager(), log: logger, stop: make(chan struct{}, 1)}
	raw, err := v.GetSealed(ctx, rulesKey)
	if errors.Is(err, vault.ErrNotFound) {
		raw, err = []byte(emptyRules), nil
	}
	if err != nil {
		return nil, fmt.Errorf("load rules: %w", err)
	}
	set, err := rule.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("load rules: %w", err)
	}
	s.rules.Store(set)
	if s.ca, err = loadCA(ctx, v); err != nil {
		return nil, fmt.Errorf("load CA: %w", err)
	}
	return s, nil
}

func loadCA(ctx context.Context, v *vault.Vault) (*ca.Authority, error) {
	raw, err := v.GetSealed(ctx, caKey)
	if err == nil {
		a, err := ca.Load(raw)
		if err != nil || !a.NeedsRenewal() {
			return a, err
		}
	} else if !errors.Is(err, vault.ErrNotFound) {
		return nil, err
	}
	a, err := ca.New()
	if err != nil {
		return nil, err
	}
	if raw, err = a.Marshal(); err != nil {
		return nil, err
	}
	return a, v.PutSealed(ctx, caKey, raw)
}

// Listen opens a TCP listener on a loopback address. Other addresses are
// refused: the operator password and session tokens travel over plain HTTP.
func Listen(addr string) (net.Listener, error) {
	if !IsLoopback(addr) {
		return nil, fmt.Errorf("%s is not a loopback address with a port", addr)
	}
	return net.Listen("tcp", addr)
}

// IsLoopback reports whether a host:port address stays on this machine.
func IsLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

// Serve runs until ctx ends, an operator asks for shutdown or a listener fails.
func (s *Server) Serve(ctx context.Context, api, proxyListener net.Listener) error {
	s.proxyAddr = proxyListener.Addr().String()
	p := &proxy.Proxy{
		Sessions: s.sessions, Rules: s.rulesFor, Store: s.vault,
		CA: s.ca, Transport: proxy.NewTransport, Log: s.log,
	}
	databases, err := Listen("127.0.0.1:0")
	if err != nil {
		return err
	}
	defer databases.Close()
	s.mongoAddr = databases.Addr().String()
	gateway := &mongo.Gateway{Sessions: s.sessions, Rules: s.rulesFor, Store: s.vault, Log: s.log}
	servers := []*http.Server{
		{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, ErrorLog: s.log},
		{Handler: p, ReadHeaderTimeout: 30 * time.Second, ErrorLog: s.log},
	}
	failed := make(chan error, len(servers)+1)
	go func() { failed <- gateway.Serve(databases) }()
	for i, l := range []net.Listener{api, proxyListener} {
		go func() { failed <- servers[i].Serve(l) }()
	}
	select {
	case <-ctx.Done():
	case <-s.stop:
	case err = <-failed:
	}
	_ = servers[1].Close()
	gateway.Close()
	// Let the API deliver its last answer, which may be the one to shutdown.
	grace, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if servers[0].Shutdown(grace) != nil {
		_ = servers[0].Close()
	}
	return err
}

// Handler returns the API routes and the web page. The page, health, the
// public CA certificate and starting a session are open; closing a session
// and asking for access need a session token; the rest needs the operator password or a login.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	web.Register(mux)
	mux.HandleFunc("GET /v1/health", s.health)
	mux.HandleFunc("GET /v1/ca", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-pem-file")
		_, _ = w.Write(s.ca.CertPEM())
	})
	mux.HandleFunc("POST /v1/sessions", s.createSession)
	mux.HandleFunc("DELETE /v1/session", s.closeOwnSession)
	mux.HandleFunc("POST /v1/proposals", s.propose)
	mux.HandleFunc("GET /v1/proposals/{id}", s.ownProposal)
	mux.HandleFunc("DELETE /v1/login", s.logout)
	for route, h := range map[string]http.HandlerFunc{
		"GET /v1/secrets":               s.listSecrets,
		"PUT /v1/secrets/{name}":        s.setSecret,
		"DELETE /v1/secrets/{name}":     s.deleteSecret,
		"GET /v1/rules":                 s.showRules,
		"PUT /v1/rules":                 s.applyRules,
		"POST /v1/rules/test":           s.testRules,
		"GET /v1/rules/items":           s.listRules,
		"POST /v1/rules/items":          s.editRule,
		"PUT /v1/rules/items/{name}":    s.editRule,
		"DELETE /v1/rules/items/{name}": s.editRule,
		"GET /v1/sessions":              s.listSessions,
		"DELETE /v1/sessions/{id}":      s.revokeSession,
		"GET /v1/proposals":             s.listProposals,
		"POST /v1/proposals/{id}/allow": s.allowProposal,
		"POST /v1/proposals/{id}/deny":  s.denyProposal,
		"GET /v1/audit":                 s.audit,
		"POST /v1/shutdown":             s.shutdown,
		"POST /v1/login":                s.login,
	} {
		mux.Handle(route, s.operator(h))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A web page cannot reach the API through a rebound DNS name.
		if !IsLoopback(r.Host) {
			fail(w, http.StatusForbidden, errors.New("the Host header must be a loopback address"))
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) operator(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if token, ok := bearer(r); ok {
			if s.logins.Lookup(token) == nil {
				fail(w, http.StatusUnauthorized, errSignedOut)
				return
			}
			next(w, r)
			return
		}
		_, password, ok := r.BasicAuth()
		if !ok || !s.vault.CheckPassword(password) {
			fail(w, http.StatusUnauthorized, vault.ErrWrongPassword)
			return
		}
		next(w, r)
	})
}

var errSignedOut = errors.New("signed out; log in again")

func bearer(r *http.Request) (string, bool) {
	return strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
}

// Login lets the web page act as the operator until it expires. The page
// sends it in a header: a cookie would also reach every other server on this
// machine, because browsers do not separate cookies by port.
type Login struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if _, ok := bearer(r); ok {
		fail(w, http.StatusUnauthorized, errors.New("a login needs the operator password"))
		return
	}
	token, l := s.logins.Create("operator", loginTTL)
	send(w, http.StatusCreated, Login{token, l.ExpiresAt})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	token, _ := bearer(r)
	l := s.logins.Lookup(token)
	if l == nil {
		fail(w, http.StatusUnauthorized, errSignedOut)
		return
	}
	s.logins.Revoke(l.ID)
	w.WriteHeader(http.StatusNoContent)
}

// Health describes a running server.
type Health struct {
	Status    string `json:"status"`
	Version   string `json:"version"`
	ProxyAddr string `json:"proxy_addr"`
	Rules     int    `json:"rules"`
	Sessions  int    `json:"sessions"`
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	send(w, http.StatusOK, Health{"ok", s.Version, s.proxyAddr, len(s.rules.Load().Rules), len(s.sessions.List())})
}

func (s *Server) listSecrets(w http.ResponseWriter, r *http.Request) {
	list, err := s.vault.Secrets(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	send(w, http.StatusOK, list)
}

// SecretValue is the body of a secret write.
type SecretValue struct {
	Value string `json:"value"`
}

func (s *Server) setSecret(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var in SecretValue
	if err := errors.Join(rule.ValidSecretName(name), receive(r, &in)); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if err := s.vault.SetSecret(r.Context(), name, in.Value); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) deleteSecret(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if slices.Contains(s.rules.Load().Secrets(""), name) {
		fail(w, http.StatusConflict, fmt.Errorf("%s is used by the rule file; remove it there first", name))
		return
	}
	switch err := s.vault.DeleteSecret(r.Context(), name); {
	case errors.Is(err, vault.ErrNotFound):
		fail(w, http.StatusNotFound, fmt.Errorf("secret %s: %w", name, vault.ErrNotFound))
	case err != nil:
		s.internal(w, err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) ruleFile(ctx context.Context) ([]byte, error) {
	raw, err := s.vault.GetSealed(ctx, rulesKey)
	if errors.Is(err, vault.ErrNotFound) {
		return []byte(emptyRules), nil
	}
	return raw, err
}

func (s *Server) showRules(w http.ResponseWriter, r *http.Request) {
	raw, err := s.ruleFile(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/yaml")
	_, _ = w.Write(raw)
}

func (s *Server) listRules(w http.ResponseWriter, _ *http.Request) {
	send(w, http.StatusOK, append([]rule.Rule{}, s.rules.Load().Rules...))
}

func (s *Server) applyRules(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.answerActivate(w, r, raw)
}

// editRule adds, replaces or removes one rule in the stored rule file.
func (s *Server) editRule(w http.ResponseWriter, r *http.Request) {
	var in *rule.Rule
	if r.Method != http.MethodDelete {
		in = &rule.Rule{}
		if err := receive(r, in); err != nil {
			fail(w, http.StatusBadRequest, err)
			return
		}
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	raw, err := s.ruleFile(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	raw, err = rule.Edit(raw, r.PathValue("name"), in)
	switch {
	case errors.Is(err, rule.ErrNoRule):
		fail(w, http.StatusNotFound, err)
	case errors.Is(err, rule.ErrRuleExists):
		fail(w, http.StatusConflict, err)
	case err != nil:
		fail(w, http.StatusBadRequest, err)
	default:
		s.answerActivate(w, r, raw)
	}
}

// activate stores a rule file and makes it the one in force. The caller holds
// writeMu. The status belongs to the error.
func (s *Server) activate(ctx context.Context, raw []byte) (set *rule.Set, status int, err error) {
	if set, err = rule.Parse(raw); err != nil {
		return nil, http.StatusBadRequest, err
	}
	stored, err := s.vault.Secrets(ctx)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	for _, name := range set.Secrets("") {
		if !slices.ContainsFunc(stored, func(i vault.SecretInfo) bool { return i.Name == name }) {
			return nil, http.StatusBadRequest, fmt.Errorf("secret %s is not stored; run `vanguard lend secret set %s` first", name, name)
		}
	}
	if err := s.vault.PutSealed(ctx, rulesKey, raw); err != nil {
		return nil, http.StatusInternalServerError, err
	}
	s.rules.Store(set)
	return set, http.StatusOK, nil
}

func (s *Server) answerActivate(w http.ResponseWriter, r *http.Request, raw []byte) {
	set, status, err := s.activate(r.Context(), raw)
	if err != nil {
		s.refuse(w, status, err)
		return
	}
	send(w, http.StatusOK, map[string]int{"rules": len(set.Rules)})
}

// refuse answers with err, unless it is about the server itself.
func (s *Server) refuse(w http.ResponseWriter, status int, err error) {
	if status == http.StatusInternalServerError {
		s.internal(w, err)
		return
	}
	fail(w, status, err)
}

// TestRequest asks what the active rules decide, without sending anything.
// With scheme mongodb the method is a command, the host a database of the rule
// file and the path a collection.
type TestRequest struct {
	Agent  string `json:"agent"`
	Method string `json:"method"`
	Scheme string `json:"scheme"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Path   string `json:"path"`
}

// TestResult is the decision for a TestRequest.
type TestResult struct {
	Allow  bool   `json:"allow"`
	Rule   string `json:"rule,omitempty"`
	Reason string `json:"reason,omitempty"`
	Secret string `json:"secret,omitempty"`
}

func (s *Server) testRules(w http.ResponseWriter, r *http.Request) {
	var in TestRequest
	if err := receive(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	set := s.rules.Load()
	var d rule.Decision
	if in.Scheme == "mongodb" {
		q := rule.Read{Agent: in.Agent, Database: in.Host, Command: in.Method}
		if name := strings.TrimPrefix(in.Path, "/"); name != "" {
			q.Collections = []string{name}
		}
		d = set.DecideRead(q)
	} else {
		d = set.Decide(rule.Request(in))
	}
	out := TestResult{Allow: d.Allow, Rule: d.Rule, Reason: d.Reason}
	if d.Inject != nil {
		out.Secret = d.Inject.Secret
	}
	send(w, http.StatusOK, out)
}

// SessionRequest starts a session. Zero TTLSeconds selects the default.
type SessionRequest struct {
	Agent      string `json:"agent"`
	TTLSeconds int    `json:"ttl_seconds,omitempty"`
}

// SessionGrant is everything `run` needs to start an agent.
type SessionGrant struct {
	ID        string          `json:"id"`
	Token     string          `json:"token"`
	ExpiresAt time.Time       `json:"expires_at"`
	ProxyAddr string          `json:"proxy_addr"`
	Secrets   []string        `json:"secrets"` // names only
	Databases []DatabaseGrant `json:"databases"`
}

// DatabaseGrant opens one database. The URL holds the session token.
type DatabaseGrant struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

func (s *Server) createSession(w http.ResponseWriter, r *http.Request) {
	// This route needs no password, so a web page must not reach it.
	if r.Header.Get("Origin") != "" {
		fail(w, http.StatusForbidden, errors.New("web pages cannot start a session"))
		return
	}
	var in SessionRequest
	if err := receive(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	ttl := time.Duration(in.TTLSeconds) * time.Second
	if in.TTLSeconds == 0 {
		ttl = session.DefaultTTL
	}
	if ttl < session.MinTTL || ttl > session.MaxTTL {
		fail(w, http.StatusBadRequest, fmt.Errorf("ttl must be between %s and %s", session.MinTTL, session.MaxTTL))
		return
	}
	rules := s.rules.Load()
	if in.Agent == "" || !rules.HasAgent(in.Agent) {
		fail(w, http.StatusBadRequest, fmt.Errorf("no allow rule names agent %q; add one to your rule file and run `vanguard lend rule apply -f FILE`", in.Agent))
		return
	}
	token, sess := s.sessions.Create(in.Agent, ttl)
	grant := SessionGrant{sess.ID, token, sess.ExpiresAt, s.proxyAddr, rules.Secrets(in.Agent), []DatabaseGrant{}}
	for _, name := range rules.DatabasesFor(in.Agent) {
		grant.Databases = append(grant.Databases, DatabaseGrant{name, mongo.URL(s.mongoAddr, token, rules.Database(name))})
	}
	send(w, http.StatusCreated, grant)
}

func (s *Server) listSessions(w http.ResponseWriter, _ *http.Request) {
	send(w, http.StatusOK, s.sessions.List())
}

func (s *Server) revokeSession(w http.ResponseWriter, r *http.Request) {
	if !s.sessions.Revoke(r.PathValue("id")) {
		fail(w, http.StatusNotFound, fmt.Errorf("session %s: %w", r.PathValue("id"), vault.ErrNotFound))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// closeOwnSession lets `run` end its session without the operator password.
func (s *Server) closeOwnSession(w http.ResponseWriter, r *http.Request) {
	sess := s.owner(w, r)
	if sess == nil {
		return
	}
	s.sessions.Revoke(sess.ID)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) shutdown(w http.ResponseWriter, _ *http.Request) {
	select {
	case s.stop <- struct{}{}:
	default: // already stopping
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) audit(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > maxAudit {
			fail(w, http.StatusBadRequest, fmt.Errorf("limit must be between 1 and %d", maxAudit))
			return
		}
		limit = n
	}
	list, err := s.vault.Audit(r.Context(), limit)
	if err != nil {
		s.internal(w, err)
		return
	}
	send(w, http.StatusOK, list)
}

func (s *Server) internal(w http.ResponseWriter, err error) {
	s.log.Printf("api: %v", err)
	fail(w, http.StatusInternalServerError, errors.New("internal error; see the server log"))
}

func receive(r *http.Request, into any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		// Decoder errors can quote input, which may be a secret.
		return errors.New("the request body is not valid JSON for this route")
	}
	return nil
}

func send(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func fail(w http.ResponseWriter, status int, err error) {
	send(w, status, map[string]string{"error": err.Error()})
}
