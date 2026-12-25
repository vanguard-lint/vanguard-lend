package server_test

import (
	"context"
	"io"
	"log"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vanguard-lint/vanguard-lend/internal/client"
	"github.com/vanguard-lint/vanguard-lend/internal/server"
	"github.com/vanguard-lint/vanguard-lend/internal/vault"
)

const (
	password = "correct horse battery"
	rules    = `version: 1
rules:
  - name: read
    agents: [coder]
    hosts: [api.github.com]
    methods: [GET]
    paths: [/user]
    effect: allow
    inject: {type: bearer, secret: TOKEN}
`
)

func start(t *testing.T, path string) (*client.Client, string) {
	t.Helper()
	v, err := vault.Open(path, password)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := server.New(context.Background(), v, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	api, err := server.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	px, err := server.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, api, px) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
		v.Close()
	})
	c, err := client.New(api.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Password = password
	return c, api.Addr().String()
}

func newVault(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "lend.db")
	v, err := vault.Create(path, password)
	if err != nil {
		t.Fatal(err)
	}
	v.Close()
	return path
}

func wantErr(t *testing.T, err error, part string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), part) {
		t.Fatalf("err = %v, want one containing %q", err, part)
	}
}

func TestOperatorFlow(t *testing.T) {
	path := newVault(t)
	c, _ := start(t, path)
	ctx := context.Background()

	wantErr(t, c.ApplyRules(ctx, []byte(rules)), "secret TOKEN is not stored")
	if err := c.SetSecret(ctx, "TOKEN", "real-secret-value"); err != nil {
		t.Fatal(err)
	}
	wantErr(t, c.SetSecret(ctx, "PATH", "real-secret-value"), "reserved")
	if err := c.ApplyRules(ctx, []byte(rules)); err != nil {
		t.Fatal(err)
	}
	wantErr(t, c.ApplyRules(ctx, []byte("version: 9")), "version must be 1")
	if raw, err := c.Rules(ctx); err != nil || string(raw) != rules {
		t.Fatalf("a rejected file replaced the rules: %q, %v", raw, err)
	}
	wantErr(t, c.DeleteSecret(ctx, "TOKEN"), "used by the rule file")

	got, err := c.TestRules(ctx, server.TestRequest{Agent: "coder", Method: "GET", Scheme: "https", Host: "api.github.com", Port: 443, Path: "/user"})
	if err != nil || !got.Allow || got.Secret != "TOKEN" {
		t.Fatalf("test = %+v, %v", got, err)
	}

	_, err = c.StartSession(ctx, "stranger", 0)
	wantErr(t, err, "no allow rule names agent")
	_, err = c.StartSession(ctx, "coder", 48*time.Hour)
	wantErr(t, err, "ttl must be between")
	grant, err := c.StartSession(ctx, "coder", 0)
	if err != nil || len(grant.Secrets) != 1 || grant.ProxyAddr == "" {
		t.Fatalf("grant = %+v, %v", grant, err)
	}
	if list, err := c.Sessions(ctx); err != nil || len(list) != 1 || list[0].ID != grant.ID {
		t.Fatalf("sessions = %+v, %v", list, err)
	}
	if err := c.CloseSession(ctx, grant.Token); err != nil {
		t.Fatal(err)
	}
	wantErr(t, c.RevokeSession(ctx, grant.ID), "not found")
	if _, err := c.Audit(ctx, 5); err != nil {
		t.Fatal(err)
	}
	if err := c.ApplyRules(ctx, []byte("version: 1\nrules: []\n")); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteSecret(ctx, "TOKEN"); err != nil {
		t.Fatal(err)
	}
}

func TestStateSurvivesRestart(t *testing.T) {
	path := newVault(t)
	ctx := context.Background()
	var before []byte
	t.Run("first run", func(t *testing.T) {
		c, _ := start(t, path)
		if err := c.SetSecret(ctx, "TOKEN", "real-secret-value"); err != nil {
			t.Fatal(err)
		}
		if err := c.ApplyRules(ctx, []byte(rules)); err != nil {
			t.Fatal(err)
		}
		before, _ = c.CA(ctx)
	})
	c, _ := start(t, path)
	if h, err := c.Health(ctx); err != nil || h.Rules != 1 {
		t.Fatalf("health = %+v, %v", h, err)
	}
	if after, _ := c.CA(ctx); len(before) == 0 || string(after) != string(before) {
		t.Fatal("the CA changed across a restart")
	}
}

// Every operator route must refuse a caller without the password, and no
// route may return a stored value.
func TestAccess(t *testing.T) {
	c, addr := start(t, newVault(t))
	if err := c.SetSecret(context.Background(), "TOKEN", "real-secret-value"); err != nil {
		t.Fatal(err)
	}
	do := func(method, path, pass, host string) (int, string) {
		req, err := http.NewRequest(method, "http://"+addr+path, strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		if pass != "" {
			req.SetBasicAuth("operator", pass)
		}
		if host != "" {
			req.Host = host
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	routes := [][2]string{
		{"GET", "/v1/secrets"}, {"PUT", "/v1/secrets/TOKEN"}, {"DELETE", "/v1/secrets/TOKEN"},
		{"GET", "/v1/rules"}, {"PUT", "/v1/rules"}, {"POST", "/v1/rules/test"},
		{"GET", "/v1/sessions"}, {"DELETE", "/v1/sessions/x"}, {"GET", "/v1/audit"},
		{"DELETE", "/v1/session"}, {"POST", "/v1/shutdown"},
		{"POST", "/v1/login"}, {"DELETE", "/v1/login"}, {"GET", "/v1/rules/items"}, {"POST", "/v1/rules/items"},
		{"PUT", "/v1/rules/items/x"}, {"DELETE", "/v1/rules/items/x"},
		{"GET", "/v1/proposals"}, {"POST", "/v1/proposals"}, {"GET", "/v1/proposals/x"},
		{"POST", "/v1/proposals/x/allow"}, {"POST", "/v1/proposals/x/deny"},
	}
	for _, r := range routes {
		if code, _ := do(r[0], r[1], "", ""); code != http.StatusUnauthorized {
			t.Errorf("%s %s without a password: %d", r[0], r[1], code)
		}
	}
	// Open to `run`, closed to web pages.
	if code, body := do("POST", "/v1/sessions", "", ""); code != http.StatusBadRequest || !strings.Contains(body, "rule apply") {
		t.Errorf("session for an unknown agent: %d %s", code, body)
	}
	req, err := http.NewRequest("POST", "http://"+addr+"/v1/sessions", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", "https://evil.test")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("a web page started a session: %d", resp.StatusCode)
	}
	if code, _ := do("GET", "/v1/secrets", "wrong password", ""); code != http.StatusUnauthorized {
		t.Errorf("wrong password: %d", code)
	}
	if code, _ := do("GET", "/v1/health", "", "evil.test:80"); code != http.StatusForbidden {
		t.Errorf("rebound host: %d", code)
	}
	if code, _ := do("GET", "/v1/secrets/TOKEN", password, ""); code != http.StatusMethodNotAllowed {
		t.Errorf("reading a secret: %d", code)
	}
	for _, p := range []string{"/v1/secrets", "/v1/rules", "/v1/audit", "/v1/health"} {
		if _, body := do("GET", p, password, ""); strings.Contains(body, "real-secret-value") {
			t.Errorf("%s returned the secret", p)
		}
	}
}

func TestLoopbackOnly(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:0", ":0", "192.0.2.1:80", "example.com:80", "127.0.0.1"} {
		if l, err := server.Listen(addr); err == nil {
			l.Close()
			t.Errorf("Listen accepted %q", addr)
		}
		if _, err := client.New(addr); err == nil {
			t.Errorf("client accepted %q", addr)
		}
	}
}
