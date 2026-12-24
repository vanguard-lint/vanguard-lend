package server_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/vanguard-lint/vanguard-lend/internal/server"
)

type browser struct {
	t     *testing.T
	addr  string
	token string
}

func (b browser) do(method, path, body string) (int, string, http.Header) {
	b.t.Helper()
	req, err := http.NewRequest(method, "http://"+b.addr+path, strings.NewReader(body))
	if err != nil {
		b.t.Fatal(err)
	}
	if b.token != "" {
		req.Header.Set("Authorization", "Bearer "+b.token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw), resp.Header
}

func (b browser) want(code int, method, path, body string) string {
	b.t.Helper()
	got, text, _ := b.do(method, path, body)
	if got != code {
		b.t.Fatalf("%s %s = %d %s, want %d", method, path, got, text, code)
	}
	return text
}

func logIn(t *testing.T, addr string) browser {
	t.Helper()
	req, err := http.NewRequest("POST", "http://"+addr+"/v1/login", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("operator", password)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var l server.Login
	if err := json.NewDecoder(resp.Body).Decode(&l); err != nil || resp.StatusCode != http.StatusCreated || l.Token == "" {
		t.Fatalf("login = %d %+v %v", resp.StatusCode, l, err)
	}
	if len(resp.Cookies()) != 0 {
		t.Error("a login set a cookie, which other local servers would receive")
	}
	return browser{t, addr, l.Token}
}

func TestLogin(t *testing.T) {
	c, addr := start(t, newVault(t))
	ctx := context.Background()
	out := browser{t: t, addr: addr}
	out.want(http.StatusUnauthorized, "POST", "/v1/login", "")
	out.want(http.StatusUnauthorized, "DELETE", "/v1/login", "")

	b := logIn(t, addr)
	b.want(http.StatusOK, "GET", "/v1/secrets", "")
	b.want(http.StatusUnauthorized, "POST", "/v1/login", "") // a login cannot extend itself
	b.want(http.StatusNoContent, "DELETE", "/v1/login", "")
	b.want(http.StatusUnauthorized, "GET", "/v1/secrets", "")

	// An agent's session token is not a login.
	if err := c.SetSecret(ctx, "TOKEN", "real-secret-value"); err != nil {
		t.Fatal(err)
	}
	if err := c.ApplyRules(ctx, []byte(rules)); err != nil {
		t.Fatal(err)
	}
	grant, err := c.StartSession(ctx, "coder", 0)
	if err != nil {
		t.Fatal(err)
	}
	agent := browser{t, addr, grant.Token}
	for _, r := range [][2]string{{"GET", "/v1/secrets"}, {"GET", "/v1/rules/items"}, {"POST", "/v1/rules/items"}, {"POST", "/v1/login"}, {"DELETE", "/v1/login"}} {
		agent.want(http.StatusUnauthorized, r[0], r[1], "{}")
	}
}

func TestEditRules(t *testing.T) {
	c, addr := start(t, newVault(t))
	ctx := context.Background()
	b := logIn(t, addr)
	if got := b.want(http.StatusOK, "GET", "/v1/rules/items", ""); strings.TrimSpace(got) != "[]" {
		t.Fatalf("no rules = %q", got)
	}
	body := func(name, extra string) string {
		return `{"name":"` + name + `","agents":["coder"],"schemes":["https"],"hosts":["api.github.com"],"methods":["GET"],"paths":["/user"],"effect":"allow"` + extra + `}`
	}
	inject := `,"inject":{"type":"bearer","secret":"TOKEN"}`
	allowed := func() bool {
		t.Helper()
		got, err := c.TestRules(ctx, server.TestRequest{Agent: "coder", Method: "GET", Scheme: "https", Host: "api.github.com", Port: 443, Path: "/user"})
		if err != nil {
			t.Fatal(err)
		}
		return got.Allow
	}
	if got := b.want(http.StatusBadRequest, "POST", "/v1/rules/items", body("read", inject)); !strings.Contains(got, "not stored") {
		t.Errorf("unknown secret: %s", got)
	}
	if allowed() {
		t.Fatal("a rejected rule is active")
	}
	b.want(http.StatusNoContent, "PUT", "/v1/secrets/TOKEN", `{"value":"real-secret-value"}`)
	b.want(http.StatusOK, "POST", "/v1/rules/items", body("read", inject))
	if !allowed() {
		t.Fatal("the new rule is not active")
	}
	b.want(http.StatusConflict, "POST", "/v1/rules/items", body("read", ""))
	b.want(http.StatusBadRequest, "PUT", "/v1/rules/items/read", body("BAD NAME", ""))
	b.want(http.StatusBadRequest, "PUT", "/v1/rules/items/read", `{"unknown":1}`)
	b.want(http.StatusNotFound, "PUT", "/v1/rules/items/other", body("other", ""))
	b.want(http.StatusOK, "PUT", "/v1/rules/items/read", body("renamed", ""))
	if got := b.want(http.StatusOK, "GET", "/v1/rules/items", ""); !strings.Contains(got, `"renamed"`) || strings.Contains(got, "inject") {
		t.Errorf("after the change: %s", got)
	}
	b.want(http.StatusOK, "DELETE", "/v1/rules/items/renamed", "")
	if allowed() {
		t.Fatal("a removed rule is active")
	}
	b.want(http.StatusNotFound, "DELETE", "/v1/rules/items/renamed", "")
}

func TestPage(t *testing.T) {
	c, addr := start(t, newVault(t))
	if page, err := c.Page(context.Background()); err != nil || page != "http://"+addr+"/" {
		t.Fatalf("page = %q, %v", page, err)
	}
	b := browser{t: t, addr: addr}
	for path, kind := range map[string]string{"/": "text/html", "/ui/app.js": "javascript", "/ui/style.css": "text/css", "/ui/logo.svg": "image/svg+xml", "/ui/overpass-mono.woff": "font/woff"} {
		code, _, h := b.do("GET", path, "")
		if code != http.StatusOK || !strings.Contains(h.Get("Content-Type"), kind) {
			t.Errorf("%s = %d %s", path, code, h.Get("Content-Type"))
		}
		policy := h.Get("Content-Security-Policy")
		for _, part := range []string{"default-src 'none'", "script-src 'self'", "frame-ancestors 'none'"} {
			if !strings.Contains(policy, part) {
				t.Errorf("%s: policy %q lacks %q", path, policy, part)
			}
		}
	}
	b.want(http.StatusNotFound, "GET", "/ui/", "")
	b.want(http.StatusNotFound, "GET", "/nothing", "")
}
