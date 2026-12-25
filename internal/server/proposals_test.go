package server_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/vanguard-lint/vanguard-lend/internal/client"
	"github.com/vanguard-lint/vanguard-lend/internal/proposal"
	"github.com/vanguard-lint/vanguard-lend/internal/rule"
	"github.com/vanguard-lint/vanguard-lend/internal/server"
)

// asker is an agent with a session, next to the operator who decides.
type asker struct {
	t        *testing.T
	operator *client.Client
	api      *client.Client // holds the session token
	web      *http.Client   // sends requests through the proxy
	host     string         // of the upstream
	hits     int
	lastAuth string
}

func newAsker(t *testing.T, extraRules string) *asker {
	t.Helper()
	a := &asker{t: t}
	up := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		a.hits++
		a.lastAuth = r.Header.Get("Authorization")
	}))
	t.Cleanup(up.Close)
	a.host = strings.TrimPrefix(up.URL, "http://")
	var addr string
	a.operator, addr = start(t, newVault(t))
	ctx := context.Background()
	a.must(a.operator.SetSecret(ctx, "TOKEN", "real-secret-value"))
	a.must(a.operator.ApplyRules(ctx, []byte(rules+strings.ReplaceAll(extraRules, "HOST", a.host))))
	a.api, a.web = a.session(addr)
	return a
}

func (a *asker) session(addr string) (*client.Client, *http.Client) {
	a.t.Helper()
	api, err := client.New(addr)
	a.must(err)
	grant, err := api.StartSession(context.Background(), "coder", time.Hour)
	a.must(err)
	api.Password = grant.Token
	via := &url.URL{Scheme: "http", Host: grant.ProxyAddr, User: url.UserPassword("lend", grant.Token)}
	return api, &http.Client{Transport: &http.Transport{Proxy: func(*http.Request) (*url.URL, error) { return via, nil }}}
}

func (a *asker) must(err error) {
	a.t.Helper()
	if err != nil {
		a.t.Fatal(err)
	}
}

func (a *asker) send(c *http.Client, method, path string) (int, string) {
	a.t.Helper()
	req, err := http.NewRequest(method, "http://"+a.host+path, nil)
	a.must(err)
	resp, err := c.Do(req)
	a.must(err)
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func (a *asker) ask(path string) server.ProposalRequest {
	return server.ProposalRequest{Methods: []string{"GET"}, Scheme: "http", Host: a.host, Path: path,
		Inject: &rule.Inject{Type: "bearer", Secret: "TOKEN"}, Reason: "read the\n items"}
}

func TestProposal(t *testing.T) {
	a, ctx := newAsker(t, ""), context.Background()
	if code, body := a.send(a.web, "GET", "/items"); code != http.StatusForbidden || !strings.Contains(body, "vanguard-lend request") {
		t.Fatalf("before: %d %s", code, body)
	}
	p, err := a.api.Propose(ctx, a.ask("/items"))
	a.must(err)
	if p.State != proposal.Pending || p.Reason != "read the items" {
		t.Fatalf("proposal = %+v", p)
	}
	if code, _ := a.send(a.web, "GET", "/items"); code != http.StatusForbidden || a.hits != 0 {
		t.Fatalf("a waiting proposal gave access: %d, %d hits", code, a.hits)
	}
	if _, err := a.api.AllowProposal(ctx, p.ID, server.ProposalAllow{Always: true}); err == nil {
		t.Fatal("the agent allowed its own proposal")
	}
	wantErr(t, a.api.DenyProposal(ctx, p.ID, ""), "password")
	_, err = a.api.Proposals(ctx)
	wantErr(t, err, "password")

	views, err := a.operator.Proposals(ctx)
	a.must(err)
	if len(views) != 1 || len(views[0].Warnings) != 2 || views[0].MissingSecret {
		t.Fatalf("views = %+v", views)
	}
	_, err = a.operator.AllowProposal(ctx, p.ID, server.ProposalAllow{})
	wantErr(t, err, "either")
	_, err = a.operator.AllowProposal(ctx, p.ID, server.ProposalAllow{TTLSeconds: 3600})
	a.must(err)

	if code, _ := a.send(a.web, "GET", "/items"); code != http.StatusOK || a.lastAuth != "Bearer real-secret-value" {
		t.Fatalf("after: %d, header %q", code, a.lastAuth)
	}
	for _, r := range [][2]string{{"POST", "/items"}, {"GET", "/items/1"}} {
		if code, _ := a.send(a.web, r[0], r[1]); code != http.StatusForbidden {
			t.Errorf("%s %s was allowed too: %d", r[0], r[1], code)
		}
	}
	addr := strings.TrimPrefix(a.pageURL(), "http://")
	otherAPI, otherWeb := a.session(strings.TrimSuffix(addr, "/"))
	if code, _ := a.send(otherWeb, "GET", "/items"); code != http.StatusForbidden {
		t.Errorf("another session got the access: %d", code)
	}
	if _, err := otherAPI.Proposal(ctx, p.ID); err == nil {
		t.Error("another session read the proposal")
	}
	if again, err := a.api.Propose(ctx, a.ask("/items")); err != nil || again.State != proposal.Allowed {
		t.Errorf("asking for what is allowed: %+v %v", again, err)
	}

	a.must(a.operator.DenyProposal(ctx, p.ID, "done"))
	if code, _ := a.send(a.web, "GET", "/items"); code != http.StatusForbidden || a.hits != 1 {
		t.Errorf("ended access still works: %d, %d hits", code, a.hits)
	}
	if again, err := a.api.Propose(ctx, a.ask("/items")); err != nil || again.State != proposal.Denied || again.Note != "done" {
		t.Errorf("asking again: %+v %v", again, err)
	}
}

func (a *asker) pageURL() string {
	a.t.Helper()
	page, err := a.operator.Page(context.Background())
	a.must(err)
	return page
}

func TestProposalAllowedAlways(t *testing.T) {
	a, ctx := newAsker(t, ""), context.Background()
	in := a.ask("/items/*")
	in.Inject.Secret = "OTHER"
	p, err := a.api.Propose(ctx, in)
	a.must(err)
	views, err := a.operator.Proposals(ctx)
	a.must(err)
	if !views[0].MissingSecret {
		t.Error("the operator is not told that the secret is missing")
	}
	_, err = a.operator.AllowProposal(ctx, p.ID, server.ProposalAllow{Always: true})
	wantErr(t, err, "not stored")
	a.must(a.operator.SetSecret(ctx, "OTHER", "another-secret-value"))
	_, err = a.operator.AllowProposal(ctx, p.ID, server.ProposalAllow{Always: true})
	a.must(err)

	_, web := a.session(strings.TrimSuffix(strings.TrimPrefix(a.pageURL(), "http://"), "/"))
	if code, _ := a.send(web, "GET", "/items/1"); code != http.StatusOK || a.lastAuth != "Bearer another-secret-value" {
		t.Errorf("another session: %d, header %q", code, a.lastAuth)
	}
	raw, err := a.operator.Rules(ctx)
	a.must(err)
	if !strings.Contains(string(raw), p.Rule.Name) || !strings.Contains(string(raw), "name: read") {
		t.Errorf("rule file:\n%s", raw)
	}
	wantErr(t, a.operator.DenyProposal(ctx, p.ID, ""), "already decided")
}

func TestProposalCannotPassDenyRule(t *testing.T) {
	a, ctx := newAsker(t, `  - name: no-delete
    agents: ["*"]
    schemes: [http]
    hosts: ["HOST"]
    methods: [DELETE]
    paths: [/*]
    effect: deny
  - name: no-keys
    agents: ["*"]
    schemes: [http]
    hosts: ["HOST"]
    methods: ["*"]
    paths: [/api/keys*]
    effect: deny
`), context.Background()
	in := a.ask("/api/items")
	in.Methods = []string{"GET", "DELETE"}
	_, err := a.api.Propose(ctx, in)
	wantErr(t, err, "no-delete")

	// A prefix may reach past a deny rule. The deny rule still decides.
	p, err := a.api.Propose(ctx, a.ask("/api/*"))
	a.must(err)
	_, err = a.operator.AllowProposal(ctx, p.ID, server.ProposalAllow{Always: true})
	a.must(err)
	if code, body := a.send(a.web, "GET", "/api/Keys/1"); code != http.StatusForbidden || !strings.Contains(body, "denied_by_rule") || a.hits != 0 {
		t.Errorf("deny rule: %d %s, %d hits", code, body, a.hits)
	}
	if code, _ := a.send(a.web, "GET", "/api/items"); code != http.StatusOK {
		t.Errorf("allowed path: %d", code)
	}
}

func TestProposalInput(t *testing.T) {
	a, ctx := newAsker(t, ""), context.Background()
	for name, change := range map[string]func(*server.ProposalRequest){
		"without *":          func(in *server.ProposalRequest) { in.Host = "*.example.com" },
		"each method":        func(in *server.ProposalRequest) { in.Methods = []string{"*"} },
		"methods is":         func(in *server.ProposalRequest) { in.Methods = nil },
		"scheme must be":     func(in *server.ProposalRequest) { in.Scheme = "ftp" },
		"visible ASCII":      func(in *server.ProposalRequest) { in.Path = "/a\u202eb" },
		"must not contain":   func(in *server.ProposalRequest) { in.Path = "/a/../b" },
		"give a reason":      func(in *server.ProposalRequest) { in.Reason = " \n" },
		"cannot be shown":    func(in *server.ProposalRequest) { in.Reason = "read \x1b[2J" },
		"longer than":        func(in *server.ProposalRequest) { in.Reason = strings.Repeat("a", 501) },
		"username or prefix": func(in *server.ProposalRequest) { in.Inject.Prefix = "\u202e" },
		"without that secret": func(in *server.ProposalRequest) {
			in.Scheme, in.Host, in.Path, in.Inject.Secret = "https", "api.github.com", "/user", "OTHER"
		},
	} {
		in := a.ask("/items")
		change(&in)
		_, err := a.api.Propose(ctx, in)
		wantErr(t, err, name)
	}
	views, err := a.operator.Proposals(ctx)
	a.must(err)
	if len(views) != 0 {
		t.Errorf("a refused proposal was stored: %+v", views)
	}
}
