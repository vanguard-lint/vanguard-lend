package rule

import (
	"slices"
	"strings"
	"testing"
)

const sample = `
version: 1
default: deny
rules:
  - name: no-admin
    agents: ["*"]
    hosts: [api.github.com]
    methods: ["*"]
    paths: [/repos/my-org/secret/*]
    effect: deny
  - name: read
    agents: [coder]
    hosts: [api.github.com, "*.example.com", "git.example.org:8443"]
    methods: [get]
    paths: [/repos/my-org/*, /user]
    effect: allow
    inject: {type: bearer, secret: GITHUB_TOKEN}
  - name: scoped-package
    agents: [coder]
    hosts: [registry.npmjs.org]
    methods: [GET]
    paths: [/*]
    effect: allow
`

func mustParse(t *testing.T, raw string) *Set {
	t.Helper()
	set, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func TestDecide(t *testing.T) {
	set := mustParse(t, sample)
	base := Request{Agent: "coder", Method: "GET", Scheme: "https", Host: "api.github.com", Port: 443, Path: "/repos/my-org/app"}
	cases := []struct {
		name   string
		edit   func(*Request)
		allow  bool
		reason string
	}{
		{"match", func(*Request) {}, true, ""},
		{"exact path", func(q *Request) { q.Path = "/user" }, true, ""},
		{"exact path is not a prefix", func(q *Request) { q.Path = "/users" }, false, ReasonNoMatch},
		{"other method", func(q *Request) { q.Method = "DELETE" }, false, ReasonNoMatch},
		{"other agent", func(q *Request) { q.Agent = "intruder" }, false, ReasonNoMatch},
		{"other host", func(q *Request) { q.Host = "api.github.com.evil.test" }, false, ReasonNoMatch},
		{"other port", func(q *Request) { q.Port = 8443 }, false, ReasonNoMatch},
		{"clear text", func(q *Request) { q.Scheme, q.Port = "http", 80 }, false, ReasonNoMatch},
		{"wildcard host", func(q *Request) { q.Host = "a.b.example.com" }, true, ""},
		{"wildcard excludes apex", func(q *Request) { q.Host = "example.com" }, false, ReasonNoMatch},
		{"wildcard needs a label break", func(q *Request) { q.Host = "evilexample.com" }, false, ReasonNoMatch},
		{"declared port", func(q *Request) { q.Host, q.Port = "git.example.org", 8443 }, true, ""},
		{"declared port replaces default", func(q *Request) { q.Host = "git.example.org" }, false, ReasonNoMatch},
		{"deny wins", func(q *Request) { q.Path = "/repos/my-org/secret/x" }, false, ReasonDenyRule},
		{"deny ignores case", func(q *Request) { q.Path = "/repos/my-org/SECRET/x" }, false, ReasonDenyRule},
		{"deny sees encoding", func(q *Request) { q.Path = "/repos/my-org/%73ecret/x" }, false, ReasonDenyRule},
		{"deny sees double encoding", func(q *Request) { q.Path = "/repos/my-org/%2573ecret/x" }, false, ReasonDenyRule},
		{"deny sees repeated slashes", func(q *Request) { q.Path = "/repos/my-org//secret/x" }, false, ReasonDenyRule},
		{"dot segment", func(q *Request) { q.Path = "/repos/my-org/../other" }, false, ReasonAmbiguous},
		{"encoded dot segment", func(q *Request) { q.Path = "/repos/my-org/%2e%2e/other" }, false, ReasonAmbiguous},
		{"encoded slash and dots", func(q *Request) { q.Path = "/repos/my-org/..%2fother" }, false, ReasonAmbiguous},
		{"dot segment with parameter", func(q *Request) { q.Path = "/repos/my-org/..;/other" }, false, ReasonAmbiguous},
		{"backslash", func(q *Request) { q.Path = "/repos/my-org/%5c..%5cother" }, false, ReasonAmbiguous},
		{"control character", func(q *Request) { q.Path = "/repos/my-org/%00" }, false, ReasonAmbiguous},
		{"decodes into scope", func(q *Request) { q.Path = "/repos%2fmy-org/app" }, false, ReasonAmbiguous},
		{"deep nesting", func(q *Request) { q.Path = "/repos/my-org/%25252525252541" }, false, ReasonAmbiguous},
		{"literal percent", func(q *Request) { q.Path = "/repos/my-org/100%25" }, true, ""},
		{"asterisk form", func(q *Request) { q.Path = "*" }, false, ReasonAmbiguous},
		{"harmless encoded slash", func(q *Request) { q.Host, q.Path = "registry.npmjs.org", "/@scope%2fname" }, true, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			q := base
			c.edit(&q)
			got := set.Decide(q)
			if got.Allow != c.allow || got.Reason != c.reason {
				t.Fatalf("Decide(%+v) = %+v, want allow=%v reason=%q", q, got, c.allow, c.reason)
			}
		})
	}
}

func TestDecideCarriesInjection(t *testing.T) {
	set := mustParse(t, sample)
	d := set.Decide(Request{Agent: "coder", Method: "GET", Scheme: "https", Host: "api.github.com", Port: 443, Path: "/user"})
	if d.Rule != "read" || d.Inject == nil || d.Inject.Secret != "GITHUB_TOKEN" {
		t.Fatalf("decision = %+v", d)
	}
}

func TestEmptySetDeniesEverything(t *testing.T) {
	set := mustParse(t, "version: 1\nrules: []\n")
	if d := set.Decide(Request{Agent: "a", Method: "GET", Scheme: "https", Host: "x.test", Port: 443, Path: "/"}); d.Allow {
		t.Fatal("an empty rule set allowed a request")
	}
}

func TestLookups(t *testing.T) {
	set := mustParse(t, sample)
	if !set.Reachable("coder", "https", "api.github.com", 443) || set.Reachable("other", "https", "api.github.com", 443) {
		t.Fatal("Reachable must follow allow rules only")
	}
	if !set.HasAgent("coder") || set.HasAgent("other") {
		t.Fatal("HasAgent must follow allow rules only")
	}
	if got := set.Secrets("coder"); !slices.Equal(got, []string{"GITHUB_TOKEN"}) {
		t.Fatalf("Secrets = %v", got)
	}
	if got := set.Secrets("other"); len(got) != 0 {
		t.Fatalf("Secrets for another agent = %v", got)
	}
}

func TestParseRejects(t *testing.T) {
	rule := func(body string) string {
		return "version: 1\nrules:\n  - {name: r, agents: [a], hosts: [h.test], methods: [GET], paths: [/*], effect: allow" + body + "}\n"
	}
	if _, err := Parse([]byte(rule(""))); err != nil {
		t.Fatalf("baseline must parse: %v", err)
	}
	replace := func(old, repl string) string { return strings.Replace(rule(""), old, repl, 1) }
	cases := map[string]string{
		"empty file":           "",
		"wrong version":        replace("version: 1", "version: 2"),
		"default allow":        "version: 1\ndefault: allow\nrules: []\n",
		"unknown key":          rule(", method: GET"),
		"second document":      rule("") + "---\nversion: 1\n",
		"duplicate name":       rule("") + "  - {name: r, agents: [a], hosts: [h.test], methods: [GET], paths: [/*], effect: allow}\n",
		"missing methods":      replace("methods: [GET], ", ""),
		"missing agents":       replace("agents: [a], ", ""),
		"missing paths":        replace("paths: [/*], ", ""),
		"bare wildcard host":   replace("h.test", `"*"`),
		"top-level wildcard":   replace("h.test", `"*.com"`),
		"host with a path":     replace("h.test", "h.test/api"),
		"bad port":             replace("h.test", `"h.test:99999"`),
		"inner path wildcard":  replace("/*", "/a/*/b"),
		"path dot segment":     replace("/*", "/a/../b"),
		"unknown effect":       replace("effect: allow", "effect: ask"),
		"secret, two schemes":  rule(", schemes: [https, http], inject: {type: bearer, secret: TOKEN}"),
		"deny with inject":     strings.Replace(rule(", inject: {type: bearer, secret: TOKEN}"), "effect: allow", "effect: deny", 1),
		"lower-case secret":    rule(", inject: {type: bearer, secret: token}"),
		"reserved secret name": rule(", inject: {type: bearer, secret: PATH}"),
		"basic without user":   rule(", inject: {type: basic, secret: TOKEN}"),
		"header without name":  rule(", inject: {type: header, secret: TOKEN}"),
		"unknown inject type":  rule(", inject: {type: query, secret: TOKEN}"),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(raw)); err == nil {
				t.Fatalf("Parse accepted:\n%s", raw)
			}
		})
	}
}

func TestUpstreamsRejected(t *testing.T) {
	for name, entry := range map[string]string{
		"no certificate": `{host: a.test, ca: nothing}`,
		"private key":    `{host: a.test, ca: "-----BEGIN PRIVATE KEY-----"}`,
		"wildcard":       `{host: "*.a.test", ca: x}`,
		"no host":        `{ca: x}`,
		"unknown key":    `{host: a.test, ca: x, insecure: true}`,
	} {
		if _, err := Parse([]byte("version: 1\nrules: []\nupstreams: [" + entry + "]\n")); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
