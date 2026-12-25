package rule

import (
	"strings"
	"testing"
)

const databases = `version: 1
databases:
  - {name: shop, type: mongodb, hosts: [DB1.example.com, "db2.example.com:27018"], database: shop, username: reader, secret: SHOP_PW}
  - {name: other, type: mongodb, hosts: [db3.example.com], database: other, username: reader, secret: OTHER_PW}
rules:
  - {name: orders, agents: [coder], database: shop, commands: [find, aggregate, listCollections], collections: [orders], effect: allow}
  - {name: items, agents: [coder], database: shop, commands: [aggregate], collections: [items], effect: allow}
  - {name: all, agents: [auditor], database: shop, commands: ["*"], collections: ["*"], effect: allow}
  - {name: no-keys, agents: ["*"], database: shop, commands: ["*"], collections: [api_key], effect: deny}
  - {name: http, agents: [coder], hosts: [shop], methods: ["*"], paths: [/*], effect: allow}
`

func TestDecideRead(t *testing.T) {
	set, err := Parse([]byte(databases))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		agent, db, command, collections, want string
	}{
		{"coder", "shop", "find", "orders", "orders"},
		{"coder", "shop", "find", "items", ReasonNoMatch},
		{"coder", "shop", "count", "orders", ReasonNoMatch},
		{"coder", "shop", "aggregate", "orders items", "orders"},
		{"coder", "shop", "aggregate", "orders users", ReasonNoMatch},
		{"coder", "shop", "aggregate", "orders api_key", "no-keys"},
		{"coder", "shop", "find", "Orders", ReasonNoMatch},
		{"coder", "shop", "listCollections", "", "orders"},
		{"coder", "shop", "distinct", "", ReasonNoMatch},
		{"coder", "other", "find", "orders", ReasonNoMatch},
		{"coder", "", "find", "orders", ReasonNoMatch},
		{"auditor", "shop", "count", "anything", "all"},
		{"auditor", "shop", "find", "system.users", ReasonNoMatch},
		{"auditor", "shop", "find", "api_key", "no-keys"},
		{"auditor", "shop", "listCollections", "", "all"},
	} {
		d := set.DecideRead(Read{c.agent, c.db, c.command, strings.Fields(c.collections)})
		got := d.Rule
		if got == "" {
			got = d.Reason
		}
		if got != c.want || d.Allow != (c.want != ReasonNoMatch && c.want != "no-keys") {
			t.Errorf("%s %s %s [%s] = %+v, want %s", c.agent, c.db, c.command, c.collections, d, c.want)
		}
	}
	if got := strings.Join(set.Database("shop").Hosts, " "); got != "db1.example.com:27017 db2.example.com:27018" {
		t.Errorf("hosts = %s", got)
	}
	if got := strings.Join(set.DatabasesFor("coder"), " "); got != "shop" {
		t.Errorf("databases of coder = %s", got)
	}
	if got := strings.Join(set.Secrets(""), " "); got != "OTHER_PW SHOP_PW" {
		t.Errorf("all secrets = %s", got)
	}
	if got := set.Secrets("coder"); len(got) != 0 {
		t.Errorf("secrets for the environment of coder = %v", got)
	}
	// A database rule must not open an HTTP host.
	if set.Reachable("auditor", "https", "shop", 443) {
		t.Error("a database rule opens an HTTP host")
	}
}

func TestParseDatabaseErrors(t *testing.T) {
	for name, change := range map[string][2]string{
		"unknown database":   {"database: shop, commands: [find,", "database: nope, commands: [find,"},
		"write command":      {"commands: [find,", "commands: [insert,"},
		"pattern":            {"collections: [orders]", "collections: [ord*]"},
		"no collections":     {"collections: [orders], ", ""},
		"mixed rule":         {"collections: [orders]", "collections: [orders], hosts: [a.example.com]"},
		"http with commands": {"paths: [/*]", "paths: [/*], commands: [find]"},
		"twice":              {"name: other", "name: shop"},
		"type":               {"type: mongodb, hosts: [db3", "type: mysql, hosts: [db3"},
		"wildcard host":      {"hosts: [db3.example.com]", `hosts: ["*.example.com"]`},
		"no secret":          {", secret: OTHER_PW", ""},
		"ca without tls":     {", secret: OTHER_PW", ", secret: OTHER_PW, ca: x"},
	} {
		if !strings.Contains(databases, change[0]) {
			t.Fatalf("%s: nothing to change", name)
		}
		if _, err := Parse([]byte(strings.Replace(databases, change[0], change[1], 1))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
