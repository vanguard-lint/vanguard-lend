package rule_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/vanguard-lint/vanguard-lend/internal/rule"
)

const editFile = `# kept: file
version: 1
rules:
  # kept: first
  - name: first
    agents: [coder]
    hosts: [a.example.com]
    methods: [GET]
    paths: [/*]
    effect: allow
  # kept: second
  - name: second
    agents: [coder]
    hosts: [b.example.com]
    methods: [GET]
    paths: [/*]
    effect: deny
`

func newRule(name string) *rule.Rule {
	return &rule.Rule{Name: name, Agents: []string{"coder"}, Schemes: []string{"https"}, Hosts: []string{"c.example.com"},
		Methods: []string{"POST"}, Paths: []string{"/x"}, Effect: "allow", Inject: &rule.Inject{Type: "bearer", Secret: "TOKEN"}}
}

func TestEdit(t *testing.T) {
	tests := []struct {
		label, file, name string
		rule              *rule.Rule
		want              string // names in order
	}{
		{"add", editFile, "", newRule("third"), "first second third"},
		{"replace", editFile, "first", newRule("first"), "first second"},
		{"rename in place", editFile, "first", newRule("other"), "other second"},
		{"remove", editFile, "second", nil, "first"},
		{"add to an empty list", "version: 1\nrules: []\n", "", newRule("third"), "third"},
		{"add to a list without value", "version: 1\nrules:\n", "", newRule("third"), "third"},
		{"add without a list", "version: 1\n", "", newRule("third"), "third"},
	}
	for _, tt := range tests {
		t.Run(tt.label, func(t *testing.T) {
			raw, err := rule.Edit([]byte(tt.file), tt.name, tt.rule)
			if err != nil {
				t.Fatal(err)
			}
			set, err := rule.Parse(raw)
			if err != nil {
				t.Fatalf("%v in\n%s", err, raw)
			}
			var names []string
			for _, r := range set.Rules {
				names = append(names, r.Name)
				if tt.rule != nil && r.Name == tt.rule.Name && (r.Hosts[0] != "c.example.com" || r.Inject == nil || r.Inject.Secret != "TOKEN") {
					t.Errorf("the new rule lost a field: %+v", r)
				}
			}
			if got := strings.Join(names, " "); got != tt.want {
				t.Errorf("rules = %q, want %q", got, tt.want)
			}
			if tt.file == editFile {
				for _, comment := range []string{"# kept: file", "# kept: first"} {
					if !strings.Contains(string(raw), comment) {
						t.Errorf("lost %q in\n%s", comment, raw)
					}
				}
			}
		})
	}
}

func TestEditErrors(t *testing.T) {
	if _, err := rule.Edit([]byte(editFile), "missing", nil); !errors.Is(err, rule.ErrNoRule) {
		t.Errorf("remove a missing rule: %v", err)
	}
	if _, err := rule.Edit([]byte(editFile), "", newRule("first")); !errors.Is(err, rule.ErrRuleExists) {
		t.Errorf("add a used name: %v", err)
	}
	if _, err := rule.Edit([]byte(editFile), "first", newRule("second")); !errors.Is(err, rule.ErrRuleExists) {
		t.Errorf("rename to a used name: %v", err)
	}
	if _, err := rule.Edit([]byte("[]"), "", newRule("x")); err == nil {
		t.Error("a file that is not a mapping was accepted")
	}
}

func TestLastRuleCanBeRemoved(t *testing.T) {
	raw, err := rule.Edit([]byte("version: 1\nrules: []\n"), "", newRule("only"))
	if err != nil {
		t.Fatal(err)
	}
	if raw, err = rule.Edit(raw, "only", nil); err != nil {
		t.Fatal(err)
	}
	if set, err := rule.Parse(raw); err != nil || len(set.Rules) != 0 {
		t.Fatalf("%v, %v in\n%s", set, err, raw)
	}
}
