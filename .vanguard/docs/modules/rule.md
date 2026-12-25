---
id: rule
schema: package-contract
watches:
  paths:
    - "internal/rule/**/*.go"
  review_after: 90d
---

# rule — Request Rules

Parses the rule file and decides each request. It does no I/O.

## Interface

- `Parse(raw) (*Set, error)` validates one YAML document [rule.go:Parse].
- `Set.Decide(Request) Decision` returns allow or deny, the rule name, a reason and the injection [rule.go:Decide].
- `Set.Reachable(agent, scheme, host, port)` tells whether an allow rule names the destination [rule.go:Reachable].
- `Set.HasAgent(agent)` tells whether an allow rule names the agent [rule.go:HasAgent].
- `Set.Secrets(agent)` lists the secret names in use; an empty agent selects all rules [rule.go:Secrets].
- `Set.Roots(host, port)` returns the private authorities listed for a destination, or nil [rule.go:Roots].
- `Edit(raw, name, rule)` adds, replaces or removes one rule in a rule file; the caller parses the result [edit.go:Edit].
- `Validate(rule)` checks one rule and returns a normalized copy [rule.go:Validate].
- `Set.With(rules)` returns a set with more rules after its own [rule.go:With].
- `Rule.Requests()` returns one request per method that the rule covers [rule.go:Requests].
- `Set.Sends(secret, request)` tells whether a rule attaches the secret for that destination [rule.go:Sends].
- `Set.DecideRead(Read) Decision` decides a database command from its command and collections [database.go:DecideRead].
- `Set.Database(name)` returns a declared database, or nil [database.go:Database].
- `Set.DatabasesFor(agent)` lists the databases that an allow rule opens to the agent [database.go:DatabasesFor].
- `ValidSecretName(name)` rejects malformed names and names of common environment variables [rule.go:ValidSecretName].

## Invariants

- Unknown keys, extra documents and missing fields are errors [rule.go:Parse, rule.go:normalize].
- The default is always deny; a file cannot change it [rule.go:Parse].
- A secret is attached only by an allow rule with exactly one scheme, HTTPS unless the rule says HTTP [rule.go:validInject].
- Deny rules win and ignore letter case in paths [rule.go:Decide, rule.go:matches].
- All readings of a path must lead to the same rule [rule.go:Decide, path.go:pathViews].
- A rule is for HTTP or for one declared database, never both [database.go:normalizeRead].
- A database command is allowed only if every collection it names is allowed [database.go:DecideRead].
- `Edit` keeps the other rules, their order and their comments [edit.go:Edit].

## Side effects

- `normalize` writes defaults and parsed hosts into the set before `Parse` returns it; later calls only read [rule.go:normalize].

## Verification

`rule_test.go` covers matching, path spellings, rule order and rejected files. `edit_test.go` covers changes to one rule. `database_test.go` covers databases.
