# AGENTS.md

vanguard-lend is a Go program that lends agents access to HTTP APIs without showing them the secret. This file is for people and agents who change this repository.

Normative design: `.vanguard/docs/design/lend.md`. Threat register: `.vanguard/docs/design/threat-model.md`.

## Commands

- Build and test: `go build ./...` and `go test ./...`
- Lint: `golangci-lint run ./...`
- Documentation freshness: `vanguard check --format json`
- Documents that watch a path: `vanguard check --path internal/proxy --format json`
- Git hooks, once per clone: `git config core.hooksPath .githooks`

## Invariants

- No command, API route, log line or error returns a secret value.
- A request without a matching allow rule never reaches the upstream.
- The audit row is written before the request is forwarded.
- Both listeners bind to loopback addresses only.
- A secret travels in clear text only if its rule says `schemes: [http]`.

## Working rules

- Spec first: change the design or the module contract, then the code.
- Every new denial path needs a test that proves the upstream received nothing.
- Before you call a task done, run the tests, the linter and `vanguard check`, and report the exit codes.
- Never edit `.vanguard/vanguard.lock` by hand. Run `vanguard observe <doc-id>` only after a human approves that exact run.

## Boundaries

- Ask first: a new dependency, a change to the rule format, the vault format or the cryptography.
- Never commit a real secret, a vault file or a private network address.
