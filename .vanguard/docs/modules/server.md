---
id: server
schema: package-contract
watches:
  paths:
    - "internal/server/**/*.go"
    - "internal/client/**/*.go"
  review_after: 90d
---

# server — Operator API

Owns the vault, the active rules and the sessions. `internal/client` is the matching client.

## Interface

- `New(ctx, vault, logger)` loads the rules and the CA [server.go:New].
- `Listen(addr)` opens a loopback listener [server.go:Listen].
- `Server.Serve(ctx, api, proxy)` runs these two listeners and the one for MongoDB, which it opens on a free loopback port, until the context ends or a client asks for shutdown [server.go:Serve, server.go:shutdown].
- `Server.Handler` returns the API routes [server.go:Handler].
- `ProposalRequest` and `ProposalView` are what an agent sends and what the operator sees [proposals.go:ProposalRequest, proposals.go:ProposalView].
- `Login` is the answer to a web login [server.go:Login].
- `client.New(addr)` returns a client for a loopback address [client.go:New].

## Invariants

- Addresses that are not loopback are refused by server and client [server.go:Listen, client.go:New].
- Every route except the web page, health, CA, session start, own-session close and an agent's own proposals needs the operator password or a login token [server.go:Handler, server.go:operator].
- A login token is never a cookie, cannot create another login and is separate from session tokens [server.go:login, server.go:operator].
- A web page cannot start a session [server.go:createSession].
- No route returns a secret value [server.go:listSecrets].
- Active rules name only stored secrets [server.go:activate, server.go:deleteSecret].
- A rejected rule file or single-rule change leaves the active rules unchanged [server.go:activate, server.go:editRule].
- A session token can create a proposal and read its own, never decide one [proposals.go:propose, proposals.go:ownProposal].
- Errors about a request body never quote it [server.go:receive].

## Side effects

- Writes rules and a new CA to the vault [server.go:activate, server.go:loadCA].

## Verification

`server_test.go` runs the server with the real client and tries every route without a password. `proposals_test.go` sends requests through the proxy before and after a decision. `web_test.go` covers logins, single-rule changes and the web page.
