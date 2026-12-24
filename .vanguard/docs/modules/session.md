---
id: session
schema: package-contract
watches:
  paths:
    - "internal/session/**/*.go"
  review_after: 90d
---

# session — Agent Sessions

Issues and ends the tokens agents present to the proxy.

## Interface

- `Manager.Create(agent, ttl)` returns a token and its session [session.go:Create].
- `Manager.Lookup(token)` returns an active session or nil [session.go:Lookup].
- `Manager.Revoke(id)` ends a session; `Manager.List` returns live ones [session.go:Revoke, session.go:List].
- `Session.Context` ends when the session expires or is revoked [session.go:Context].

## Invariants

- Only a SHA-256 hash of the token is kept [session.go:Create].
- An expired or revoked session is never returned [session.go:Lookup].

## Side effects

- Sessions exist in memory only; a server restart ends them [session.go:Manager].

## Verification

`session_test.go` covers revocation and expiry.
