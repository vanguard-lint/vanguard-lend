---
id: proposal
schema: package-contract
watches:
  paths:
    - "internal/proposal/**/*.go"
  review_after: 90d
---

# proposal — Requests for Access

Holds what agents asked for and what the operator decided. It lives in memory and does no I/O.

## Interface

- `NewManager()` returns an empty manager [proposal.go:NewManager].
- `Manager.Submit(session, rule, reason)` stores a proposal, or returns the one that already asks for the same [proposal.go:Submit].
- `Manager.Get(id)` and `Manager.List()` return copies [proposal.go:Get, proposal.go:List].
- `Manager.Allow(id, ttl)` allows a waiting proposal; zero means always [proposal.go:Allow].
- `Manager.Deny(id, note)` denies a waiting proposal or ends a temporary access [proposal.go:Deny].
- `Manager.Rules(session)` returns the rules that are in force for one session because of proposals [proposal.go:Rules].

## Invariants

- A proposal cannot change after it was submitted, so the operator allows what was shown [proposal.go:Submit].
- Temporary access applies to one session and ends no later than that session [proposal.go:Allow, proposal.go:Rules].
- A denied request stays denied for its session [proposal.go:Submit].
- Each session has a limit on open and on total proposals [proposal.go:Submit].

## Side effects

- Proposals of ended sessions are forgotten on the next call [proposal.go:sweep].

## Verification

`proposal_test.go` covers states, limits and expiry. `internal/server/proposals_test.go` covers the way through the API and the proxy.
