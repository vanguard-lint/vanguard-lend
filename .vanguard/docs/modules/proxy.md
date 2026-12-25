---
id: proxy
schema: package-contract
watches:
  paths:
    - "internal/proxy/**/*.go"
  review_after: 90d
---

# proxy — Enforcement Point

Receives agent traffic, applies the rules, attaches secrets and masks responses.

## Interface

- `Proxy` is the HTTP handler of the proxy listener [proxy.go:Proxy].
- `Store` is what it needs from the vault: secret values and audit rows [proxy.go:Store].
- `NewTransport(roots)` returns an upstream transport that trusts the given roots [proxy.go:NewTransport].
- `URL(addr, token)` builds the proxy address for an agent [proxy.go:URL].

## Invariants

- No tunnel opens to a destination that no allow rule names [proxy.go:connect].
- Plain HTTP inside a tunnel is decided with scheme `http`, never as HTTPS [proxy.go:connect].
- Each request inside a tunnel must name the tunnel's host [proxy.go:serveTunnel].
- The session is checked for every request, and its end cancels open ones [proxy.go:decide, proxy.go:forward].
- The audit row exists before the upstream receives the request [proxy.go:forward].
- The header a rule controls is replaced, never appended [proxy.go:attach].
- A response that cannot be read is refused when a secret was attached [proxy.go:upstream].
- Interim responses are dropped when a secret was attached [proxy.go:finalOnly].
- The upstream certificate is verified, and proxy variables are ignored [proxy.go:NewTransport].
- A connection is reused only under the roots it was verified against [proxy.go:transport].

## Side effects

- Opens upstream connections and writes audit rows through `Store` [proxy.go:upstream, proxy.go:record].
- Logs handshake and upstream failures without headers or secrets [proxy.go:serveTunnel, proxy.go:upstream].

## Verification

`proxy_test.go` runs real TLS and HTTP/2 upstreams and checks for each denial that the upstream received nothing.
