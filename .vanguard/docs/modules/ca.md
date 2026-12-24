---
id: ca
schema: package-contract
watches:
  paths:
    - "internal/ca/**/*.go"
  review_after: 90d
---

# ca — Local Certificate Authority

Signs the certificates the proxy shows to agents.

## Interface

- `New` creates a root certificate; `Load` and `Marshal` restore and serialize it [ca.go:New, ca.go:Load, ca.go:Marshal].
- `CertPEM` returns the public certificate [ca.go:CertPEM].
- `Leaf(host)` returns a certificate for one name or address [ca.go:Leaf].
- `NeedsRenewal` reports a root with fewer than 30 days left [ca.go:NeedsRenewal].

## Invariants

- The root signs only end certificates, never another authority [ca.go:New].
- A host certificate lasts 24 hours and is replaced after half of that [ca.go:Leaf].
- `Marshal` includes the private key, so its result must be stored sealed [ca.go:Marshal].

## Side effects

- Keeps up to 1024 host certificates in memory [ca.go:Leaf].

## Verification

`ca_test.go` verifies host certificates against a reloaded root.
