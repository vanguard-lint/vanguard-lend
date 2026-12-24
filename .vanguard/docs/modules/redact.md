---
id: redact
schema: package-contract
watches:
  paths:
    - "internal/redact/**/*.go"
  review_after: 90d
---

# redact — Response Masking

Replaces a secret in headers and streamed bodies with asterisks of the same length.

## Interface

- `New(values...) *Masker` prepares plain, base64, URL-escaped and JSON-escaped spellings [redact.go:New].
- `Masker.String` and `Masker.Header` mask complete values [redact.go:String, redact.go:Header].
- `Masker.Body(rc, onEOF)` wraps a stream; `onEOF` runs once when trailers are known [redact.go:Body].

## Invariants

- Output length equals input length, so `Content-Length` stays valid [redact.go:mask].
- An occurrence split across reads is masked [redact.go:partial, redact.go:fill].
- Bytes that cannot start a spelling are released at once, so event streams are not delayed [redact.go:partial].

## Side effects

- `Body` reads from and closes the wrapped stream [redact.go:Read, redact.go:Close].

## Verification

`redact_test.go` reads each spelling whole, in halves and byte by byte.
