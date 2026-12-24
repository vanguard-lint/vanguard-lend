---
id: vault
schema: package-contract
watches:
  paths:
    - "internal/vault/**/*.go"
  review_after: 90d
---

# vault — Encrypted Storage

Keeps secrets, sealed documents and the audit log in one SQLite file.

## Interface

- `Exists`, `Create` and `Open` find, make and unlock a vault [vault.go:Exists, vault.go:Create, vault.go:Open].
- `CheckPassword` verifies the operator password [vault.go:CheckPassword].
- `SetSecret`, `Secret`, `Secrets` and `DeleteSecret` manage values; `Secrets` returns names only [vault.go:SetSecret, vault.go:Secret, vault.go:Secrets, vault.go:DeleteSecret].
- `PutSealed` and `GetSealed` store encrypted documents [vault.go:PutSealed, vault.go:GetSealed].
- `Record`, `Finish` and `Audit` write and read audit rows [audit.go:Record, audit.go:Finish, audit.go:Audit].

## Invariants

- `Create` never replaces the key of an existing vault [vault.go:Create].
- A ciphertext opens only under the name it was sealed for [vault.go:seal, vault.go:unseal].
- A secret has no control characters, so it cannot add a header line [vault.go:SetSecret].
- One password check runs at a time [vault.go:CheckPassword].

## Side effects

- Creates the vault directory and file with owner-only permissions where the system supports them [vault.go:Create].
- `Open` deletes audit rows older than 90 days [vault.go:Open, vault.go:AuditRetention].

## Verification

`vault_test.go` reopens vaults, swaps rows, searches the files for plain text and checks limits.
