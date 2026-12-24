# Git commit message rule

Applies to every commit. `.githooks/commit-msg` checks the subject and the body locally and in CI. Write messages in English.

```
<type>(<scope>)?: <subject>

<body>
```

- **Subject**: imperative, starts in lower case, no final period, at most 72 characters.
- **Body**: says what changed and why. Required for `spec` and `feat`.
- **Merge commits** are not checked.

| Type | Use for |
|---|---|
| `spec` | a change to the design or a module contract |
| `feat` | a new capability |
| `fix` | a corrected defect |
| `test` | tests only |
| `refactor` | new structure, same behavior |
| `perf` | speed or memory |
| `build` | dependencies and packaging |
| `ci` | workflows and hooks |
| `docs` | other prose |
| `style` | formatting |
| `chore` | housekeeping, including attestations |
| `revert` | a reverted commit |

The scope is optional. Use a package name (`rule`, `redact`, `vault`, `ca`, `session`, `proxy`, `server`, `web`, `client`, `launch`) or one of `cli`, `infra`, `readme`, `vanguard`.
