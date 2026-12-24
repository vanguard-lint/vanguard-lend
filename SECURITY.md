# Security policy

Only the latest commit on `main` is supported.

## Reporting

Report a vulnerability through [GitHub Security Advisories](https://github.com/vanguard-lint/vanguard-lend/security/advisories/new). Do not open a public issue. Include the commit, the rule file without real names, the request and the result you expected. Never include a real secret.

## In scope

- An agent obtains a stored secret through the proxy or the API.
- A request reaches an upstream although no rule allows it.
- A secret is sent to a host its rule does not name.
- A forwarded request is missing from the audit log.

## Out of scope

The [threat model](.vanguard/docs/design/threat-model.md) lists the accepted risks. The main one is an agent that runs under the same operating-system account as the server.
