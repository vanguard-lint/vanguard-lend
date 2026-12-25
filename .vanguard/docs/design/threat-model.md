---
id: threat-model
schema: document
watches:
  paths:
    - "internal/**"
    - "cmd/**"
    - ".github/workflows/**"
---

# Threat model for vanguard-lend

The maintainers keep this register for reviewers and operators.

## Trust boundaries and assets

- **Assets**: secret values, the operator password, the data key, the CA private key and the rule file.
- **Untrusted input**: everything an agent sends to the proxy or the API, and everything an upstream returns.
- **Boundary**: the operating-system account that runs the server. The operator's own terminal is trusted.

## Threat register

Severity runs from S0 (a secret is exposed) to S2 (limited effect). `OPEN` has no control yet, `MITIGATED` is enforced in code and tested, `ACCEPTED` is a known remaining risk.

| ID | Threat | Severity | Status | Evidence or revisit trigger |
|---|---|---|---|---|
| T-01 | Agent reads a secret through the API | S0 | MITIGATED | `TestAccess` |
| T-02 | Agent sends a request outside its rules | S0 | MITIGATED | `TestDenied` |
| T-03 | Path spelling bypasses a rule | S0 | MITIGATED | `TestDecide` |
| T-04 | Secret is sent to another host | S0 | MITIGATED | `TestHostHeaderMustMatchTunnel` |
| T-05 | Upstream echoes the secret | S0 | MITIGATED | `TestEchoedSecretIsMasked`, `TestInterimResponseDoesNotLeak` |
| T-06 | Upstream echoes a transformed secret | S0 | ACCEPTED | an API that does this is reported |
| T-07 | Ended session keeps working | S1 | MITIGATED | `TestSessionIsRequiredAndRechecked` |
| T-08 | Vault file is copied or edited | S0 | MITIGATED | `TestEditsOutsideTheServerAreRefused` |
| T-09 | Another web page calls the API | S1 | MITIGATED | `TestAccess`, `TestLogin` |
| T-10 | Agent shares the server's account | S0 | OPEN | installable service with its own account |
| T-11 | Agent bypasses the proxy | S1 | OPEN | network isolation for agents |
| T-12 | Local process floods the API | S2 | ACCEPTED | server leaves loopback |
| T-13 | Old vault file is restored | S1 | ACCEPTED | shared or remote vault storage |
| T-14 | Local process or agent starts a session under any agent name | S1 | ACCEPTED | agents get separate accounts |
| T-15 | Text from an agent runs as script in the operator's page | S0 | MITIGATED | `TestPage` checks the policy; `app.js` adds text nodes only |
| T-16 | Agent takes the login token from the browser | S1 | ACCEPTED | T-10 closes |
| T-17 | Secret is read on the network, because its rule allows HTTP | S0 | ACCEPTED | the server offers HTTPS |
| T-18 | Agent approves its own proposal | S0 | MITIGATED | `TestAccess`, `TestProposal` |
| T-19 | Proposal gives access that a deny rule forbids | S0 | MITIGATED | `TestProposalCannotPassDenyRule` |
| T-20 | Agent persuades the operator to allow a harmful proposal | S0 | ACCEPTED | an incident with an allowed proposal |
| T-21 | MongoDB command writes, runs JavaScript or reads a collection outside the rules | S0 | MITIGATED | `TestRefused`, `TestCollections` |
| T-22 | lend and the MongoDB server read one command differently | S0 | MITIGATED | `TestRefused`, `TestWire` |
| T-23 | Local process without a session uses the MongoDB listener | S1 | MITIGATED | `TestSessionIsRequired` |
| T-24 | Agent reads a secret that is stored as data in an allowed collection | S0 | ACCEPTED | rules that name fields |

Notes on the remaining risks:

- **T-06**: masking covers plain, base64, URL-escaped and JSON-escaped spellings. Limit each rule to paths that do not echo credentials.
- **T-10**: an agent under the same account can read process memory, replace the program or capture the password. Until this closes, run the server and operator commands under a separate account.
- **T-11**: rules and audit do not apply to a program that connects directly. It has no secret from the vault, but it can use credentials it finds on disk. An agent has done this unprompted: it cleared the proxy variables after a refusal and used the operator's own cluster credentials. Keep such credentials out of reach of the agent.
- **T-12**: password checks run one at a time to bound memory, so a flood delays the operator.
- **T-13**: someone who can write the vault file can put back an older copy with its older rules and secrets.
- **T-14**: `run` asks for no password while the server runs, and an agent can edit `lend.yaml`. A hostile agent can therefore use the rules of another agent, or open a new session after its own expired or was revoked. To take access away, remove the rule or stop the server.
- **T-16**: while the operator is logged in, a program under the same account can read the browser's memory, or show a copy of the login page. A stolen login lasts at most 2 hours. It can change rules and replace secrets but cannot read them.
- **T-20**: the operator decides on text that an agent wrote, and web content can steer that agent. The page shows the exact request and warns when a secret goes to a new host. Write deny rules for what no agent may ever do; a proposal cannot pass them.
- **T-24**: lend sees collections, not fields. Do not allow collections that hold keys or passwords, and give lend an account that can only read, so that a defect in lend cannot change data.

## Verification

`go test ./...` runs the tests named above. `gitleaks` scans each commit in the pre-commit hook and in CI.
