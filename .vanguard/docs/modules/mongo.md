---
id: mongo
schema: package-contract
watches:
  paths:
    - "internal/mongo/**/*.go"
  review_after: 90d
---

# mongo — MongoDB Gateway

Accepts MongoDB clients on a loopback listener, decides each command and forwards allowed ones over a connection that is logged in.

## Interface

- `Gateway` holds the sessions, rules and store it needs [gateway.go:Gateway].
- `Gateway.Serve(listener)` accepts clients until the listener closes [gateway.go:Serve].
- `Gateway.Close()` ends client and server connections [gateway.go:Close].
- `URL(addr, token, database)` returns the connection string for an agent [gateway.go:URL].

## Invariants

- The first message of a connection must name a live session, and every later command checks it again [client.go:serve, client.go:answer].
- A command passes only if its name, every top-level field and every pipeline stage are known [command.go:parse].
- lend forwards a message it built from the parsed command, not the bytes of the client [client.go:forward].
- The audit row is written before the command is forwarded [client.go:answer].
- Connections go only to hosts of the rule file [upstream.go:pick].
- Errors sent to a client never hold the error text of the login [upstream.go:conn].

## Side effects

- Opens connections to the declared databases on first use and keeps them until `Close` or a rule change [upstream.go:conn].
- Uses the packages below `x/` of the MongoDB driver, whose interface may change in any release. An update needs a full test run [upstream.go:dial].

## Verification

`write_test.go` sends every known way to write and checks that the server receives nothing. `mongo_test.go` runs the official driver through the gateway against a small server that asks for a SCRAM login. `command_test.go` covers what is refused.
