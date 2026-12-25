---
id: lend
schema: none
watches:
  paths:
    - "cmd/**"
    - "internal/**"
    - "go.mod"
  review_after: 90d
bindings:
  - go-tests
---

# vanguard-lend design

vanguard-lend lets an agent call HTTP APIs and read MongoDB databases with credentials it never sees. This document is normative: code that disagrees with it is a defect.

## Terms

- **Operator**: the person who stores secrets and writes rules. The operator password unlocks the vault and authorizes every management command.
- **Agent**: a name used in rules, such as `coder`. The operator picks it when starting a process with `run`.
- **Session**: one run of an agent. It has a random token, an expiry and an id.
- **Upstream**: the API server a request is meant for.
- **Proposal**: a request from an agent for access that no rule gives it. The operator allows or denies it.
- **Vault**: the SQLite file with secrets, rules, the proxy certificate authority (CA) and the audit log.

## Parts

The `vanguard-lend` program is both server and command line. The server opens three loopback listeners:

| Listener | Default address | Used by |
|---|---|---|
| API | `127.0.0.1:14331` | operator commands |
| Proxy | `127.0.0.1:14332` | agents, for HTTP |
| MongoDB | a free port, new at each start | agents, for MongoDB |

They do not encrypt, and carry the operator password or session tokens. The server and the client therefore refuse any address that is not loopback.

## Starting and stopping the server

`run` and every command that needs the operator password start the server when nothing listens on the API address. `status` and `server stop` never start it. If something listens there but gives no answer within 5 seconds, the command fails and starts nothing.

1. The command asks for the operator password. If no vault exists, it asks for a new password twice.
2. It starts `vanguard-lend server` as a background process and passes the password through the standard input of that process, so the password is absent from arguments and environment.
3. It waits until the server answers. If the server exits first, the command fails with the server's last message.

The background server has no terminal, is not part of an agent's job object and keeps running after the command ends. It writes messages to `~/.vanguard/lend/server/server.log`. A start empties that file when it is larger than 1 MiB.

`vanguard lend server stop` ends the server, in the background or in a terminal. All sessions end with it. `vanguard lend server` runs it in the foreground.

## Web page

`vanguard lend ui` opens `http://127.0.0.1:14331/` in the browser and starts the server first if none is running. The page shows services (the rules), proposals, credentials, the audit log, agents, sessions and the server's settings. It does everything through the API and holds no data of its own.

- **Login**: the operator password is exchanged for a login token that lasts 2 hours. A login cannot extend itself, and it ends at log out or when the server stops.
- **Token storage**: the page keeps the token in the session storage of its tab and sends it in a header. It is not a cookie, because browsers send a cookie to every port of a host, so a development server started by an agent would receive it.
- **Content**: agents choose parts of what the page shows, such as paths. The page adds such text only as text, and its content security policy allows no script, style or connection outside its own server. Other sites cannot frame it.
- **Rules**: a change to one service rewrites that rule in the stored rule file. Other rules and comments stay; blank lines do not. A `rules.yaml` in a project is not updated.
- **Credentials**: values can be added and replaced, never read back.

## Starting an agent

`vanguard lend run --agent NAME -- COMMAND` performs these steps in order:

1. Start the server if none is running, which asks for the operator password. A running server is already unlocked, so `run` does not ask again.
2. Fetch the public CA certificate and write it to `~/.vanguard/lend/ca.pem`, with a curl configuration beside it.
3. Create a session. The server refuses an agent that no allow rule names.
4. Build the agent environment.
5. Start the command as a child process and wait for it.
6. Close the session and return the exit code of the command.

The agent name comes from `--agent`, then `VANGUARD_LEND_AGENT`, then the directory file. The command comes from the arguments, then the directory file.

The directory file is `lend.yaml` in the working directory or its nearest parent that has one:

```yaml
agent: coder
command: [claude]
env: { KUBECONFIG: /path/to/read-only.yaml }
```

`env` adds variables to the agent environment. It cannot replace the variables that `run` sets itself. Unknown keys are errors. An agent can edit this file, so `run` prints its path and everything taken from it. The file cannot add access: the rules in the vault still decide.

The agent environment is the operator's environment with these changes:

- Proxy variables point to the proxy and contain the session token.
- Certificate variables of common tools point to the CA certificate.
- Loopback addresses bypass the proxy, so local development servers keep working.
- A variable with the name of a secret from the agent's rules is set to a placeholder. A real token in the operator's shell is not inherited under that name.
- `VANGUARD_LEND_DB_NAME` holds the connection string of each database that an allow rule opens to the agent. NAME is the name of the database in capitals, with `_` for other characters.
- `VANGUARD_LEND_ADDR` holds the API address, for `request`.
- `VANGUARD_LEND_PASSWORD` is removed.

On Windows the command runs in a job object, so processes it leaves behind end with it. On other systems only the command itself is waited for.

A session lasts 8 hours by default and between 1 minute and 24 hours by choice. Sessions live in memory and end when the server stops.

## Handling a request

1. **Authenticate.** The proxy reads the session token from `Proxy-Authorization`. A missing, unknown or expired token gets status 407.
2. **Open the tunnel.** For HTTPS the client sends `CONNECT host:port`. The proxy refuses with 403 unless an allow rule names this agent and destination. Otherwise it completes the TLS handshake with a certificate for that host, signed by the local CA. Some clients open a tunnel for plain HTTP too. The proxy recognizes this by the first byte and decides those requests with scheme `http`.
3. **Check the request.** Inside the tunnel the `Host` header must name the tunnel's destination. The session is checked again for every request.
4. **Decide.** The rules decide as described below.
5. **Read the secret**, if the rule attaches one.
6. **Record.** The decision is written to the audit log. If that fails, the request is answered with 500 and not forwarded.
7. **Forward.** The proxy replaces the header the rule controls and sends the request over a connection verified against the system's certificate roots, or against the authority that the rule file lists for that host. It does not follow redirects.
8. **Mask.** If a secret was attached, its known spellings in response headers, body and trailers become asterisks of the same length. Interim (1xx) responses to such a request are dropped.

When a session ends, its open requests are cancelled.

The client side of the tunnel uses HTTP/1.1. Clients that need HTTP/2, such as gRPC, do not work.

## Decision

A request is described by agent, method, scheme, host, port and escaped path. Query string and body are not part of a decision.

1. The path is expanded into every form an upstream could read: the wire form, each round of percent-decoding, and each form with repeated slashes collapsed.
2. A path is refused when any form has a `.` or `..` segment, a backslash or a control character, or when it needs more than five rounds of decoding.
3. If any form matches a deny rule, the request is denied. Deny rules ignore letter case in paths.
4. The first allow rule that matches is chosen for each form. If the forms disagree, the request is denied.
5. If no allow rule matches, the request is denied.

A host without a port matches the default port of the scheme only. `*.example.com` matches every subdomain and not `example.com`.

A rule that attaches a secret names exactly one scheme. The default is HTTPS. With `schemes: [http]` the secret travels in clear text between the proxy and the server, so the operator must write it out. A rule for both schemes is refused, because the agent could then choose clear text.

## Proposals

An agent whose request was refused can ask for access:

```sh
vanguard-lend request GET https://api.example.com/v1/items --secret API_TOKEN --reason "list the items"
```

1. The command sends the proposal with the session token it finds in `HTTPS_PROXY`. It needs no password and never starts a server.
2. The server refuses a proposal that a deny rule covers. If the rules already allow the request, it says so and stores nothing.
3. The operator sees the proposal on the Proposals page or with `proposal list`, and allows it for a time, allows it always or denies it.
4. The command waits up to 90 seconds by default and reports the decision. Running it again with the same request continues to wait.

A proposal names one or more methods, one scheme, one host without a wildcard and one path that may end with `*`. It may name a secret and how to attach it. It never holds a secret value.

- **Allowed for a time**: 1 minute to 24 hours. The access belongs to the session that asked and ends with that session. The operator can end it earlier. Requests that are already open run to their end.
- **Allowed always**: a rule named `proposal-ID` for that agent is added to the stored rule file. A later `rule apply` replaces it, as it replaces every rule.
- **Denied**: the same request from the same session stays denied, so an agent cannot repeat it until the operator gives in.

Rules from proposals come after the stored rules. Deny rules therefore win, and a stored allow rule keeps deciding the requests it matches.

The operator sees a warning when:

- no stored rule sends this secret to this host, because a wrong host receives the secret
- no secret is attached and no rule lets this agent reach the host
- a method other than `GET`, `HEAD` or `OPTIONS` is asked for
- the path covers the whole host
- the secret would travel over HTTP

A proposal whose secret is not stored cannot be allowed until the operator stores it. The agent is not told whether a secret exists.

Agents choose the text of a proposal. The server accepts printable characters only and a reason of at most 500 characters. A session holds at most 5 open proposals and 50 in total. Proposals live in memory and end with their session.

No link in the agent's output leads to an approval. The operator opens the page or runs the command, because a link from an agent could lead to a copy of the login page.

## Databases

The rule file can name MongoDB databases and what each agent may read there:

```yaml
databases:
  - name: shop
    type: mongodb
    hosts: [db1.example.com:27017, db2.example.com:27017]
    database: shop
    username: reader
    secret: SHOP_DB_PASSWORD
rules:
  - name: shop-read
    agents: [coder]
    database: shop
    commands: [find, count]
    collections: [orders, items]
    effect: allow
```

The agent connects its usual client, such as `mongosh`, to the connection string in its environment. The string names the MongoDB listener and carries the session token as the application name. MongoDB clients send that name in the first message of every connection, so a connection without a live session is refused.

1. **Greet.** lend answers the greeting itself. The answer describes a single server without a login, so the client neither asks for a password nor connects to other members of the replica set.
2. **Read the command.** lend accepts one command per message in the current message format. It refuses compressed messages, older formats and commands with a repeated field name, because two readers could understand those differently.
3. **Check the shape.** Only the commands and fields that lend knows pass. A pipeline may only have stages that read. Server-side JavaScript is refused everywhere.
4. **Decide.** Every collection that the command names must be allowed, including those inside `$lookup`, `$graphLookup`, `$unionWith` and `$facet`. A deny rule for one of them denies the command.
5. **Record.** The audit row holds the command, the database and the collections, never the filter.
6. **Forward.** lend sends the command over its own connection, which it logged in with the secret. It takes a secondary member if one answers in time, and asks the server for reads that a secondary may answer. If the member in use goes down, the next command moves to another listed host. Open cursors are lost then.

| Command | Rule needs |
|---|---|
| `find`, `count`, `distinct`, `listIndexes` | the command and the collection |
| `aggregate` | the command and every collection it reads |
| `listCollections` | the command; collections are not compared |
| `getMore` | nothing more; the cursor must come from an earlier command of the session, and the rules decide on that command again |
| `killCursors` | nothing; the cursor must come from an earlier command of the session |
| `ping`, `buildInfo`, `endSessions` | nothing |

`commands` may be `"*"` for all of these. lend knows no command that writes, so no rule can allow one. In a deny rule, `listCollections` matches only with `collections: ["*"]`.

- **Hosts**: lend connects only to the listed hosts, never to other members that a server names. Without a port, 27017 applies.
- **Login**: the server and lend prove the password to each other with SCRAM, so it is never sent. `auth_source` names the database that holds the account; the default is `admin`.
- **Encryption**: `tls: true` turns on TLS and verifies the certificate against the system roots, or against `ca` if it is given.
- **System collections**: `"*"` does not cover collections whose name starts with `system.`.
- **Results**: lend passes documents on unchanged. It does not mask secrets in them and cannot hide single fields.
- **Views**: a view reads other collections on the server. Allowing a view allows what it shows.

Proposals cover HTTP only. An agent that needs another collection must ask the operator to change the rules.

## Private certificate authorities

The `upstreams` list of the rule file names servers whose certificate the system does not trust:

```yaml
upstreams:
  - host: 192.0.2.10:6443
    ca: |
      -----BEGIN CERTIFICATE-----
      ...
      -----END CERTIFICATE-----
```

The listed certificates replace the system roots for that host and port, and affect no other host. The rule file holds the certificates themselves, so a later change to a file on disk cannot change what the proxy trusts. Verification cannot be turned off.

## Denial reasons

A refused request gets a JSON body and the reason in the `X-Vanguard-Lend` header. The header separates it from an answer of the upstream. For `no_matching_rule` the body also has a `hint` that names the `request` command.

| Reason | Status | Cause |
|---|---|---|
| `session_required` | 407 | no valid session token |
| `malformed_request` | 400 | unusable proxy request |
| `no_matching_rule` | 403 | no allow rule matches |
| `denied_by_rule` | 403 | a deny rule matches |
| `ambiguous_path` | 403 | path has several readings |
| `host_mismatch` | 403 | `Host` differs from the tunnel |
| `method_override` | 403 | a method override header is present |
| `trace_not_allowed` | 403 | `TRACE` or nested `CONNECT` |
| `upgrade_with_secret` | 403 | WebSocket on a rule with a secret |
| `secret_unavailable` | 403 | the secret cannot be read |
| `session_ended` | 403 | session ended while the tunnel was open |
| `audit_unavailable` | 500 | audit log cannot be written |
| `upstream_error` | 502 | upstream cannot be reached |
| `unreadable_encoding` | 502 | compressed response cannot be masked |

A refused MongoDB command gets a MongoDB error with code 13 (`Unauthorized`) and a reason of this table, or one of these:

| Reason | Cause |
|---|---|
| `command_not_supported` | lend does not know the command, or its form |
| `unsafe_query` | the query runs JavaScript, writes or uses an unknown stage |
| `wrong_database` | the command names another database |
| `unknown_cursor` | the cursor does not belong to the session |

`TRACE` returns request headers and would expose the secret. An upgraded connection is a raw stream the proxy cannot mask.

## Vault

- A random 256-bit data key encrypts values with AES-256-GCM. Each ciphertext is bound to its name, so exchanging two rows is detected.
- Argon2id (3 passes, 64 MiB, 4 lanes) derives a key from the operator password. That key encrypts the data key.
- Secrets, the rule file and the CA private key are encrypted. Secret names, update times and audit rows are not.
- The password needs at least 12 characters. A secret needs 8 to 8192 bytes without control characters.
- A secret that an active rule uses cannot be deleted, and rules that name an unknown secret cannot be applied.

The CA certificate lasts one year. The server replaces it at start when fewer than 30 days remain. Certificates for hosts last 24 hours.

Audit rows hold time, session id, agent, method, scheme, host, path, decision, reason, rule, secret name and status. Paths are cut at 2048 bytes. For a MongoDB command the method is the command, the scheme is `mongodb`, the host is the database's name in the rule file and the path holds the collections; the status is 1 if the server accepted the command. Rows older than 90 days are removed when the server starts.

## API

Errors have the form `{"error": "..."}`. Operator routes use HTTP Basic authentication with the operator password, where the user name is ignored, or a login token as `Authorization: Bearer`.

| Route | Access |
|---|---|
| `GET /v1/health` | open |
| `GET /v1/ca` | open |
| `GET /`, `GET /ui/...` | open; the static web page |
| `POST /v1/login` | operator password only |
| `DELETE /v1/login` | login token |
| `DELETE /v1/session` | session token |
| `GET /v1/secrets` | operator |
| `PUT /v1/secrets/{name}` | operator |
| `DELETE /v1/secrets/{name}` | operator |
| `GET /v1/rules` | operator |
| `PUT /v1/rules` | operator |
| `POST /v1/rules/test` | operator |
| `GET /v1/rules/items` | operator |
| `POST /v1/rules/items` | operator |
| `PUT /v1/rules/items/{name}` | operator |
| `DELETE /v1/rules/items/{name}` | operator |
| `GET /v1/sessions` | operator |
| `POST /v1/sessions` | open, except to web pages |
| `DELETE /v1/sessions/{id}` | operator |
| `POST /v1/proposals` | session token |
| `GET /v1/proposals/{id}` | token of the session that asked |
| `GET /v1/proposals` | operator |
| `POST /v1/proposals/{id}/allow` | operator |
| `POST /v1/proposals/{id}/deny` | operator |
| `GET /v1/audit` | operator |
| `POST /v1/shutdown` | operator |

Any local process can start a session while the server runs. The session gives it the requests that the rules allow for the agent it names, and never a secret value. The route refuses a request with an `Origin` header, which browsers add to a cross-site `POST`.

Every route rejects a request whose `Host` header is not loopback, which stops web pages that use DNS rebinding.

## Exit codes

- `run` returns the exit code of the command, or 1 when it cannot start it.
- `rule test` returns 0 for allow and 2 for deny.
- `request` returns 0 when the access is allowed, 2 when it is denied and 3 when the operator has not decided yet.
- Every other command returns 0 on success and 1 on failure.
