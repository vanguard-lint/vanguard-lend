<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="resources/readme-header-dark.svg">
    <img src="resources/readme-header-light.svg" alt="vanguard-lend — lend agents access, keep the secret" width="480">
  </picture>
</p>

<p align="center">Agents need access to APIs. They do not need the keys.</p>

<p align="center">
  <a href="#quickstart"><strong>QUICKSTART</strong></a>
  ·
  <a href=".vanguard/docs/design/lend.md">DESIGN</a>
  ·
  <a href=".vanguard/docs/design/threat-model.md">THREAT MODEL</a>
  ·
  <a href="examples/rules.yaml"><strong>EXAMPLE RULES</strong></a>
</p>

<br>

vanguard-lend keeps API secrets away from coding agents and decides which requests each agent may send. One program holds an encrypted vault, a rule file and a local proxy. The agent sends normal HTTPS requests without a key. The proxy checks each request against the rules, attaches the real key and forwards it.

```text
agent ── request without a key ──> proxy ── rule allows it ──> attach key ──> API
                                     └──── no rule allows it ──> 403, nothing is sent
```

Use it when an agent on your machine needs a token you would not paste into its prompt.

> [!WARNING]
> This is an early version without an independent security review. An agent that runs under the same operating-system account as the server can attack the server directly. Read [Limits](#limits) before you store a production secret.

## Principles

- **The agent never holds the secret** — it gets a session token that works only at the local proxy.
- **Deny by default** — a request passes only when a rule allows its agent, host, method and path. For MongoDB, a rule names commands and collections.
- **Write-only secrets** — no command or API route returns a stored value.
- **Record before sending** — a request that cannot be written to the audit log is not forwarded.

## Install

Needs Go 1.25 or later:

```sh
go install github.com/vanguard-lint/vanguard-lend/cmd/vanguard-lend@latest
```

`vanguard lend` runs the `vanguard-lend` program from your `PATH`. It needs a [vanguard](https://github.com/vanguard-lint/vanguard-spec) version that supports external commands. If yours answers `unknown command "lend"`, type `vanguard-lend` instead of `vanguard lend`; every command below works the same way.

## Quickstart

**1. Store a secret**

```sh
vanguard lend secret set GITHUB_TOKEN
```

The first command asks for a new operator password, creates the vault and starts the server in the background. Commands that manage secrets, rules, sessions or the audit log ask for that password each time. `run` asks only when it has to start the server. The secret is typed at a hidden prompt, so it stays out of the shell history.

**2. Allow requests**

Save this as `rules.yaml` and replace `my-org` with your GitHub organization:

```yaml
version: 1
rules:
  - name: github-read
    agents: [coder]
    hosts: [api.github.com]
    methods: [GET]
    paths: [/repos/my-org/*]
    effect: allow
    inject: { type: bearer, secret: GITHUB_TOKEN }
```

```sh
vanguard lend rule apply -f rules.yaml
vanguard lend rule test --agent coder DELETE https://api.github.com/repos/my-org/app
```

The test prints `deny   reason=no_matching_rule rule=-` and sends nothing to GitHub.

**3. Run a command as the agent**

```sh
vanguard lend run --agent coder -- curl https://api.github.com/repos/my-org/app
```

curl receives the repository, although it never had the token. Replace the `curl` part with your agent, for example `claude`. The agent also needs a rule for its own model API; [examples/rules.yaml](examples/rules.yaml) has one.

**4. Read the audit log**

```sh
vanguard lend audit
```

The server keeps running until you stop it with `vanguard lend server stop` or the computer shuts down. The next command after that starts it again.

## Web page

```sh
vanguard lend ui
```

This opens a page for services, proposals, credentials, logs, agents and sessions. Log in with the operator password. The page also lists hosts that the proxy refused, so you can allow one without writing the rule by hand.

A change on the page is in force at once and is stored in the vault. It does not touch a `rules.yaml` in your project; download the current file from Settings to update that copy.

## Let an agent ask for access

An agent that was refused can ask you for access:

```sh
vanguard-lend request GET "https://api.example.com/v1/items/*" --secret API_TOKEN --reason "list the open items"
```

The agent names the secret and never sees its value. Tell your agent about this command, for example in `AGENTS.md`; the refusal also names it.

Run `vanguard lend ui` and open **Proposals**. The page shows the exact request and warns you, for example, when the secret would go to a new host. Choose one of these:

- **Allow for 1 or 8 hours.** Only the session that asked gets the access, and it ends with that session.
- **Allow always.** This adds a rule. A later `rule apply` replaces it, so copy the rule to your own file.
- **Deny.** The same session cannot ask for the same request again.

The command waits up to 90 seconds and tells the agent your decision. In a terminal, use `vanguard lend proposal list`, `allow` and `deny`.

A proposal cannot pass a `deny` rule. Write `deny` rules for everything that no agent may ever do.

Open the page yourself. Do not log in through a link that an agent gives you, because it can lead to a copy of the page.

## Defaults for a directory

Save this as `lend.yaml` in your project:

```yaml
agent: coder
command: [claude]
```

Then start the agent from that directory or any directory below it:

```sh
vanguard lend run
```

An optional `env` map adds environment variables for the agent. `run` prints everything it read from the file. Check that line, because an agent that works in the directory can edit the file.

## Rules

A rule matches when every listed field matches. A matching `deny` rule wins over every `allow` rule. Among `allow` rules, the first match in file order applies.

| Field | Value |
|---|---|
| `agents` | names passed to `run --agent`, or `"*"` |
| `hosts` | `api.example.com`, `*.example.com` or `host:8443` |
| `methods` | HTTP methods, or `"*"` |
| `paths` | exact path, or a prefix ending in `*` |
| `effect` | `allow` or `deny` |
| `schemes` | optional; `[https]` (default) or `[http]` |
| `inject` | optional; the secret to attach |

`inject` has three types:

- `bearer` sends `Authorization: Bearer <secret>`.
- `basic` sends `Authorization: Basic` with `username` and the secret.
- `header` sends the header named in `header`, with an optional `prefix` before the secret.

For a server without HTTPS, write `schemes: [http]`. Anyone on the network path can then read the secret, so use this only if the server offers no HTTPS.

A server with a private certificate, such as a Kubernetes API server, needs its certificate authority in the same file. [examples/kubernetes.yaml](examples/kubernetes.yaml) shows read-only access to a cluster.

An `allow` rule without `inject` forwards the request as the agent wrote it. Rules do not see query strings or request bodies, so they cannot separate operations that share one URL, such as GraphQL queries.

## Read MongoDB

lend can give an agent read access to chosen collections of a MongoDB database. The agent uses its normal client and never sees the password. Declare the database in the rule file, then name what may be read:

```yaml
version: 1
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

Store the password, apply the rules and start the agent:

```sh
vanguard lend secret set SHOP_DB_PASSWORD
vanguard lend rule apply -f rules.yaml
vanguard lend run --agent coder -- claude
```

The agent finds a connection string in `VANGUARD_LEND_DB_SHOP`, for example for `mongosh`. It works only during that session.

- `commands` takes `find`, `count`, `distinct`, `aggregate`, `listCollections` and `listIndexes`, or `"*"` for all of them. lend knows no command that writes.
- An `aggregate` that joins other collections needs a rule for each of them. `countDocuments()` in `mongosh` also runs an `aggregate`.
- `tls: true` turns on encryption. Without it, anyone on the network path can read the results, but not the password.
- Use an account that can only read. The rules then have a second barrier behind them.

An agent cannot ask for database access with `request`. Change the rule file instead. [examples/mongodb.yaml](examples/mongodb.yaml) is ready to copy.

## Command reference

| Command | Use it to… |
|---|---|
| `vanguard lend server` | Run the server in this terminal. |
| `vanguard lend server stop` | Stop the server and end all sessions. |
| `vanguard lend status` | Check that the server is running. |
| `vanguard lend ui` | Open the web page. |
| `vanguard lend secret set\|list\|delete` | Manage secrets. |
| `vanguard lend rule apply\|show\|test` | Manage rules. |
| `vanguard lend run [--agent NAME] [-- COMMAND]` | Start an agent behind the proxy. |
| `vanguard-lend request METHOD URL --reason TEXT` | Ask for access, as the agent. |
| `vanguard lend proposal list\|allow\|deny` | Decide on what agents asked for. |
| `vanguard lend session list\|revoke` | See and end agent sessions. |
| `vanguard lend audit` | Show the newest decisions. |

For scripts, set the operator password in `VANGUARD_LEND_PASSWORD`. `run` removes that variable from the agent's environment.

## Limits

- **Same account, no protection from a hostile agent.** Such an agent can read the server's memory or capture your password. Run the server and the operator commands under an account the agent cannot access.
- **Agent names are not a barrier between agents.** While the server runs, any program on your computer can start a session under any agent name in your rules. It can send the requests those rules allow, but it cannot read the secret.
- **The proxy is not a network sandbox.** A program can ignore the proxy settings and connect directly. The rules and the audit log do not cover it. It has no secret from the vault, but it can use any credential it finds on disk, such as `~/.kube/config`. Agents do this without being told to, when the proxy refuses a request.
- **Masking is best effort.** The proxy masks the secret in responses in plain, base64, URL-escaped and JSON-escaped form. An API that returns it in another form exposes it.
- **Some Windows programs do not work through the proxy.** Programs written in Go, such as `gh`, reject the proxy certificate. Windows PowerShell 5.1 ignores the proxy settings.
- **Database results are not masked.** A MongoDB rule allows whole collections and cannot hide one field. Leave out every collection with a field the agent must not see.
- **Local use only.** The server accepts loopback addresses only.
- **No password change yet.** To change it, create a new vault and store the secrets again.

Checked on Windows 11 with curl, git, Node.js 22 and Python 3.12, and with mongosh 2.5 against a MongoDB 7 replica set.

## Learn more

- [Design](.vanguard/docs/design/lend.md) — request flow, storage, API and denial reasons.
- [Threat model](.vanguard/docs/design/threat-model.md) — what is blocked, what is accepted and what is open.
- [Contributing](CONTRIBUTING.md) and [security policy](SECURITY.md).

## License

[Apache 2.0](LICENSE)
