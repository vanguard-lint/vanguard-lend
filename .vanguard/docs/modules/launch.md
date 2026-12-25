---
id: launch
schema: package-contract
watches:
  paths:
    - "internal/launch/**/*.go"
  review_after: 90d
---

# launch — Agent Processes

Builds the agent environment and runs the agent command.

## Interface

- `Env(parent, proxyURL, caPath, secrets)` returns the agent environment [launch.go:Env].
- `DatabaseEnv(name)` returns the variable that holds the connection string of a database [launch.go:DatabaseEnv].
- `WriteCA(path, pem)` writes the CA certificate and a curl configuration [launch.go:WriteCA].
- `Run(argv, env)` starts the command and returns its exit code [launch.go:Run].
- `StartBackground(argv, env, dir, input, log)` starts a process that outlives its parent [launch.go:StartBackground].

## Invariants

- The operator password is never inherited [launch.go:Env].
- Variables named after a secret hold a placeholder [launch.go:Env, launch.go:Placeholder].
- Existing proxy variables are replaced in any letter case [launch.go:Env].
- On Windows, processes left by the agent end with this process [launch_windows.go:contain].

## Side effects

- `WriteCA` replaces files in the target directory [launch.go:WriteCA].
- On Windows, `CURL_HOME` points to that directory, so a personal `.curlrc` is not read [launch.go:Env].
- `Run` joins a job object on Windows and handles signals until the command ends [launch_windows.go:contain, launch_unix.go:relaySignals].

## Verification

`launch_test.go` checks the environment. `cmd/vanguard-lend/main_test.go` runs a real child process and checks its exit code and the closed session.
