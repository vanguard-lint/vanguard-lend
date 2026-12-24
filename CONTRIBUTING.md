# Contributing to vanguard-lend

You need Go 1.25 or later, [gitleaks](https://github.com/gitleaks/gitleaks), [golangci-lint](https://golangci-lint.run) 2 and [vanguard](https://github.com/vanguard-lint/vanguard-spec).

1. Enable the hooks once per clone:
   ```sh
   git config core.hooksPath .githooks
   ```
2. List the documents that watch the code you will change:
   ```sh
   vanguard check --path internal/rule --format json
   ```
3. Update the design or the module contract, then the code and its tests.
4. Run the checks:
   ```sh
   go test ./...
   golangci-lint run ./...
   vanguard check
   ```
5. Commit with a message that follows [the commit rule](.vanguard/rules/git-commit-message.md).

A maintainer reviews each changed document, attests it with `vanguard observe <doc-id>` and commits `.vanguard/vanguard.lock`.

Contributions are licensed under the [Apache License 2.0](LICENSE).
