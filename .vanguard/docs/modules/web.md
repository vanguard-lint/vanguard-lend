---
id: web
schema: package-contract
watches:
  paths:
    - "internal/web/**"
  review_after: 90d
---

# web — Operator Page

Serves the static files of the operator's web page. The page reads and changes data only through the API in `internal/server`.

## Interface

- `Register(mux)` adds the page and its files to a mux [web.go:Register].

## Invariants

- The files are part of the program and need no build step or package manager [web.go:assets].
- The page loads files and opens connections only at its own address, and cannot be framed [web.go:policy].
- `app.js` adds API text to the document as text nodes only; the policy blocks scripts from anywhere else [web.go:policy].
- `app.js` keeps the login token in the session storage of one tab, never in a cookie [server.go:Login].
- Colours follow the vanguard-spec website. The Overpass Mono font file is a subset under the SIL Open Font License and is served from the program, never from a font service [web.go:policy].

## Side effects

- None; the handlers only read files that are part of the program [web.go:Register].

## Verification

`internal/server/web_test.go` checks the files, their content types and the policy. The page itself has no automated test; try each page in a browser after a change.
