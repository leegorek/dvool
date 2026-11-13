# Project: dvool - devops tools (double oo already indicate plural)
- web based tool set for dev ops

## Project Conventions
- prefer simplicity over complexity
- prefer the standard library; use third-party packages only when needed or requested
- add doc comments to all exported identifiers

## Tech Stack
- backend: Go (module `dvool`), standard library only by default
- frontend: plain HTML/CSS/JS, no framework, no build step
- UI embedded in the binary via `embed`; ships as one static binary
- build: Makefile (`run`, `build`, `cross` for linux/darwin amd64/arm64)

## Layout
- each tool has its own backend package and its own sidebar entry in the web UI
- main page lists all available tools with a brief description
- HTTP server runs locally; default address `127.0.0.1:8088` (override with `-addr`)
- all data is processed locally; no outbound connections unless a tool needs them

```
main.go              server, tool registry
tools/<name>/        Go package per tool, exposes Register(mux)
tools/<name>/README.md  tool's functional description (user-facing)
tools/<name>/AGENTS.md  tool's current state + tool-specific rules
CLAUDE.md files      one line `@AGENTS.md`, so Claude Code loads the AGENTS.md next to it
tools/<name>/TODO.md    tool's feature backlog
TODO.md              dvool-level backlog (shell, server, build, new tools)
web/index.html       home page listing tools; web/nav.js builds the sidebar
web/icons.js         shared icon set (24×24, stroke, currentColor)
web/favicon.svg      browser tab icon (double o)
web/<name>/          tool's UI (html/js/css)
demo/<name>/         gen.sh + README for demo data; generated files go to demo/<name>/local/ (git-ignored)
API routes           /api/<name>/...
```

## Adding a New Tool
1. create `tools/<name>/` package with `Register(mux)`, `README.md`, `AGENTS.md` (+ one-line `CLAUDE.md` with `@AGENTS.md`), `TODO.md`
2. create `web/<name>/` UI (page includes `/nav.js` and `<aside id="sidebar">`)
3. add the tool to the registry in `main.go` (`Icon`: a name from `web/icons.js`; add one there if needed)
4. add `demo/<name>/gen.sh` (writes to `demo/<name>/local/`) + `README.md` if the tool takes input
5. add one line to "Tools" below

TODO (later): once there are ~3 tools, turn this checklist into a project skill
(`.claude/skills/new-tool/`) that scaffolds a tool in one command.

## Tools
Single source of truth for the tool list is the registry in `main.go`; details live in each `tools/<name>/README.md`.
- cerxplorer - X.509 certificate chain explorer; state and rules in `tools/cerxplorer/AGENTS.md`

## Current State (dvool shell)
- Go server on `127.0.0.1:8088`, UI embedded, one static binary (`make build` / `make cross`)
- tool registry in `main.go`, served as `GET /api/tools`
- home page lists tools as cards (with the tool's icon)
- browser tab icon `web/favicon.svg` (double o)
- icons in `web/icons.js`: logo (double o), home, per-tool icon via `Tool.Icon`, default `tool`; shared action and status icons (run, clear, folder, drop, copy, chevron, detect, ok, warn, error, clock, link, link-off, key, lock)
- sidebar built by `web/nav.js`: tool links, active highlight, "Running locally" + address; sticky on wide screens, stacks above content on narrow
- shared styles in `web/style.css` (light + dark via `prefers-color-scheme`)

## Feature Workflow
- ideas go to a backlog: tool feature → `tools/<name>/TODO.md`; dvool-level → `TODO.md`
- one backlog item per request; implement, pass Definition of Done, then tick it off
- after a feature: update the tool's "Current State" in its `AGENTS.md`, its `README.md`, and demo data if behaviour changed
- one commit per feature, on `main` (branches + PRs once there is a remote)

## Definition of Done
- `gofmt -l .` reports nothing
- `go vet ./...` and `go build ./...` pass
- `go test ./...` passes (parsing code should have tests)
- docs, "Current State" and demo data updated if behaviour changed
- go commands in the sandbox: prefix with `GOCACHE=$TMPDIR/gocache`

## Git
- never commit unless asked

## Communication Style
- keep responses as short as possible
- prefer simplicity over complexity
- use plain language and clear structure
