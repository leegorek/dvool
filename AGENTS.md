# Project: dvool - devops tools (double oo already indicate plural)
- web based tool set for dev ops

## Project Conventions
- prefer simplicity over complexity
- prefer the standard library; use third-party packages only when needed or requested
- add doc comments to all exported identifiers

## Tech Stack
- backend: Go (module `github.com/leegorek/dvool`), standard library only by default
- third-party Go modules (each one asked for): `software.sslmate.com/src/go-pkcs12` (cerxplorer: PKCS#12 in Secrets)
- frontend: plain HTML/CSS/JS, no framework, no build step
- UI embedded in the binary via `embed`; ships as one static binary
- build: Makefile (`run`, `build`, `cross` for linux/darwin amd64/arm64, `check` = Definition of Done checks, also in the release workflow); `CGO_ENABLED=0` and `-trimpath` for all builds, so binaries are static
- CI: `.github/workflows/ci.yml` runs `make check` and `make cross` on pull requests and pushes to `main` (badge in `README.md`)
- release: GoReleaser in GitHub Actions (`.github/workflows/release.yml`, `.goreleaser.yaml`); a pushed tag `v*` tests, builds and publishes a GitHub Release: `.deb` + `.rpm` (linux amd64/arm64, `/usr/bin/dvool`), `tar.gz` for all four targets, `checksums.txt`; output in `dist/` (git-ignored)

## Layout
- each tool has its own backend package and its own sidebar entry in the web UI
- main page lists all available tools with a brief description
- HTTP server runs locally; default address `127.0.0.1:8088` (override with `-addr`)
- server guard (`guard.go`, all routes): Host must be `localhost` or an IP (blocks DNS rebinding); POST etc. must be `application/json` (no cross-site simple posts); tool UIs send JSON
- all data is processed locally; no outbound connections unless a tool needs them (sslxplorer: only to the target and DNS server the user gives)

```
main.go              server, tool registry
internal/cli/        `cli.Parse`: flag parsing that also takes flags after the positional arguments (every tool's `Run`)
internal/help/       builds a tool's brief help from its README (sections, Markdown → text)
tools/<name>/        Go package per tool, exposes Register(mux) and optionally Run (CLI)
tools/<name>/README.md  tool's functional description (user-facing); single source of the built-in help
tools/<name>/AGENTS.md  tool's current state + tool-specific rules
CLAUDE.md files      one line `@AGENTS.md`, so Claude Code loads the AGENTS.md next to it
tools/<name>/TODO.md    tool's feature backlog
TODO.md              dvool-level backlog (shell, server, build, new tools)
web/index.html       home page listing tools; web/nav.js builds the sidebar
web/icons.js         shared icon set (24×24, stroke, currentColor)
web/help.js          Help button + panel on a tool page, from GET /api/<name>/help
web/certview.js/.css certificate rendering shared by tools that show certificates (chain table, cards, badges, el)
web/tabs.js/.css     shared tab bar (`makeTabs`: tabN names, autoName, rename, close; one <template> clone per tab), used by cerxplorer, sslxplorer and secreator
web/favicon.svg      browser tab icon (double o)
web/<name>/          tool's UI (html/js/css)
demo/<name>/         gen.sh + README for demo data; generated files go to demo/<name>/local/ (git-ignored); optional serve.sh runs demo endpoints (dev/uicheck.sh starts it)
dev/cdp.py           headless Chromium driver (DevTools protocol, stdlib only) for uishot and uitest
dev/uishot.py        headless Chromium screenshot of a tool page with given input (layout checks)
dev/uitest.py        runs UI scenarios (JSON steps: click, type, key, expect, screenshot) with real mouse and keys
tools/<name>/uitest/ the tool's UI scenarios (`*.json`), see `dev/uitest.py`
dev/uicheck.sh       builds + starts dvool on :8099, runs uishot desktop/phone × light/dark and the tool's scenarios desktop/phone, stops it (runs outside the sandbox: `excludedCommands`; only as a command of its own, nothing chained)
docs/                README images (`docs/<name>.png`): `dev/uicheck.sh <name>` runs `tools/<name>/uitest/readme.json`, then copy `screenshot/readme-<name>-1280.png` here
.claude/skills/review/   `/review [tool] [deep]`: state review of dvool or one tool → numbered findings for TODO.md
.claude/skills/new-tool/ `/new-tool <name>`: scaffold.py + templates/ for a new tool, then the steps to make it real
.claude/agents/verifier.md  security + bug check (secrets, untrusted input, fuzzing, UI, guard); run by `/review … deep`
.claude/agents/tester.md    checks a tool works as its README says (DoD, demos, README examples, `dev/uicheck.sh`); model sonnet; run after a feature
.claude/settings.json       permissions (git commit asks; push, PR merge and destructive git denied), sandbox, hooks
.claude/hooks/git-guard.sh  blocks any git push, gh pr merge and git commit on main (also forms the deny list misses)
.claude/hooks/gofmt.sh      runs gofmt -w on every .go file Claude edits
API routes           /api/<name>/...
```

## Adding a New Tool
- `/new-tool <name>` (`.claude/skills/new-tool/`): `scaffold.py` makes a working placeholder tool from `templates/` (package with `Register` + `Run` sharing `Process`, embedded `README.md` for `-h` and the Help panel, `AGENTS.md` + one-line `CLAUDE.md`, `TODO.md`, tests, UI page, UI scenario, demo `gen.sh`), registers it in `main.go` and lists it in "Tools" below; `SKILL.md` lists what to fill in
- without Claude Code: run `scaffold.py` the same way (Python 3, from the repository root)
- `README.md` shape: `# name — title` + short intro, then `## Input`, `## Output`, `## Command line`, `## Web UI` (brief, the built-in help), then `## API`, `## Details`, `## Limits`

## Tools
Single source of truth for the tool list is the registry in `main.go`; details live in each `tools/<name>/README.md`.
- cerxplorer - X.509 certificate chain explorer; state and rules in `tools/cerxplorer/AGENTS.md`
- sslxplorer - TLS endpoint explorer (host:port, STARTTLS → protocol, cipher, chain, trust and name checks); state and rules in `tools/sslxplorer/AGENTS.md`
- secreator - Kubernetes Secret creator; state and rules in `tools/secreator/AGENTS.md`

## Current State (dvool shell)
- Go server on `127.0.0.1:8088`, UI embedded, one static binary (`make build` / `make cross`)
- tool registry in `main.go`, served as `GET /api/tools`
- requests from other websites refused (`localOnly` in `guard.go`: Host check, JSON-only POST)
- server timeouts: header 10 s, request 30 s, response 60 s, idle 2 min
- `dvool -version` prints the version (release tag, else Go build info, else `dev`); the first line of `dvool -h` shows it too
- command line: `dvool <slug> [args]` calls the tool's `Run` (optional registry field) and exits, no server; flags may come before or after the target (`cli.Parse`; after `--` all is positional); `dvool` alone starts the web UI
- help: `dvool help` = `dvool -h`; `dvool help <slug>` = `dvool <slug> -h`; a tool's help page is built from its embedded `README.md` by `internal/help` (intro + chosen `## ` sections, rendered as plain text)
- UI help: `main.go` serves `GET /api/<slug>/help` for every tool with a `Readme` (Markdown: intro + Input, Output, Web UI, and a pointer to `dvool help <slug>` if the tool has `Run`); `web/help.js` adds a Help button on the title row and a panel under the page description, loads the text on first open, remembers open/closed in `localStorage`, and renders the Markdown subset (h2/h3, paragraphs, lists, code blocks, inline code and bold) with text nodes only
- home page lists tools as cards (with the tool's icon)
- browser tab icon `web/favicon.svg` (double o, accent green)
- icons in `web/icons.js`: logo (double o), home, per-tool icon via `Tool.Icon`, default `tool`; shared action and status icons (run, clear, folder, drop, copy, download, chevron, detect, ok, warn, error, clock, link, link-off, key, lock, help, external)
- sidebar built by `web/nav.js`: tool links, active highlight, "Running locally" + address; sticky on wide screens, stacks above content on narrow
- shared styles in `web/style.css` (light + dark via `prefers-color-scheme`); army green accent (`--accent` #556b2f light, #a3b86c dark), olive-tinted greys; status colours (ok green, warn amber, error red) stay apart from the accent

## Feature Workflow
- ideas go to a backlog: tool feature → `tools/<name>/TODO.md`; dvool-level → `TODO.md`
- reviews: `/review <tool>` (or `/review` for the shell); add `deep` for the `verifier` agent (security and bugs, in a worktree); findings go to the backlog only when the user says so
- a backlog holds open work only (Next, To test manually, Ideas); no Done list: "Current State" in `AGENTS.md` says what exists, `git log` says what changed
- one backlog item per request; implement, pass Definition of Done, update "Current State" (written as what is, not what changed), then remove the item in the feature's commit
- after a feature: run the `tester` agent on the tool (name the feature); update the tool's "Current State" in its `AGENTS.md`, its `README.md`, and demo data if behaviour changed
- UI changes that need a real browser: add the steps to "To test manually"; remove them once the user confirms
- one branch per feature, off an up-to-date `main`: `feat/<tool>-<short>` (new tool: `feat/<name>`), `fix/…` for bugs, `docs/…` for docs only
- work on a feature stays on its branch until it is the way the user wants it; follow-up changes are new commits on the branch (a few per feature are fine; no amending or squashing needed, just not too many)
- merge into `main` through a GitHub PR once Definition of Done passes and the user is happy with it (no linear history required); then the next feature, the same way; delete the branch after the merge

## Help and README
- a tool is described in one place: its `README.md`; never write help text in Go or JS
- the intro and the sections Input, Output, Command line, Web UI are shown as built-in help, so keep them brief; long explanations go under Details
- the page keeps at most a one-line hint next to an input; details belong in the README and show up in the Help panel
- README sections shown as help may only use what `web/help.js` and `help.Text` render: `###` headings, paragraphs, `- ` lists, code blocks, inline code, bold (no tables, no nested lists)
- flags in `-h` come from the flag definitions; the README's "Command line" section must mention each flag (tested)

## Definition of Done
- `make check` passes: `gofmt -l .` reports nothing, `go vet`, `go build` and `go test -count=1` pass (parsing code should have tests)
- docs, "Current State" and demo data updated if behaviour changed
- UI changes: check with `dev/uicheck.sh NAME [--input FILE]` (runs `dev/uishot.py` desktop and `--width 390`, light and `--dark`, and the scenarios in `tools/NAME/uitest/`; no sideways scroll, no JS errors, no failed scenario: exit status 1); a new scriptable UI behaviour gets a scenario; screenshots go to `screenshot/` (git-ignored); the user still checks in a real browser

## Working Notes (keep context small)
- UI checks: read `dev/uicheck.sh`'s exit status and PASS / FAIL lines first; open a screenshot only to judge the look, one or two per change, default viewport (`--full` only when the whole page matters)
- demos: print all `-check` exit codes on one line, not each file's output
- tests and builds: show the summary lines (`tail`); full output only on failure
- code: find the spot with `grep -n`, then read only that section

## Release
- `git tag v0.1.0 && git push origin v0.1.0` (semver; the tag is the version)
- the version reaches the binary via `-X main.version`; `dvool -version` and `dvool -h` show it; without it the Go build info (pseudo-version) or `dev`
- package maintainer: `Lukasz A <leegorek@gmail.com>` (public in every package)

## Git
- never commit unless asked (each commit also asks for approval); never push (the user pushes; blocked by `git-guard.sh`)
- `main` holds finished work only and stays releasable; no feature commits directly on `main` (blocked by `git-guard.sh`)
- merging is the user's, through the GitHub PR
- release tags go on `main`
- remote: `origin` = `github.com/leegorek/dvool`

## Communication Style
- keep responses as short as possible
- prefer simplicity over complexity
- use plain language and clear structure
