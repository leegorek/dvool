# dvool backlog

dvool-level work: shell, sidebar, server, build, new tools.
Tool features go in `tools/<name>/TODO.md`. Workflow: see "Feature Workflow" in `AGENTS.md`.

## Next

## Ideas
- [ ] `/new-tool` project skill to scaffold a tool (once there are ~3 tools)

## Done
- [x] build: `CGO_ENABLED=0` + `-trimpath` in the Makefile (`make build` was dynamically linked against the system C library); `make cross` builds all four platforms again (three were commented out)
- [x] server timeouts: read 30 s, write 60 s, idle 2 min (was only `ReadHeaderTimeout`)
- [x] server guard: Host must be `localhost` or an IP (DNS rebinding), POST must be `application/json` (cross-site simple posts); `guard.go`
- [x] `go test` coverage for cerxplorer parsing (`parse_test.go` and others, ~90%)
- [x] brief help in the web UI: Help button next to the page title, panel from `GET /api/<name>/help` (README intro + Input, Output, Web UI), rendered by `web/help.js`
- [x] built-in help from the tool README: `dvool <tool> -h`, `dvool help [tool]` (`internal/help`, README embedded)
- [x] command line: `dvool <tool> [args]` runs a tool without the server (`Tool.Run` in the registry)
- [x] favicon (double o)
- [x] icon set: double-o logo, home, per-tool icon from the registry (`web/icons.js`)
- [x] multitool refactor: module `dvool`, tool registry, sidebar UI, port 8088
