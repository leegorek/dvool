# dvool backlog

dvool-level work: shell, sidebar, server, build, new tools.
Tool features go in `tools/<name>/TODO.md`. Open work only: the current state is in
`AGENTS.md`, the history in `git log`. Workflow: see "Feature Workflow" in `AGENTS.md`.

## Next
- CLI: accept flags after the target too (`dvool sslxplorer host:587 -timeout 2s`); Go's `flag` stops at the first argument today (all tools)

## Ideas
- `secreator`: Kubernetes Secret manifest creator (YAML/JSON), optionally sealed like kubeseal, asking for the sealing key when requested
