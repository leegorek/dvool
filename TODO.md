# dvool backlog

dvool-level work: shell, sidebar, server, build, new tools.
Tool features go in `tools/<name>/TODO.md`. Open work only: the current state is in
`AGENTS.md`, the history in `git log`. Workflow: see "Feature Workflow" in `AGENTS.md`.

## Next
- [ ] `tester` agent (`.claude/agents/tester.md`): checks a feature works as its README says, next to `verifier` (security/bugs); tools Read, Grep, Glob, Bash, Write only to `screenshot/` and scratch, no Edit; runs Definition of Done, `demo/<name>/gen.sh`, CLI on demo files (`-check`, `-json`), UI only via `dev/uicheck.sh` + `dev/uitest.py` scenarios; compares README Input / Output / Web UI with what it sees; reports numbered pass/fail with screenshot paths; model sonnet; called after every feature and from `/review <tool>`

## Ideas
- [ ] `/new-tool` project skill to scaffold a tool (once there are ~3 tools)
