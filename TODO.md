# dvool backlog

dvool-level work: shell, sidebar, server, build, new tools.
Tool features go in `tools/<name>/TODO.md`. Open work only: the current state is in
`AGENTS.md`, the history in `git log`. Workflow: see "Feature Workflow" in `AGENTS.md`.

## Next
- [ ] sandbox: after relaunch check that `dev/uicheck.sh …` (bare command) runs outside the sandbox via `excludedCommands` in `.claude/settings.json`; if still sandboxed ("chromium did not start", read-only `~/.cache/go-build`), try removing `"allowUnsandboxedCommands": false`; until then the user runs it with `! dev/uicheck.sh …`
- [ ] `dev/uitest.py`: scenario runner reusing `dev/uishot.py`'s CDP client (stdlib only); JSON steps per tool in `tools/<name>/uitest/*.json`: click, type, key, wait, assert text, screenshot; checks sideways scroll and JS errors; run through `dev/uicheck.sh` (outside the sandbox); first scenarios: cerxplorer tabs (see `tools/cerxplorer/TODO.md` "To test manually")
- [ ] `tester` agent (`.claude/agents/tester.md`): checks a feature works as its README says, next to `verifier` (security/bugs); tools Read, Grep, Glob, Bash, Write only to `screenshot/` and scratch, no Edit; runs Definition of Done, `demo/<name>/gen.sh`, CLI on demo files (`-check`, `-json`), UI only via `dev/uicheck.sh` + `dev/uitest.py` scenarios; compares README Input / Output / Web UI with what it sees; reports numbered pass/fail with screenshot paths; model sonnet; called after every feature and from `/review <tool>`

## Ideas
- [ ] `/new-tool` project skill to scaffold a tool (once there are ~3 tools)
