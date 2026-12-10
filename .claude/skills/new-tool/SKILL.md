---
name: new-tool
description: Scaffold a new dvool tool (Go package, CLI, API, web UI, README, AGENTS.md, tests, UI scenario, demo) in one command, register it in main.go and AGENTS.md, then fill in the real logic. Use when asked to add, create or start a new tool in dvool.
argument-hint: "<name> [what it does]"
---

# Add a new dvool tool

Arguments: `$ARGUMENTS`: the tool's slug (lowercase letters and digits, e.g.
`jwtxplorer`), optionally what it should do.

## 1. Agree on the basics

Settle with the user, before writing anything: the slug, a short title
(e.g. "JWT decoder"), a one-sentence description (home page card, page
subtitle, README intro), and an icon (a name in `web/icons.js`, or a new one;
none = the generic `tool` icon). The backlog in `TODO.md` may already
describe the tool: start from it.

## 2. Branch

Off an up-to-date `main`: `git switch main`, then
`git switch -c feat/<name>` (pulling is the user's).

## 3. Scaffold

```
python3 -I .claude/skills/new-tool/scaffold.py <name> "<title>" "<description>" [icon]
```

It creates `tools/<name>/`, `web/<name>/` and `demo/<name>/` from
`templates/`, adds the import and registry entry to `main.go` and a line to
"Tools" in `AGENTS.md`, and refuses to overwrite anything. The result is a
working placeholder tool (counts lines, words and bytes of the input) with
CLI, API, UI, tests and a UI scenario, so that every later step starts
green. Then run `make check`, and `dev/uicheck.sh <name>` as a command of its
own.

## 4. Make it the real tool

Replace every `SCAFFOLD` note (`grep -rn SCAFFOLD tools/<name> web/<name> demo/<name>`):

- `tools/<name>/<name>.go`: `Request`, `Result`, `Process`; parsing in its own
  functions with tests. The handler and `Run` only call `Process`.
- `cli.go`: flags (each one in `usageLine` and the README's Command line,
  `TestReadmeMentionsFlags` checks); the text output; `-check` if the tool
  can find problems (exit 1). Keep `cli.Parse` (flags before or after the
  file or target).
- `README.md`: `# name — title` + short intro, then `## Input`, `## Output`,
  `## Command line`, `## Web UI` (brief; they are the built-in help: only
  `###`, paragraphs, `- ` lists, code blocks, inline code, bold), then
  `## API`, `## Details`, `## Limits` for the long form.
- `web/<name>/`: the form and the result view; server data via `textContent`
  only; shared styles from `/style.css` (and `/certview.js` + `.css` for
  certificates). A new icon goes into `web/icons.js`.
- `uitest/`: scenarios for each scriptable behaviour (see `dev/uitest.py`).
- `demo/<name>/gen.sh` + `README.md`: made-up input that shows good and bad
  cases; drop `demo/<name>/` if the tool takes no input.
- `tools/<name>/AGENTS.md`: "Current State" (what is) and the tool's rules.
- Root `README.md`: a section for the tool (screenshot `docs/<name>.png` from
  `dev/uishot.py` with demo data) and its CLI examples. `TODO.md`: remove
  the tool's idea.
- A third-party module only when the user agrees; add it to "Tech Stack" in
  `AGENTS.md`.

## 5. Done

Definition of Done in `AGENTS.md` (`make check`, `dev/uicheck.sh <name>`),
then the `tester` agent on the tool. Browser steps go to the tool's `TODO.md`
"To test manually". Commit only when the user asks; one commit for the tool.
