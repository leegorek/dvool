---
name: review
description: Review the current state of dvool or one tool — checks, demos, real-world inputs, UI layout, docs, dependencies — and report numbered findings for TODO.md. Use when asked to "review the current state" of the project or a tool. Add "deep" to also run the verifier agent (security and bugs).
argument-hint: "[tool] [deep]"
---

# Review the current state

Arguments: `$ARGUMENTS`
- a tool name (e.g. `cerxplorer`): review that tool; none: the dvool shell
  (server, guard, sidebar, home page, build, docs)
- `deep`: also run the `verifier` agent (step 8)

Project facts live in `AGENTS.md` (root and `tools/<name>/`): Current State,
Rules, Definition of Done. Read them; do not restate them here. Never fix
anything during a review and never commit: the user picks what goes into
`TODO.md`.

## Steps

1. **Read the state.** The scope's `AGENTS.md` (Current State, Rules) and
   `TODO.md`. Findings already in `TODO.md` are not new findings.
2. **Definition of Done checks.** `gofmt -l .`, `go vet ./...`,
   `go test -count=1 ./...` (prefix go commands as `AGENTS.md` says).
3. **Demo data** (tool scope). Run `demo/<tool>/gen.sh`, then the CLI with
   `-check` on every file in `demo/<tool>/local/` (with the passwords the
   demo README names), printing the exit codes on one line. Compare every exit code and notable output with what
   `demo/<tool>/README.md` says; a mismatch is a finding.
4. **Real-world inputs.** Try what users paste from other tools, not only
   the demos: empty, a plain word, truncated or damaged files, indented
   text (YAML), escaped text (JSON `\n`), CRLF, text around the data,
   duplicates, very large or many items (time it), each input format the
   README lists. Check the message is clear and the exit code right.
5. **UI** (if the scope has one). Run `dev/uicheck.sh NAME --input FILE`
   on a few demo inputs, as a command of its own (nothing chained before
   or after it, or it stays in the sandbox and fails). It builds dvool,
   starts it, runs `dev/uishot.py` desktop and phone, light and dark, and
   stops it. Exit status 1 = sideways scroll or JS errors.
   Screenshots go to `screenshot/`; open only the ones the exit status
   or a change calls for.
6. **Docs agree with the code.** README (brief sections are the built-in
   help), Current State, demo README, root `README.md`: stale wording,
   formats or flags that changed, examples that no longer run (run them).
7. **Dependencies.** `go list -m -u all`: outdated modules, especially
   ones GitHub's Dependabot would flag.
8. **Deep only.** Ask the user first and wait for a yes (it runs long, in
   the background); then start the `verifier` agent with the scope (tool package,
   UI dir, demo dir) and `isolation: "worktree"`, so its temporary fuzz
   tests never touch this tree. Fold its confirmed findings into the
   report; mark the ones it could not prove as such.

## Report

Short, plain language, numbered across groups so the user can say "add 1–3":

- **Worth fixing** — bugs, wrong or confusing results, docs that mislead
- **Small** — wording, minor inconsistencies
- **Ideas** — larger features, not bugs

Each finding: what happens (with the input or command that shows it), why
it matters, and the fix in one line. Say what was checked and found fine
in one or two sentences. If nothing is worth fixing, say so plainly.

End by asking whether to add the findings to the backlog (tool items to
`tools/<name>/TODO.md` Next, dvool-level ones to `TODO.md`, ideas to Ideas)
and which to start with.
