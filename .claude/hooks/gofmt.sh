#!/bin/sh
# PreToolUse (Bash): blocks what the deny list can miss because it matches
# only the start of a command: any git push (git -c … push, cd x && git push),
# gh pr merge, and git commit while on main. Exit 2 = blocked, stderr goes to Claude.
# Only words where a command starts count (line start, or after ; & | or (),
# so text that merely mentions them, e.g. in a heredoc or a message, passes.
cmd=$(jq -r '.tool_input.command // ""')
at='(^|[;&|(])[[:space:]]*'   # where a command starts
opts='([[:space:]][^;&|]*)?'  # options before the subcommand (-c x=y, -C dir, -R repo)
end='([[:space:];&|)]|$)'     # end of the word

runs() { printf '%s\n' "$cmd" | grep -Eq "${at}$1${opts}[[:space:]]$2${end}"; }

if runs git push; then
  echo "blocked: never push, the user pushes (AGENTS.md, Git)" >&2
  exit 2
fi
if runs gh 'pr[[:space:]]+merge'; then
  echo "blocked: merging into main is the user's, through the GitHub PR" >&2
  exit 2
fi
if runs git commit; then
  branch=$(git -C "$CLAUDE_PROJECT_DIR" branch --show-current 2>/dev/null)
  if [ "$branch" = main ]; then
    echo "blocked: no commits on main; create a feature branch first (AGENTS.md, Feature Workflow)" >&2
    exit 2
  fi
fi
exit 0
