# sslxplorer backlog

Open work only: what the tool does is in `AGENTS.md` "Current State", the
history in `git log`. Workflow: see "Feature Workflow" in the root `AGENTS.md`.

## Next

## To test manually (in a real browser; layout is pre-checked with `dev/uicheck.sh`)
- an internal endpoint with your private root pasted into **Extra trusted CA**: Trust ok ("an extra CA you gave"), the root added with source `extra CA` if the server does not send it


## Ideas
- list the cipher suites the server accepts: only as far as Go can offer them (no DHE, export, NULL; TLS 1.3 suites not separable); low value for audits
- several targets at once (tabs, as in cerxplorer)
- "Open in cerxplorer" for the chain
