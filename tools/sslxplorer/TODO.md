# sslxplorer backlog

Open work only: what the tool does is in `AGENTS.md` "Current State", the
history in `git log`. Workflow: see "Feature Workflow" in the root `AGENTS.md`.

## Next

## To test manually (in a real browser; layout is pre-checked with `dev/uicheck.sh`)
- an internal endpoint with your private root pasted into **Extra trusted CA**: Trust ok ("an extra CA you gave"), the root added with source `extra CA` if the server does not send it

## Ideas
- STARTTLS (SMTP, IMAP, LDAP, PostgreSQL)
- list the protocol versions and cipher suites the server accepts (one handshake per version / suite)
- several targets at once (tabs, as in cerxplorer)
- "Open in cerxplorer" for the chain
