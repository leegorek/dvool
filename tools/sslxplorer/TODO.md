# sslxplorer backlog

Open work only: what the tool does is in `AGENTS.md` "Current State", the
history in `git log`. Workflow: see "Feature Workflow" in the root `AGENTS.md`.

## Next

## To test manually (in a real browser; layout is pre-checked with `dev/uicheck.sh`)
- connect to a public site (e.g. `example.com`): Trust ok with the root added from the trust store (source `trust store`), ALPN `h2`
- an internal endpoint by IP with a server name in the SNI box
- an internal name through an internal DNS server (DNS server box): "Resolved via" row lists the addresses, Address is one of them

## Ideas
- trust an extra CA (a file or pasted PEM) for private PKI, so internal endpoints can show "Trusted"
- STARTTLS (SMTP, IMAP, LDAP, PostgreSQL)
- list the protocol versions and cipher suites the server accepts (one handshake per version / suite)
- several targets at once (tabs, as in cerxplorer)
- "Open in cerxplorer" for the chain
