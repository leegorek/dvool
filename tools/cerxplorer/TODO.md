# cerxplorer backlog

Workflow: see "Feature Workflow" in the root `AGENTS.md`.

## Next
- [ ] chain link message when the next cert is not a CA: say so instead of "Signature does not verify against #N"
- [ ] size limit: a 3 MiB file in the UI exceeds the server's 4 MiB after base64 + JSON ("unexpected EOF"); lower the UI limit and give a clear "too large" error in the handler; align with the CLI limit
- [ ] direct tests for parsing: `parse.go` (base64 lists, URL-safe, base64-wrapped PEM, `DetectFormat`), `pkcs7.go` (valid / broken / empty bag), `secret.go` (YAML / JSON / snippet, managedFields, name/namespace with labels, ignored entries), `keys.go` (encrypted, PKCS#1, EC), `describe.go` (`chainLink` cases)
- [ ] fix stale doc comment on `nameString` (`describe.go`)
- [ ] remove empty `demo/cerxplorer/.claude/`

## Ideas
- [ ] `.p12` / `.pfx` entries in secrets (currently listed as ignored)

## Done
- [x] self-signed detection: a self-signed leaf (`CA:false`) is "End-entity (self-signed)", no missing issuer
- [x] Help panel in the UI (README intro + Input, Output, Web UI); input hint shortened to one line
- [x] CLI: `-v` prints the main fields per certificate (subject, issuer, validity, serial, SANs, key usages, SHA-256); the rest stays in `-json`
- [x] CLI: coloured text output (validity, chain link, key check) on a terminal; off in pipes and with `NO_COLOR`
- [x] command line: `dvool cerxplorer [-json] [-check] [file]`, file or stdin, no server needed
- [x] icons on buttons, badges, chain links and headings; drop hint; Copy PEM button
- [x] Kubernetes Secret input (YAML, JSON or snippet): `tls.crt`, `ca.crt`, `tls.key`, name/namespace
- [x] autodetected input format with "Detected" badge
- [x] open / drop files (text or binary)
- [x] private key ↔ certificate match check
- [x] demo data generator (`demo/cerxplorer/gen.sh`)
