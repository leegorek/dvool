# cerxplorer backlog

Workflow: see "Feature Workflow" in the root `AGENTS.md`.

## Next

## Ideas

## Done
- [x] Java `.jks` keystores (in Secrets and on their own); JCEKS reported as unsupported
- [x] a `.p12` / `.pfx` file on its own (open / drop / paste base64 / CLI)
- [x] `.p12` / `.pfx` entries in Secrets (keystore, truststore; one password: UI box, `CERXPLORER_PASSWORD`); each source its own chain
- [x] removed empty `demo/cerxplorer/.claude/`
- [x] stale doc comment on `nameString` fixed
- [x] direct tests for parsing: `parse_test.go`, `pkcs7_test.go`, `secret_test.go`, `keys_test.go`, `describe_test.go` (`chainLink`, validity)
- [x] size limit: 4 MiB per input in UI, API and CLI; clear "larger than 4 MiB" error instead of "unexpected EOF"
- [x] chain link names the reason when the next cert signed it but is not a CA / lacks cert signing key usage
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
