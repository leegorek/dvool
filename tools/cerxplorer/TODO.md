# cerxplorer backlog

Workflow: see "Feature Workflow" in the root `AGENTS.md`.

## Next

## Ideas
- [ ] `.p12` / `.pfx` entries in secrets (currently listed as ignored)

## Done
- [x] self-signed detection: a self-signed leaf (`CA:false`) is "End-entity (self-signed)", no missing issuer
- [x] icons on buttons, badges, chain links and headings; drop hint; Copy PEM button
- [x] Kubernetes Secret input (YAML, JSON or snippet): `tls.crt`, `ca.crt`, `tls.key`, name/namespace
- [x] autodetected input format with "Detected" badge
- [x] open / drop files (text or binary)
- [x] private key ↔ certificate match check
- [x] demo data generator (`demo/cerxplorer/gen.sh`)
