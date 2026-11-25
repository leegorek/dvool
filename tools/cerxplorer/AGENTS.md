# cerxplorer — X.509 certificate chain explorer

User-facing description: `README.md`. Backlog: `TODO.md`. Demo data: `demo/cerxplorer/`.

## Current State
- one input box; format autodetected (`ParseChain`): PEM, base64 (incl. base64-wrapped PEM, e.g. k8s `tls.crt`), DER, PKCS#7 (`.p7b`, DER or PEM)
- "Detected" badge shows outer format and contents (`DetectFormat`), e.g. `binary file → PKCS#7 bundle`
- files can be opened or dropped (text as-is, binary base64-encoded in the browser, sent with `binary: true`)
- chain summary table: type, CN, key, not after, status (valid / expiring <30 days / expired), chain link check against the next cert; type = root CA / intermediate CA / end-entity, or end-entity (self-signed) for a self-signed non-CA cert (self-signed = signature verifies with its own key, CA or not)
- per-cert detail card: all fields (`describe.go`) + PEM toggle with Copy button
- icons (from `web/icons.js`) on buttons, the Detected badge, status badges (ok / clock / warn / error), chain links (link / broken link), and the Secret and key headings; a drop hint shows while a file is dragged over the box
- Kubernetes Secret input (`secret.go`): YAML / JSON / data-line snippet; decodes `tls.crt`, `ca.crt`, `tls.key`; shows name, namespace, type, ignored entries (e.g. `keystore.p12`); each cert has a `source`
- private key check (`keys.go`): PKCS#8 / PKCS#1 / EC keys in the input matched against cert public keys; encrypted keys reported, not checked
- API: `POST /api/cerxplorer/parse` `{input, format?, binary?}` → `{certs, format, keys, secret, error}`

## Rules
- private keys are only compared in memory: never return, store or log them
- untrusted input: the UI renders certificate data with `textContent` only, never `innerHTML`
- new input type or result → add a sample to `demo/cerxplorer/gen.sh` (output: `demo/cerxplorer/local/`), regenerate, and update `demo/cerxplorer/README.md`
- badge / label text changes → update `README.md` and the demo README
