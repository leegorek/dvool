# cerxplorer backlog

Workflow: see "Feature Workflow" in the root `AGENTS.md`.

## Next

## To test manually (in a real browser; layout is pre-checked with `dev/uishot.py`)
Run `make run` (or `dvool`), open `/cerxplorer/`, regenerate demo data first (`sh demo/cerxplorer/gen.sh`).
- [x] open `22-keystore.p12`: password box appears and gets focus, PKCS#12 section shows yellow "Password needed", no certificates yet
- [x] type `demo` + Enter: section turns green "keystore: 1 private key, 2 certificates", chain table + key check (Source column) appear
- [x] wrong password + Enter: red "Wrong password", no certificates
- [x] open `24-keystore.jks` without password: certificates show at once, store yellow; `changeit` + Enter: key check appears
- [x] paste `21-k8s-secret-java-stores.yaml`: Secret section + PKCS#12 section (2 stores); with `demo`: certs #1–#3, #2 "Signed by #3", Source column shows `keystore.p12` / `truststore.p12`
- [x] paste `13-k8s-secret.yaml` with `demo`: 6 certs, 2 keys (Sources `tls.key`, `keystore.p12`), `server.der` under Ignored
- [x] page load and `01-valid-chain.pem`: no password box; a keystore shows it; Clear hides it; after a keystore with a password typed, paste `01-valid-chain.pem` + Decode: box hides; keystore again: box is back and empty (fixed: `.password-row` display beat `[hidden]`, now `[hidden]` wins in `web/style.css`)
- [x] file over 4 MiB: "too large" message, nothing sent
- [x] small screen (about phone width, or F12 → phone icon): certificate cards, Secret and PKCS#12 sections show each label above its value, text wraps by words (fixed: was one letter per line); password row wraps; no sideways scrolling except inside the summary table
- [x] dark mode: switch the OS (or browser) to the dark theme and reload: the password field has a dark background and its text and dots are readable
- [x] chain link colours: `03-incomplete-chain.pem` → yellow "Issuer is not present…" (was red); `02-wrong-order.pem` → red links; `01-valid-chain.pem` → all green; summary table and card (dark mode)
- [x] chain link colours in light mode: the yellow `link-warn` text is readable

- [x] Secret consistency in the UI: paste `13-k8s-secret.yaml`, password `demo`: Secret section has two green rows (`keystore.p12 ↔ tls.crt + tls.key`, `truststore.p12 ↔ ca.crt`); paste `27-k8s-secret-stale-stores.yaml`, password `demo`: both rows red with the reason; long text wraps, also at phone width
- [x] red badges: `27-k8s-secret-stale-stores.yaml` with `demo`: "Expired" in the chain table sits on the row's line like "Valid"; both Secret check rows have the badge next to the name, in the normal (not mono) font; the long reason wraps inside the badge; a bad input (e.g. `garbage`) still shows the red error box under the input
- [x] stores heading: `24-keystore.jks` → section "Keystores (1)"; `13-k8s-secret.yaml` → "Keystores (2)"
- [x] phone width: `27-k8s-secret-stale-stores.yaml` with `demo` at phone width: the "Detected" pill wraps, no sideways scroll; password label mentions .jks
- [x] Chain table: `27-k8s-secret-stale-stores.yaml` with `demo` on a laptop-size window: the whole table, Chain column included, fits without sideways scrolling; hover a "Not after" date shows the time; Keystores section has space below it

## Ideas

## Done
- [x] docs: API needs `Content-Type: application/json` (415) and a localhost / IP host (403), with a curl example; `-check` flag text names keystores and Secret checks; password paragraph wrapped; yellow legend lists Secret check warnings
- [x] dev/uishot.py reports JavaScript errors (uncaught exceptions, console.error, failed loads) and exits 1; all 27 demos clean
- [x] UI: input hint names keystores (.p12 / .jks), not only "a .p12 file"
- [x] UI: space below the Keystores section
- [x] UI: Chain table fits a 1280px screen: "Not after" is the date only (full time on hover and in the card), text columns wrap above phone width; phones keep one line per row and scroll the table
- [x] UI phone width: the "Detected" pill (a Secret lists all its entries) did not wrap and widened the page to 521px at 390px; it wraps now
- [x] UI password label: "Password for keystores (.p12 / .pfx / .jks)" (said only .p12 / .pfx)
- [x] consistency: keystore compared with the first non-CA certificate of `tls.crt`, so a misordered `tls.crt` gives only the chain-order error
- [x] UI: stores section heading "Keystores (n)" (was "PKCS#12", also for `.jks`)
- [x] UI: red badges (Expired, failed Secret checks) dropped a line and turned monospace: the error box's `.error` rule also hit `badge error`; renamed to `.error-box`; long badge text wraps in detail tables
- [x] crash fix: a `.jks` key entry without certificates is refused ("private key entry … has no certificate"); empty chains are skipped in `DescribeChains` and `checkKeystore`
- [x] Secret consistency check: keystore ↔ `tls.crt` + `tls.key`, truststore ↔ `ca.crt`; mismatch red and a `-check` problem
- [x] docs: `stores` in the API response; `result.go` comments mention JKS
- [x] UI chain link colour from `linkStatus`: issuer missing at the end of a chain is yellow, as in the CLI
- [x] PKCS#12 iteration cap (1 000 000, MAC + PBE / PBKDF2 params in the readable parts) so a crafted file cannot hang the tool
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
