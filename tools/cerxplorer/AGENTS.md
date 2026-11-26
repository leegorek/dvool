# cerxplorer — X.509 certificate chain explorer

User-facing description: `README.md`. Backlog: `TODO.md`. Demo data: `demo/cerxplorer/`.

## Current State
- one input box; format autodetected (`ParseChain`): PEM, base64 (incl. base64-wrapped PEM, e.g. k8s `tls.crt`), DER, PKCS#7 (`.p7b`, DER or PEM)
- "Detected" badge shows outer format and contents (`DetectFormat`), e.g. `binary file → PKCS#7 bundle`
- files can be opened or dropped (text as-is, binary base64-encoded in the browser, sent with `binary: true`)
- chain summary table: type, CN, key, not after (UI: date only, full time on hover and in the card), status (valid / expiring <30 days / expired), chain link check against the next cert (signature verifies but next cert is not a CA / lacks cert signing key usage → broken, with that reason); type = root CA / intermediate CA / end-entity, or end-entity (self-signed) for a self-signed non-CA cert (self-signed = signature verifies with its own key, CA or not)
- UI sections, top to bottom: Kubernetes Secret (with check rows), Keystores (n), Private key check, Chain table, one card per cert; summary tables wrap their text columns above 600 px and scroll inside their frame on phones; detail tables put each label above its value on phones; long badge text wraps in detail tables; the Detected pill wraps
- per-cert detail card: all fields (`describe.go`) + PEM toggle with Copy button
- icons (from `web/icons.js`) on buttons, the Detected badge, status badges (ok / clock / warn / error), chain links (link / broken link), and the Secret and key headings; a drop hint shows while a file is dragged over the box
- Kubernetes Secret input (`secret.go`): YAML / JSON / data-line snippet; decodes `tls.crt`, `ca.crt`, `tls.key` and keystore entries (`*.p12`, `*.pfx`, `*.jks`); shows name, namespace, type, ignored file-like entries (e.g. `server.der`); each cert and key has a `source`
- keystores: PKCS#12 (`pkcs12.go`, `go-pkcs12`) and JKS (`jks.go`, own stdlib reader: SHA-1 digest + Sun KeyProtector; certs readable without password, keys and integrity need it; a key entry without certificates is refused; JCEKS rejected; PKCS#12 refused before decoding when its readable parts ask for more than `maxPBEIterations` (1 000 000) iterations: `checkIterations` reads MAC data and walks the DER for PKCS#12 PBE / PBKDF2 params, incl. PBES2 / PBMAC1); a file on its own (binary, or one base64 blob; `storeKind`; store name `PKCS#12` / `JKS`, no `source`) or Secret entries (`*.p12`, `*.pfx`, `*.jks`); both go through `collected.addStore` (`result.go`); one password for all (`Request.Password`; CLI env `CERXPLORER_PASSWORD`; UI password box shown only while `stores` is non-empty, password cleared when it hides); tried as given, then empty; read as keystore (`DecodeChain`), Java truststore (`DecodeTrustStore`) or any bags (`ToPEM`); `Result.Stores` = name + status (ok / warn = password needed / error = wrong password or unreadable) + result; error → `Problems()`
- Secret consistency (`consistency.go`): each opened store is compared with the PEM entries (`checkStore`): keystore (has key entries) ↔ `tls.crt` leaf (first non-CA cert, `tlsLeaf`) + chain (other certs may come from `ca.crt`) + `tls.key`; truststore ↔ `ca.crt` (missing = error, extra = warn); results in `SecretInfo.Checks` (name, status, result); errors → `Problems()`; CLI `Check …` lines, UI rows in the Secret section
- chains (`DescribeChains`): each source is its own chain (tls.crt + ca.crt, each keystore, each truststore cert); a chain's last cert links to an issuer in another chain if one signs it; `CertInfo.LinkStatus` ok / warn (last of its chain, issuer missing) / error, used by `Problems()`, CLI colours and UI link colours (`link-ok` / `link-warn` / `link-bad`)
- private key check (`keys.go`): PKCS#8 / PKCS#1 / EC keys in the input matched against cert public keys; encrypted keys reported, not checked
- API: `POST /api/cerxplorer/parse` `{input, format?, binary?, password?}` (`Request`) → `{certs, format, keys, stores, secret, error}`
- size limit: `maxInput` (4 MiB) per input, the same in UI (`MAX_FILE`), API and CLI; for `binary` the decoded size counts; request body capped at `maxRequest` (2× for base64 + JSON); over the limit → `errTooLarge`
- `Parse(Request)` / `ParseBytes(data, password)` (`result.go`) hold the whole parse flow and return `Result`; the API handler and the CLI both call them
- CLI (`cli.go`, `Run`): `dvool cerxplorer [-v] [-json] [-check] [file]`; file or piped stdin, no server; no file and stdin is a terminal → usage, exit 2 (`-` still reads it); text = Detected line, Secret line, summary table, key checks; `-json` = same JSON as the API; `-check` exits 1 on `Result.Problems()` (cert status error, broken link, key mismatch, keystore error, Secret check error; a missing issuer of the last cert is fine, so leaf + intermediate passes); exit 1 on parse error, 2 on usage / read error

## Rules
- private keys are only compared in memory: never return, store or log them
- the PKCS#12 password: only passed to `openStore`; never return, store or log it (a test checks the JSON result)
- UI help: Help button on the page (shared `web/help.js`), text from `Readme` via `GET /api/cerxplorer/help`; the input hint on the page is one line, details live in the README
- CLI help: `-h` (or `dvool help cerxplorer`) prints `printHelp`: README intro, usage + flags from the flag set, then README sections Input, Output, Command line; `README.md` is embedded (`Readme` in `cli.go`); usage errors print only the usage line and a hint, exit 2
- CLI `-v` (`printDetails`): after the table, one block per cert with a curated set of fields (`detailFields`: subject, issuer, valid from → to, serial hex, SANs, key usage, ext key usage, SHA-256), picked by label from `CertInfo.Fields`; empty ones skipped; everything else only in `-json`
- CLI colour: STATUS, CHAIN and key results are green / yellow / red (same meaning as the UI badges; yellow chain = last cert's issuer missing), header bold; only when stdout is a terminal and `NO_COLOR` is unset; never in `-json`; table padding is our own (`printTable`) so colour codes do not break alignment
- `detailFields` picks fields by their label in `describe.go`: renaming a label there means updating it here (the `-v` test catches it)
- behaviour change → update the brief README sections (they are the `-h` text); new flag → add it to `usageLine`, the README "Command line" section and `TestReadmeMentionsFlags`
- new parse behaviour goes into `Parse`, never into the handler or the CLI, so both stay the same
- tests sit next to the code (`<file>_test.go`) and build their own certificates; helpers: `newTestChain` / `validChain` (`cli_test.go`), `selfSigned` / `signedBy` (`describe_test.go`), `p7b` / `p7bWith` (`pkcs7_test.go`), `checkErr` (`parse_test.go`); never depend on `demo/cerxplorer/local/` (git-ignored)
- untrusted input: CLI text output passes certificate data through `clean` (no control characters reach the terminal)
- untrusted input: the UI renders certificate data with `textContent` only, never `innerHTML`
- CSS: status classes `ok` / `warn` / `error` are badge colours; never give a shared page element a bare status class name (the error box is `.error-box`; a global `.error` rule once restyled every red badge)
- UI layout: check with `dev/uishot.py` (desktop + `--width 390`, light + `--dark`) before handing over; manual browser steps go to `TODO.md` "To test manually"
- new input type or result → add a sample to `demo/cerxplorer/gen.sh` (output: `demo/cerxplorer/local/`), regenerate, and update `demo/cerxplorer/README.md`
- badge / label text changes → update `README.md` and the demo README
