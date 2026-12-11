# cerxplorer — X.509 certificate chain explorer

User-facing description: `README.md`. Backlog: `TODO.md`. Demo data: `demo/cerxplorer/`.

## Current State

### Input
- one input box; `Parse(Request)` / `ParseBytes(data, password)` (`result.go`) hold the whole flow and return `Result`; the API handler and the CLI both call them
- detected: Kubernetes Secret, keystore file, PEM, base64 (incl. base64-wrapped PEM), DER, PKCS#7 (`.p7b`, DER or PEM)
- PEM blocks read with `nextPEM`: a block `pem.Decode` would skip (bad base64, no END line) is the error "PEM block #n is damaged or cut off"
- PEM blocks: `CERTIFICATE`, `X509 CERTIFICATE`, `TRUSTED CERTIFICATE` (OpenSSL trust settings dropped by `withoutTrust`); negative serials allowed (`//go:debug x509negativeserial=1` in `main.go`; old roots in trust bundles have them)
- `cleanPEM` runs first: unescapes `\n` from JSON output (Vault, `kubectl -o json`, Terraform), puts BEGIN / END markers on their own lines, unindents YAML (`stringData`, ConfigMaps); a `stringData` Secret is therefore read as plain PEM, without Secret info
- files opened or dropped: text as-is, binary base64-encoded and sent with `binary: true`; text = valid UTF-8 without control characters other than tab and line breaks, leading byte order mark dropped (`isText` in Go, `decodeText` in the UI: keep them alike)
- "Detected" label (`DetectFormat`), e.g. `binary file → PKCS#7 bundle`; left out when parsing fails and it would only say `base64`
- unrecognised file or blob → "not a certificate (PEM, DER, PKCS#7) or keystore (PKCS#12, JKS), or the file is damaged" ("the input" for pasted text); "entry #n:" only in lists of several base64 entries
- size limit `maxInput` (4 MiB) in UI (`MAX_FILE`), API and CLI; for `binary` the decoded size counts; request body capped at `maxRequest`; over → `errTooLarge`

### Kubernetes Secrets (`secret.go`, `consistency.go`)
- YAML, JSON or data-line snippet; the `last-applied-configuration` annotation is dropped first (`dropLastApplied`: plain JSON in `-o yaml`; escaped in `-o json`, where the entry patterns do not match it); decodes `tls.crt`, `ca.crt`, `tls.key` and keystore entries (`*.p12`, `*.pfx`, `*.jks`); shows name, namespace, type, ignored file-like entries (e.g. `server.der`); every cert and key has a `source`
- consistency (`checkStore`): keystore ↔ `tls.crt` leaf (first non-CA cert, `tlsLeaf`) + chain (may come from `ca.crt`) + `tls.key`; truststore ↔ `ca.crt` (missing = error, extra = warn); results in `SecretInfo.Checks`; CLI `Check …` lines, UI rows in the Secret section

### Keystores (`pkcs12.go` with `go-pkcs12`, `jks.go`)
- a file on its own (binary or one base64 blob; `storeKind`; store name `PKCS#12` / `JKS`, no `source`) or Secret entries; both go through `collected.addStore` → `openStoreUntil`
- one password for all (`Request.Password`; CLI env `CERXPLORER_PASSWORD`; UI password box only while `stores` is non-empty, cleared when it hides); PKCS#12 tries it as given, then empty
- PKCS#12 read as keystore (`DecodeChain`), truststore (`DecodeTrustStore`) or any bags (`ToPEM`); certificates only without Java's trust marker in one bag list (openssl `-nokeys` without `-jdktrust`) fit none of them: `errNoTrustMarker` says so
- JKS: own stdlib reader (SHA-1 digest, Sun KeyProtector); certs readable without password, keys and integrity need it; a wrong password still lists the certs, store red; a key entry without certificates is refused; JCEKS rejected
- `Result.Stores`: name, status (ok / warn = password needed / error = wrong password or unreadable), result, `password` ("needed" / "wrong" when the password kept it or its keys closed; used by secreator); not a keystore at all → "not a PKCS#12 or JKS file, or it is damaged"

### Work limits
- `checkIterations` refuses a PKCS#12 whose readable parts ask for more than `maxPBEIterations` (1 000 000), MAC and PBE / PBKDF2 / PBES2 / PBMAC1 params
- settings inside encrypted data: `decodeWithin` gives the keystores of one input `storeBudget` (5 s, `collected.deadline`) and runs one PKCS#12 decoding at a time (`decodeSlot`); an overrun keeps running until done, so it costs at most one core; a keystore that never got the slot before the deadline is warn "another keystore is still being decoded" (`errBusy`), not blamed
- at most `maxSecretStores` (16) keystores per Secret; at most `maxIssuerCandidates` (8) signature checks per cert and `maxCrossChecks` (64) per input when linking across chains (then `issuerNotSearched`); `isSelfSigned` runs once per cert (`self` in `describeChain`), and a broken link costs one signature check

### Chains and checks (`describe.go`, `keys.go`)
- each source is its own chain (tls.crt + ca.crt, each keystore, each truststore cert); a chain's last cert links to a signer in another chain (names compared first, as Go's Verify does)
- link to the next cert: ok when it signs; broken with the reason (not a CA, no cert signing key usage, name mismatch, bad signature); roots one after another are a bundle, each ok, and the cert before them may be signed by any of them (e.g. `ca.crt` with new + old root)
- `CertInfo.LinkStatus`: ok / warn (last of its chain with issuer missing; same certificate twice in a row, "listed twice", e.g. Vault's `issuing_ca` + `ca_chain`) / error
- type: root CA / intermediate CA / end-entity / end-entity (self-signed); self-signed = verifies with its own key, CA or not
- validity: valid / expiring (< 30 days, warn) / expired or not yet valid (error)
- private keys (PKCS#8 / PKCS#1 / EC) matched against cert public keys; encrypted keys reported, not checked
- `Result.Problems()` (used by `-check`): cert status error, link error, key mismatch, keystore error, Secret check error

### UI (`web/cerxplorer/`)
- the chain table, certificate cards, badges and `el` come from the shared `web/certview.js` / `web/certview.css` (also used by sslxplorer); the rest is in `app.js` / `style.css`
- tabs (shared `web/tabs.js` `makeTabs` / `web/tabs.css`, also used by sslxplorer): each tab is a clone of `#tab-template` (input, password, Detected pill, error box, results) with its own state object (`seq`, `binaryText`); a reply lands only in the tab that sent it; inactive panels are `hidden`
- tab names: `tabN` (counter, never reused); a decode with certificates renames to the first cert's `commonName`, `" (2)"`, `" (3)"` … if another tab has that name; double-click or F2 renames by hand and pins the name (`manual`); empty name → back to `tabN`; Clear resets an automatic name to `tabN`; `setName` scrolls the active tab fully into view (a longer name can push it past the bar's edge)
- handoff from sslxplorer (`takeHandoff`, on load): a URL fragment `#name=…&pem=…` goes into the first tab (input filled, named after `name`, at most 100 characters, kept as a manual name) and is decoded; the fragment is cleared (`history.replaceState`), so a reload starts empty; nothing is stored
- tabs: **+** adds one, × or Delete closes (not the last one); in memory only, never `localStorage` (inputs may hold keys and passwords)
- sections, top to bottom: Kubernetes Secret (with check rows), Keystores (n), Private key check, Save as PEM (buttons per file and Save all…; tls.key and Save all behind an inline box, `.save-confirm`), Chain table (UI shows the date only, full time on hover), one card per cert with all fields and a PEM toggle with Copy
- icons from `web/icons.js` on buttons, the Detected pill, badges (ok / clock / warn / error), chain links and headings; drop hint while a file is dragged over the box
- decode in progress: after 300 ms "Decoding…" and old results dimmed (`.results.stale`); requests numbered per tab (`seq`), only the latest reply shown, Clear drops a pending one
- errors: `result.error` in the error box; non-JSON reply → "Server answered HTTP <code>: <text>"; no reply → "Could not reach the local dvool process"; a file over 4 MiB is refused before sending and clears the old results
- layout: summary tables wrap text above 600 px and scroll in their frame on phones; detail tables stack label over value on phones; badges and the Detected pill wrap

### CLI and API
- `dvool cerxplorer [-v] [-json] [-check] [-out dir [-key]] [file]` (`cli.go`, `Run`; flags also after the file, `cli.Parse`): file or piped stdin; no file and stdin a terminal → usage, exit 2 (`-` still reads it); text = Detected line, Secret and store lines, summary table, key checks; `-json` = the API's JSON; exit 1 on parse error or `-check` problems, 2 on usage / read error
- API: `POST /api/cerxplorer/parse` `{input, format?, binary?, password?}` → `{certs, format, keys, stores, secret, save, error}`; `POST /api/cerxplorer/export` same body + `key?` → `Files` `{tls.crt, ca.crt, tls.key, error}`; `POST /api/cerxplorer/save` + `key?`, `dir` → `Saved` `{dir, files, error}` (`readRequest` checks all bodies)

### Save as PEM (`export.go`)
- `Result.mat` (unexported, never in JSON) keeps the certificates and the readable private keys (input PEM, a Secret's `tls.key`, keystore keys); `Result.Save` (`SaveInfo`) has counts only and whether a key matches the leaf
- `material.split`: leaf = the non-root end-entity cert a key matches, else the first with subject ≠ issuer, else the first self-signed one; tls.crt = leaf + issuers found by name and signature (up to, not including, a root); ca.crt = every root (subject = issuer and CA or version 1; by name, no signature check), once, input order; key = the one matching the leaf; written as PKCS#8 `PRIVATE KEY`
- no certificates to save because of a keystore → the reason (`storeReason`: did not open / needs its password)
- `Export(req, withKey)` = `Parse(req).Files(withKey)`; the UI keeps the request of the last decode (`tab.lastRequest`, dropped by `render` whenever there are no certificates: Clear, an error, a refused file) and sends it to `/export` on a click (no key in browser memory until then); a Blob download per file
- CLI: `-out DIR` (+ `-key`) → `saveFiles`: DIR created if missing (0700); no file is overwritten
- UI "Save all…": folder field (default `~/.secrets`, warning when tls.key is included) → `POST /api/cerxplorer/save` `{…, key?, dir}` → `Save` (`expandDir`: `~` = home, relative refused) → `saveFiles`; the server writes files only on this request
- save buttons are `primary` (Decode's colour); Cancel stays `ghost` (any exists → nothing written), certs 0644, key 0600

## Rules
- private keys: compared in memory, never logged, never in the parse reply, `-json` or any error message; the only way out is an explicit save: `POST /api/cerxplorer/export` or `/save` with `"key": true` (the UI sends it only after its warning is confirmed) or the CLI's `-key` (with `-out`, mode 0600, warning on stderr); tests check the parse JSON and `Export` without key
- the keystore password (PKCS#12 and JKS): only passed to `openStore`; never return, store or log it (a test checks the JSON result)
- UI help: Help button on the page (shared `web/help.js`), text from `Readme` via `GET /api/cerxplorer/help`; the input hint on the page is one line, details live in the README
- CLI help: `-h` (or `dvool help cerxplorer`) prints `printHelp`: README intro, usage + flags from the flag set, then README sections Input, Output, Command line; `README.md` is embedded (`Readme` in `cli.go`); usage errors print only the usage line and a hint, exit 2
- CLI `-v` (`PrintDetails`): after the table, one block per cert with a curated set of fields (`detailFields`: subject, issuer, valid from → to, serial hex, SANs, key usage, ext key usage, SHA-256), picked by label from `CertInfo.Fields`; empty ones skipped; everything else only in `-json`
- CLI colour: STATUS, CHAIN and key results are green / yellow / red (same meaning as the UI badges), header bold; only when stdout is a terminal and `NO_COLOR` is unset; never in `-json`; table padding is our own (`printTable`) so colour codes do not break alignment
- `detailFields` picks fields by their label in `describe.go`: renaming a label there means updating it here (the `-v` test catches it)
- behaviour change → update the brief README sections (they are the `-h` text); new flag → add it to `usageLine`, the README "Command line" section and `TestReadmeMentionsFlags`
- new parse behaviour goes into `Parse`, never into the handler or the CLI, so both stay the same
- tests sit next to the code (`<file>_test.go`) and build their own certificates; helpers: `newTestChain` / `validChain` (`cli_test.go`), `selfSigned` / `signedBy` (`describe_test.go`), `p7b` / `p7bWith` (`pkcs7_test.go`), `checkErr` (`parse_test.go`); never depend on `demo/cerxplorer/local/` (git-ignored)
- untrusted input: CLI text output passes certificate data through `clean` (no control or invisible format characters, e.g. bidi overrides, reach the terminal)
- untrusted input: the UI renders certificate data with `textContent` only, never `innerHTML`; every string of the API reply passes `visibleText` (a `JSON.parse` reviver: invisible format characters → "?", like the CLI's `clean`)
- CSS: status classes `ok` / `warn` / `error` are badge colours; never give a shared page element a bare status class name (the error box is `.error-box`; a global `.error` rule once restyled every red badge)
- UI layout: check with `dev/uicheck.sh cerxplorer --input FILE` (desktop + phone, light + dark; also runs the scenarios in `uitest/`) before handing over; a UI behaviour that can be scripted gets a scenario in `uitest/` (steps: `dev/uitest.py`); manual browser steps go to `TODO.md` "To test manually"
- new input type or result → add a sample to `demo/cerxplorer/gen.sh` (output: `demo/cerxplorer/local/`), regenerate, and update `demo/cerxplorer/README.md`
- badge / label text changes → update `README.md` and the demo README
