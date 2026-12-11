# secreator — Kubernetes Secret creator

User-facing description: `README.md`. Backlog: `TODO.md`. Demo data: `demo/secreator/` (`gen.sh`).

## Current State

### Core (`secreator.go`)
- `Process(Request)` holds the whole flow and returns `Result`; the API handler and the CLI both call it
- `build` checks the request into a `secret`: name (RFC 1123 subdomain, ≤ 253), namespace (label, ≤ 63, optional), type `Opaque` (default) or `kubernetes.io/tls`, keys (`[-._a-zA-Z0-9]+`, ≤ 253, not `.` / `..`, unique), values (`binary`: base64 of the bytes), keys and values together ≤ `maxData` (1 MiB, Kubernetes' limit), at most `maxKeys` (1000; each costs an RSA encryption when sealing); empty rows (no key, no value) skipped; TLS: `tls.crt` and `tls.key` required, an empty `ca.crt` row an error ("fill it, or remove the row")
- `Result`: `secret` (YAML), `sealed` (YAML, when sealing), `keys` (sorted), `checks` (`{name, status, result}`), `error`; an error check stops it (`error` = "<check>: <result>", no manifest)

### TLS (`tls.go`)
- `tlsChecks` with cerxplorer: `tls.crt` PEM (`ParsePEMChain`), leaf first; leaf expired / not yet valid or a broken chain link → warn; `tls.key` exactly one private key (`CheckKeys`) matching the leaf, else error; `ca.crt` PEM certificates
- `Split([]Input) SplitResult` (at most `maxPieces` (32) inputs, and parts of one paste, and pieces; `splitBudget` 10 s for the request, checked before each piece, on top of cerxplorer's budget per keystore): files or pastes, each `{Data, Password, Name}` (empty password: the first given; `Name` labels messages, always when given; else "input #n", only when there are several) (PEM in any order, PKCS#12 / JKS, truststore, a Secret); a text without PEM / YAML / JSON is split into base64 blobs (`splitPaste`): a blob ends at an empty line or after a line with `=` padding, shorter than the blob's first line, or over `maxWrap` (100) characters, so blobs on consecutive lines split; the page's `pasteParts` does the same (keep them alike); all PEM pieces (`isPEM`) are joined into one, so tls.crt / tls.key / ca.crt may be separate files; blank inputs skipped but counted (numbers stay the caller's); base64 that decodes to PEM (`pemFromBase64`, a Secret's data field) counts as PEM; each piece `cerxplorer.Parse` → `Files(true)`, or `Files(false)` when no key matches a leaf (a truststore); a store with `StoreInfo.Password` set ("needed" / "wrong") while `Files(true)` fails → its input in `NeedPassword` (all listed; the first as error "password needed" / "wrong password"); when the key comes anyway (a Secret's `tls.key` beside its keystore), locked stores are ignored; a busy decode slot is a plain error; the one piece with the key gives `tls.crt` + `tls.key` (a second is an error); `ca.crt` = the keyless pieces' certificates if any (a truststore wins over a keystore's CA), else the key piece's roots; each block once, none from `tls.crt`; no CA → empty; no key at all → error; `asText`: binary (not UTF-8 or a NUL byte) goes in as base64 (`Binary`)

### Sealing (`seal.go`)
- `newSealer`: controller certificate (PEM, base64 or DER via `cerxplorer.ParseChain`; first cert, RSA only, `minRSABits`–`maxRSABits` 2048–8192), scope `strict` (default) / `namespace-wide` / `cluster-wide`; Check "Sealing certificate" (CN, bits, valid until, scope; expired or not yet valid → warn, still seals)
- no namespace with strict or namespace-wide: `Process` uses `default` (as kubeseal with a fresh kubectl context; kubeconfig is never read) for both manifests, Check "Namespace" warn
- `label`: strict `namespace/name`, namespace-wide `namespace`, cluster-wide none (as the controller)
- `hybridEncrypt` = sealed-secrets' format: 32-byte AES key, RSA-OAEP SHA-256 with the label, 2-byte big-endian length + RSA part + AES-256-GCM (zero nonce) of the value; each value on its own; `crypto/rand`
- tests unseal with the controller side (`hybridDecrypt` in the test) and check another label fails

### YAML (`yaml.go`)
- `secretYAML`: `apiVersion: v1`, `kind: Secret`, metadata (name, namespace), `type`, `data` sorted (base64)
- `sealedYAML`: `bitnami.com/v1alpha1` `SealedSecret`; scope annotation `sealedsecrets.bitnami.com/<scope>: "true"` (not for strict) on the SealedSecret and its template; `spec.encryptedData` sorted; `spec.template` with metadata and `type`
- `scalar`: plain when it starts with a letter, only `[-._/a-zA-Z0-9]` and is not a YAML 1.1 word (`yes`, `true`, `null`, …), else double-quoted

### CLI and API
- `dvool secreator -name … [-namespace] [-from-file [key=]path]… [-from-env-file]… [-from-env key=VAR]… [-cert -key [-ca] | -bundle file…] [-seal cert.pem [-scope]] [-out dir] [-json]` (`cli.go`, `Run`): never values on the command line; files go in as bytes (`binary`), `-` = stdin (once, needs a key); env files: kubectl's format (byte order mark and leading blanks dropped, `#` comments and blank lines skipped, a blank before `=` refused, value as written, `\r` dropped); `-bundle` (repeatable) → `Split` (password of the n-th file from `SECREATOR_PASSWORD_n`, else `SECREATOR_PASSWORD`; a password error names both; no CA found → no `ca.crt`; not with `-cert` / `-key` / `-ca`); `-seal` file through `asText` (DER works); prints the Secret, or the SealedSecret with `-seal`; warnings on stderr; every message passes `cerxplorer.Clean`; `-out` (`saveFiles`): `<name>.yaml` 0600, `sealed-<name>.yaml` 0644, folder 0700, nothing written when a file exists; exit 1 when `Process` fails or `-bundle` files cannot make the Secret (`contentError`), 2 on usage / read errors
- API: `POST /api/secreator/run` `{name, namespace?, type?, data: [{key, value, binary?}], sealCert?, scope?}` → `Result`; `POST /api/secreator/split` `{inputs: [{input, binary?, password?, name?}]}` → `SplitResult` (`cerxplorer.Files` + `needPassword`); bodies capped at `maxRequest` (4 MiB)

### UI (`web/secreator/`)
- form: Name, Namespace, Type; data rows from `#row-template` (key, value textarea, Open file…, ×; at least one row); **+ Add key**; Type TLS puts rows `tls.crt`, `tls.key`, `ca.crt` first (rows already there stay); TLS only: "Fill from files or paste" fold-out (`#bundle`: `#bundle-input`, Open files… (`multiple`; each held as given, binary as base64; listed in `#bundle-files` in place of the box, each with its own password box and × (`setBundleFiles`); the box returns when none is left, Clear or another pick replaces them); a paste goes as one input per base64 part (`pasteParts`, the same rule as `splitPaste`; name `part #n`), each with a password row in `#paste-passwords` (`setPasteBoxes`; rebuilt when the number of parts changes); password boxes are hidden until a reply's `needPassword` names their input (then shown and focused, kept until Clear or another pick); another pick also empties the values of rows `tls.crt`, `tls.key`, `ca.crt` and the status (`clearFilled`); file names sent as `name`; no CA → status says to fill `ca.crt` or remove its row, Fill / Enter → `/api/secreator/split` → values of rows `tls.crt`, `tls.key`, `ca.crt`, "Filled …" in `#bundle-status`); "Seal like kubeseal" fold-out (`#seal`: certificate `#cert` + Open file… (DER as base64), scope `#scope`), sealing when the certificate box is not blank; Create (Ctrl+Enter), Clear (empties all, one empty row)
- a Fill file or sealing certificate over 1 MiB is refused with a message, not read
- files (`loadFile`, at most 1 MiB): text as text; binary, or text with `\r` (a textarea would turn CRLF into LF), as base64 with the row read-only ("binary file NAME, N bytes"); the key defaults to the file name
- results: Checks (badges, `/certview.js`), then SealedSecret and Secret, each with **Save** (Blob download `sealed-<name>.yaml` / `<name>.yaml`) and Copy; runs numbered (`seq`), old results dimmed while one is on its way
- nothing stored: no `localStorage`, nothing sent but the request

## Rules
- the keystore password (`-bundle`, Fill): only passed to cerxplorer; never returned, stored or logged
- values are secrets: never logged, never in an error message (errors name keys and rows, not values); the only outputs that hold them are the Secret manifest (API reply, stdout, `-out` file 0600, UI download)
- new behaviour goes into `Process`, never into the handler or the CLI
- the sealed format must stay what the sealed-secrets controller unseals: change `hybridEncrypt`, `label` or `sealedYAML` only with a test that unseals (`hybridDecrypt`); check against a real controller when in doubt (TODO "To test manually")
- untrusted input: shown with `textContent` only in the UI; CLI messages pass `cerxplorer.Clean`
- UI help: Help button (shared `web/help.js`), text from `Readme` via `GET /api/secreator/help`; CLI `-h` from the README (`printHelp`); new flag → `usageLine`, README "Command line" (`TestReadmeMentionsFlags` checks both); a README help line must not start with `-` unless it names a flag (the test reads such lines as flags)
- UI layout: `dev/uicheck.sh secreator` (scenarios in `uitest/`, need `demo/secreator/gen.sh`); README image: `uitest/readme.json` → `screenshot/readme-secreator-1280.png` → `docs/secreator.png`
