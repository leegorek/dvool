# cerxplorer — certificate explorer

Reads X.509 certificate chains, keystores (PKCS#12, JKS) and Kubernetes
Secrets: shows every certificate, checks expiry and how the chain links,
tells you which certificate a private key belongs to, and whether a Secret's
keystores agree with its PEM entries. Everything is parsed locally; nothing
is sent anywhere.

<!-- The intro above and the sections Input, Output, Command line and Web UI
     are also the tool's built-in help (`dvool cerxplorer -h`). Keep them
     brief and in simple Markdown; long explanations go under Details. -->

## Input

The format is detected automatically:

- PEM chain: one or more `CERTIFICATE` (or OpenSSL `TRUSTED CERTIFICATE`)
  blocks, or a `PKCS7` block; also indented, as in YAML (`stringData`,
  ConfigMaps, Helm values), or inside JSON strings with `\n` escapes (Vault,
  `kubectl -o json`, Terraform)
- base64 of a chain, e.g. the `tls.crt` value of a Kubernetes TLS secret
- binary files: DER certificate, PKCS#7 bundle (`.p7b`), keystore or
  truststore (PKCS#12 `.p12` / `.pfx`, Java `.jks`)
- Kubernetes Secret: `kubectl get secret -o yaml` or `-o json`, or just its
  data lines (`tls.crt`, `ca.crt`, `tls.key`, and keystore entries such as
  `keystore.p12`, `truststore.p12` or `keystore.jks`)
- a password for keystores, the same for all of them
- private keys next to the certificates (PKCS#8, PKCS#1 RSA, SEC 1 EC)

## Output

- what was detected, e.g. `base64 → PKCS#7 bundle`
- summary, one row per certificate: type (leaf, intermediate CA, root CA),
  common name, key, expiry and validity
- chain check: whether each certificate is really signed by the next one, so
  a wrong order or a missing intermediate is reported
- private key check: which certificate each key matches, or that it matches
  none
- for keystores (alone or in a Secret): what each holds, or that it needs a
  password
- for a Secret: whether its keystore holds the same certificate and key as
  `tls.crt` / `tls.key`, and its truststore the same CAs as `ca.crt`
- details per certificate: names, SANs, serial, key usage, fingerprints and
  more
- on demand, PEM files named as in a Kubernetes TLS Secret: `tls.crt` (leaf
  and intermediates), `ca.crt` (root CAs) and, after a warning, `tls.key`
  (the leaf's private key, unencrypted)

## Command line

The same tool without the web server: give it a file, or pipe the input in.

### Examples

```sh
dvool cerxplorer chain.pem                            # .pem, .der, .p7b, secret.yaml, ...
kubectl get secret my-tls -o yaml | dvool cerxplorer  # piped input
dvool cerxplorer -v chain.pem                         # + main fields per certificate
dvool cerxplorer -json chain.pem | jq '.certs[0]'     # everything, as JSON
dvool cerxplorer -check chain.pem && echo ok          # for scripts and CI
CERXPLORER_PASSWORD=changeit dvool cerxplorer keystore.p12  # .p12 / .pfx / .jks, alone or in a Secret
CERXPLORER_PASSWORD=changeit dvool cerxplorer -out certs/ -key keystore.p12  # save as PEM
```

The password for keystores (`.p12`, `.pfx`, `.jks`) comes from the
environment variable `CERXPLORER_PASSWORD`, so it stays out of shell history
and process lists. Flags may come before or after the file.

### More about the options

- `-v` prints, per certificate: subject, issuer, validity window, serial,
  SANs, key usage, extended key usage and SHA-256 fingerprint
- `-json` has everything: all fields and the PEM of each certificate, the
  same JSON as the API; use it when `-v` is not enough
- `-check` fails on: an expired or not yet valid certificate, a wrong chain
  order, a bad signature, a key that matches no certificate, a keystore
  that cannot be opened (e.g. wrong password), a Secret whose keystore or
  truststore disagrees with `tls.crt`, `tls.key` or `ca.crt`
- `-check` does not fail on: a certificate that expires soon, or a chain that
  stops before the root (leaf + intermediate, the usual server chain)
- `-out DIR` saves `tls.crt` (the leaf and its intermediates) and `ca.crt`
  (the root CAs) into the folder `DIR` (created if missing); a file with nothing to hold is left
  out; if one of them exists, nothing is saved
- `-key` (with `-out`) also saves `tls.key`, the leaf's private key,
  unencrypted, readable by you only (mode 0600), with a warning

### Colours

On a terminal, validity, chain link and key check are coloured:

- green: fine
- yellow: needs attention (expires within 30 days, chain stops before the
  root, the same certificate listed twice in a row or the chain listed
  again, encrypted key that
  cannot be checked, keystore that needs a password, a Secret's keystore
  without a `tls.crt` intermediate or truststore with an extra CA)
- red: wrong

There is no colour when the output is piped or `NO_COLOR` is set.

### Exit codes

- `0` parsed (and, with `-check`, nothing wrong)
- `1` input could not be parsed, `-check` found problems, or `-out` saved
  nothing (no certificates, no key for `-key`, a file exists)
- `2` usage error, or the file could not be read

## Web UI

- each tab holds one input and its results; **+** opens a new tab, × closes
  one
- a tab is called `tab1`, `tab2`, … until a decode names it after the first
  certificate's CN (`example.com (2)` if another tab has that name);
  double-click a tab to give it your own name, which then stays
- paste into the box and press **Decode**, or use **Open file…**, or drop a
  file onto the box
- a badge next to Decode shows what was detected
- sslxplorer's **Open in cerxplorer** opens a new page with the server's
  chain already decoded, in a tab named after the target
- a keystore (`.p12`, `.pfx`, `.jks`), or a Secret with one, shows a
  password box; type the password and press Enter
- the summary table is on top; below it is one card per certificate with all
  fields and its PEM (with a Copy button)
- status and chain link colours mean the same as on the command line
  (green fine, yellow needs attention, red wrong)
- **Save as PEM** downloads `tls.crt` and `ca.crt`; **tls.key** (when the
  input has the leaf's key, also inside a keystore) asks first, as the key
  is saved unencrypted
- **Save all…** writes all of them into one folder, `~/.secrets` unless you
  change it (created if missing, readable by you only); existing files are
  not overwritten

## API

The web UI is served at `/cerxplorer/` (source: `web/cerxplorer/`).

`POST /api/cerxplorer/parse` with `{"input": "..."}`. The format is
autodetected; an optional `"format": "pem" | "base64"` forces one, and an
optional `"password"` opens keystores (`.p12`, `.pfx`, `.jks`), alone or in
a Secret. The response is `{certs, format, keys, stores, secret, save, error}`,
the same JSON that `dvool cerxplorer -json` prints; `save` says what can be
saved as PEM (`tlsCrt` and `caCrt` counts, `key` true or false), never the
key itself.

`POST /api/cerxplorer/export` takes the same body plus `"key": true` to
include the private key, and answers `{"tls.crt", "ca.crt", "tls.key", error}`
with the PEM text; `tls.key` only when asked for. `POST /api/cerxplorer/save`
takes the same body plus `"dir"` (absolute, or starting with `~`) and writes
the files there, as `-out` does; it answers `{dir, files, error}`.

The request must be sent as `Content-Type: application/json` (other types
get 415), and the server answers only to `localhost` or an IP address, not
to other host names (403), so other websites cannot use it:

```sh
curl -s -H 'Content-Type: application/json' \
  -d "$(jq -Rs '{input: .}' chain.pem)" http://127.0.0.1:8088/api/cerxplorer/parse
```

## Details

### Input formats

A Kubernetes Secret is recognised by its data entries; other input that
contains `-----BEGIN` is read as PEM, and anything else as base64 (a binary
file is base64-encoded first).

In the web UI, files (`.pem`, `.crt`, `.cer`, `.der`, `.p7b`, `.p12`,
`.pfx`, `.jks`) can be opened or dropped. Text files (UTF-8, any language)
go in unchanged; binary ones are base64-encoded by the browser and labelled
"binary file", and the same detection applies. The command line reads any of
them directly.

**PEM chain** — one or more `-----BEGIN CERTIFICATE-----` blocks. `PKCS7`
blocks are expanded into the certificates they carry. Other block types
(private keys, CSRs) in the same paste are ignored rather than rejected, so a
combined cert-and-key dump works unedited. A block that cannot be read
(damaged base64, or cut off before its `END` line) is an error, "PEM block #n
is damaged or cut off", rather than left out.

**Base64-encoded chain** — primarily a whole PEM chain encoded as one line,
which is how a certificate is stored in a Kubernetes TLS secret. Paste the
secret value straight in; no need to decode it yourself:

```sh
kubectl get secret my-tls -o jsonpath='{.data.tls\.crt}'
```

Base64 input may also be, since they arrive from the same places:

- base64 of a PKCS#7 (`.p7b`) bundle
- base64 of a keystore (`.p12`, `.pfx`, `.jks`), e.g. a Secret's
  `keystore.p12` value
- base64 of a DER certificate, or several concatenated
- a comma- or quote-separated list

Padded and unpadded, standard and URL-safe base64 alphabets are all accepted,
and whitespace is ignored, so a wrapped 64-column blob works as well as one
long line.

**Keystore file** — a PKCS#12 (`.p12` / `.pfx`) or Java KeyStore (`.jks`)
keystore or truststore, binary or base64. It is opened with the password and
read the same way as a Secret's keystore entries (see below).

### Kubernetes Secrets

A whole `kubectl get secret -o yaml` or `-o json`, or just a snippet with its
data lines, is detected as a Secret. `tls.crt`, `ca.crt` and `tls.key` are
decoded; the certificates are listed `tls.crt` first, then `ca.crt`, so the
chain check runs leaf → CA, and each one shows which entry it came from.
`tls.key` goes through the private key check. The Secret's name, namespace
and type are shown when present. Other file-like entries (e.g.
`server.der`) are listed as ignored. The
`kubectl.kubernetes.io/last-applied-configuration` annotation is skipped: it
holds the Secret as it was once applied, possibly with entries removed since.
A Secret written with `stringData`
(plain PEM in YAML) is read as PEM: its certificates and key are checked,
but its name and entries are not shown.

`.p12` / `.pfx` entries (PKCS#12, e.g. `keystore.p12` and `truststore.p12`
of a Java app, or cert-manager's keystores) are opened with the password,
which is the same for all of them; a password-less store also opens without
one. Each is read as a keystore (one private key and its certificate
chain), a Java truststore (trusted certificates) or, failing both, any mix
of certificates and keys. Without the password the store is listed as
needing one, which is not a `-check` problem; a wrong password is.

`.jks` entries (Java KeyStore, JKS) hold private keys with their chains and
trusted certificates. The certificates are stored unencrypted, so they show
even without the password; the password checks the file's integrity and
unlocks the private keys (the key password must be the store password).
Without it the store is yellow, like a `.p12` that needs a password; with a
wrong one it is red, but its certificates still show.

When a Secret has both PEM entries and keystores, they are compared, since
some clients use one and some the other (a Java app the keystore, a sidecar
`tls.crt`):

- a keystore (it has a private key) against `tls.crt` and `tls.key`: its
  certificate must be the `tls.crt` leaf (its first non-CA certificate, also
  when `tls.crt` is out of order), its other certificates must come
  from `tls.crt` or `ca.crt`, and its key must be the `tls.key` key. An
  older or different certificate (e.g. `tls.crt` renewed, keystore not) or
  another key is red; missing `tls.crt` intermediates are yellow.
- a truststore against `ca.crt`: every `ca.crt` certificate must be in it
  (red if not); extra CAs are yellow.

Certificates are compared byte for byte. A `.jks` key opened without the
password is not compared.

Each source is checked as its own chain: `tls.crt` + `ca.crt`, each
keystore, and each truststore certificate on its own. When the last
certificate of one chain is signed by a certificate from another (a
keystore's intermediate and the truststore's root), its link points there.
Keys from keystores go through the private key check like `tls.key`. The
password is only used to open the stores; it is never returned, stored or
logged.

### Private key check

If the input also contains private keys (PKCS#8, PKCS#1 RSA or SEC 1 EC, in
PEM or base64-wrapped PEM), each one is compared with the certificates'
public keys and reported as "Matches certificate #N" or "Does not match any
certificate". Encrypted keys are reported but cannot be checked. The key is
only compared in memory; it is never returned, stored or logged.

### What it shows

Per certificate: subject and issuer DNs, serial (hex and decimal), version,
validity window with time remaining, public key type and size, signature
algorithm, all subject alternative names (DNS, IP, email, URI), basic
constraints, key usage and extended key usage, subject and authority key
identifiers, certificate policies, name constraints, OCSP responders, issuing
certificate URLs, CRL distribution points, and SHA-256/SHA-1 fingerprints.

The chain link says why it is broken: the next certificate is not a CA or
may not sign certificates, its name does not match, or the signature does
not verify. Roots one after another (a CA bundle, or a `ca.crt` with the old
and the new root during a CA rotation) are fine, and the certificate before
them may be signed by any of them. The same certificate twice in a row (as
Vault sends its intermediate) is yellow "listed twice", not broken, and so
is the whole chain pasted again (`cat fullchain.pem chain.pem`): "#4 repeats
#1 — chain listed again".

Certificates are classified by what they are (self-signed root, intermediate
CA, end-entity, self-signed end-entity) rather than by their position, so a
misordered chain still describes each certificate honestly. A self-signed
certificate is one whose signature verifies with its own key, whether or not
it is a CA, so a self-signed development certificate is not reported as an
incomplete chain.

Validity is shown as valid, expiring (less than 30 days left), expired or not
yet valid.

## Limits

- A PKCS#12 file that asks for more than 1 000 000 key derivation
  iterations (real files use 2048 to a few hundred thousand) is not opened,
  so a crafted file cannot keep the tool busy for hours. Only the readable
  parts can be checked; for settings inside encrypted data, opening the
  keystores of one input stops after 5 seconds ("Not opened: gave up …"),
  and one keystore is opened at a time. While such a decoding still runs,
  other keystores are not tried (yellow "Not opened: another keystore is
  still being decoded"); try again in a moment.
- A PKCS#12 truststore whose certificates lack Java's trust marker (made by
  `openssl pkcs12 -nokeys` without `-jdktrust`) cannot be read; Java does
  not trust such certificates either. Keystores and truststores from
  keytool, cert-manager or `-jdktrust` are read.
- An issuer missing from its chain is looked for in the other chains with at
  most 64 signature checks per input; after that the chain says "Issuer not
  looked for in the other chains". Real inputs need a handful.
- A Secret's first 16 keystore entries are opened; more are listed as
  not opened.
- JCEKS keystores (`.jceks`) are not read; convert them to PKCS#12 with
  `keytool -importkeystore`. In a `.jks`, every private key must use the
  store password.
- One input (a paste, a file, or stdin) may be at most 4 MiB, in the web UI
  and on the command line; larger input is rejected with a clear error.
- PKCS#7 support extracts the certificate bag only. Signatures and signed
  content in a `.p7b` are not verified — a certificate bundle carries none of
  the context needed to check them.
- A PKCS#7 bundle is a bag rather than an ordered chain, so certificates are
  reported in whatever order the file stores them. The chain-link column will
  say so if that is not issuing order.
- Chain relationships are checked against the input only. The tool does not
  consult the system trust store, so it never claims a chain is *trusted* —
  only that it is internally consistent.
- Go's `crypto/x509` rejects some malformed legacy certificates that OpenSSL
  will still print.
