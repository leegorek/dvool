# cerxplorer — certificate explorer

A dvool tool for reading X.509 certificate chains. Paste a chain in, get
every certificate decoded into a readable table, in the order you supplied it.

Certificates are parsed in-process by Go's standard `crypto/x509`; nothing is
sent anywhere and the tool makes no outbound connections.

- UI: `web/cerxplorer/` (served at `/cerxplorer/`)
- API: `POST`  with `{"input": "..."}` (format autodetected; optional `"format": "pem" | "base64"`)

## Input formats

There is one input box; the format is detected automatically. Input that
contains `-----BEGIN` is read as PEM, anything else as base64. A badge next to
the Decode button shows what was detected and what was inside, e.g.
`base64 → PKCS#7 bundle`. (The API still accepts an explicit
`"format": "pem" | "base64"` to force one.)

Files (`.pem`, `.crt`, `.cer`, `.der`, `.p7b`) can be loaded with
**Open file…** or dropped onto the box. Text files go in unchanged; binary
ones (which can't be pasted) are base64-encoded by the browser and labelled
"binary file", and the same detection applies.

**PEM chain** — one or more `-----BEGIN CERTIFICATE-----` blocks. `PKCS7`
blocks are expanded into the certificates they carry. Other block types
(private keys, CSRs) in the same paste are ignored rather than rejected, so a
combined cert-and-key dump works unedited.

**Base64-encoded chain** — primarily a whole PEM chain encoded as one line,
which is how a certificate is stored in a Kubernetes TLS secret. Paste the
secret value straight in; no need to decode it yourself:

```sh
kubectl get secret my-tls -o jsonpath='{.data.tls\.crt}'
```

Base64 input may also be, since they arrive from the same places:

- base64 of a PKCS#7 (`.p7b`) bundle
- base64 of a DER certificate, or several concatenated
- a comma- or quote-separated list

Padded and unpadded, standard and URL-safe base64 alphabets are all accepted,
and whitespace is ignored, so a wrapped 64-column blob works as well as one
long line.

## Kubernetes Secrets

A whole `kubectl get secret -o yaml` or `-o json`, or just a snippet with its
data lines, is detected as a Secret. `tls.crt`, `ca.crt` and `tls.key` are
decoded; the certificates are listed `tls.crt` first, then `ca.crt`, so the
chain check runs leaf → CA, and each one shows which entry it came from.
`tls.key` goes through the private key check. The Secret's name, namespace
and type are shown when present. Other file-like entries (e.g.
`keystore.p12`) are listed as ignored.

## Private key check

If the input also contains private keys (PKCS#8, PKCS#1 RSA or SEC 1 EC, in
PEM or base64-wrapped PEM), each one is compared with the certificates'
public keys and reported as "Matches certificate #N" or "Does not match any
certificate". Encrypted keys are reported but cannot be checked. The key is
only compared in memory; it is never returned, stored or logged.

## What it shows

Per certificate: subject and issuer DNs, serial (hex and decimal), version,
validity window with time remaining, public key type and size, signature
algorithm, all subject alternative names (DNS, IP, email, URI), basic
constraints, key usage and extended key usage, subject and authority key
identifiers, certificate policies, name constraints, OCSP responders, issuing
certificate URLs, CRL distribution points, and SHA-256/SHA-1 fingerprints. The
raw PEM of each certificate is available under a disclosure toggle, with a
Copy button.

Above the details is a summary table with one row per certificate, and each
certificate reports whether it is genuinely signed by the next one in the
input — so a chain pasted in the wrong order, or missing an intermediate, says
so explicitly rather than looking fine.

Certificates are classified by what they are (self-signed root, intermediate
CA, end-entity, self-signed end-entity) rather than by their position, so a
misordered chain still describes each certificate honestly. A self-signed
certificate is one whose signature verifies with its own key, whether or not
it is a CA, so a self-signed development certificate is not reported as an
incomplete chain.

## Limits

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
