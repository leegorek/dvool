# secreator — Kubernetes Secret creator

Builds a Kubernetes Secret (Opaque or TLS) as YAML and, if you want, seals
it into a SealedSecret like `kubeseal`, with the controller's public
certificate. Everything happens on this machine: dvool never contacts the
cluster, and the values are not stored anywhere.

<!-- The intro above and the sections Input, Output, Command line and Web UI
     are also the tool's built-in help (`dvool secreator -h`). Keep them
     brief and in simple Markdown; long explanations go under Details. -->

## Input

- name and namespace of the Secret (sealing without a namespace uses
  `default`, as kubeseal does with a fresh kubectl context)
- type: **Opaque** (any keys) or **TLS** (`tls.crt`, `tls.key`, optional
  `ca.crt`; checked: the key must match the certificate)
- keys and values: typed, or read from files (binary files too)
- TLS from files or a paste: PEM files or a bundle, a keystore and
  truststores (`.p12`, `.jks`, or their base64) or a Secret, split into
  `tls.crt` (leaf and intermediates), `tls.key` (the leaf's key) and
  `ca.crt` (the truststores' certificates, else the keystore's roots)
- an empty `ca.crt` row stops Create: fill it, or remove the row for a
  Secret without a CA
- to seal: the sealed-secrets controller's certificate (PEM from
  `kubeseal --fetch-cert`, base64 or DER, detected) and the scope:
  `strict` (this name and namespace), `namespace-wide` or `cluster-wide`

## Output

- the Secret as YAML (`data` base64-encoded, keys sorted)
- with a certificate: the SealedSecret as YAML, safe to commit; only the
  controller can unseal it
- checks: the TLS pair, the sealing certificate (an expired one is a
  warning), the namespace when `default` was used

## Command line

Values come from files or environment variables, never from the command
line itself, where they would end up in shell history and process lists.

```
dvool secreator -name db -namespace prod -from-file password=pw.txt
dvool secreator -name db -namespace prod -from-env-file db.env -seal cert.pem > sealed-db.yml
dvool secreator -name web-tls -namespace prod -cert tls.crt -key tls.key -seal cert.pem -out secrets/
SECREATOR_PASSWORD=changeit dvool secreator -name web-tls -bundle keystore.p12 -bundle truststore.p12
SECREATOR_PASSWORD_1=ks SECREATOR_PASSWORD_2=ts dvool secreator -name web-tls -bundle keystore.p12 -bundle truststore.p12
read -rs PW; printf %s "$PW" | dvool secreator -name db -from-file password=-
```

- `-name name` (required) and `-namespace ns`
- `-from-file key=path` adds a file's bytes; `-from-file path` uses the file
  name as key; `path` `-` reads stdin (once); repeatable
- `-from-env-file path` adds each `KEY=value` line (no blank before `=`; the env-file format
  of kubectl); repeatable
- `-from-env key=VAR` adds the value of the environment variable `VAR`;
  repeatable
- `-cert file`, `-key file` and optional `-ca file` make a TLS Secret
- `-bundle file` makes a TLS Secret from files (PEM bundle, keystore,
  truststore, Secret), split as above; repeatable (keystore and
  truststore); passwords come from `SECREATOR_PASSWORD_1`,
  `SECREATOR_PASSWORD_2` … per file, else `SECREATOR_PASSWORD`; a file
  with neither takes the first given
- `-seal cert.pem` prints the SealedSecret instead of the Secret; `-scope`
  is `strict` (default), `namespace-wide` or `cluster-wide`
- `-out dir` saves `<name>.yml` (mode 0600) and, with `-seal`,
  `sealed-<name>.yml` (0644) instead of printing; when either exists,
  nothing is written
- `-json`: the full result as JSON, as the API returns it

Flags may come in any order. Exit codes: 0 ok, 1 the Secret cannot be made
(the reason is printed), 2 usage, read or save error.

## Web UI

- fill in name, namespace and type, then the keys and values: type a value,
  or **Open file…** next to it; **+ Add key** for more
- **TLS** gives the rows `tls.crt`, `tls.key` and `ca.crt`; **Fill from
  files or paste** splits a bundle, a keystore and truststore (open both at
  once, or paste their base64, one after the other) or a Secret into
  them; a password box shows for each file or pasted part that needs one
  (empty: the first password given)
- **Seal like kubeseal**: paste or open the controller's certificate and
  pick the scope
- **Create** shows the checks and the YAML; **Copy** or **Save** each
  manifest: `<name>.yml`, `sealed-<name>.yml`; Save opens the browser's
  save dialog, so you pick the folder (a plain download where the browser
  has no such dialog, e.g. Firefox: there, "Always ask you where to save
  files" in its settings asks for the folder)
- each tab holds one Secret and its results; **+** opens a new tab, ×
  closes one; a tab is called `tab1`, `tab2`, … until Create names it
  after the Secret; double-click a tab to give it your own name
- nothing is kept: a reload starts empty

## API

`POST /api/secreator/run` with
`{name, namespace?, type?, data: [{key, value, binary?}], sealCert?, scope?}`
(`binary`: `value` is base64 of the bytes) returns
`{secret, sealed, keys, checks: [{name, status, result}], error}`.

`POST /api/secreator/split` with
`{inputs: [{input, binary?, password?, name?}]}` returns
`{"tls.crt", "ca.crt", "tls.key", error, needPassword}` (the TLS split
above; `needPassword` lists the inputs, from 1, whose keystore needs its
password or got a wrong one).

### TLS from several inputs

All PEM inputs are read as one, so `tls.crt`, `tls.key` and `ca.crt` may
come as three files, or as base64 of each (a Secret's data fields); every other input (keystore, truststore, Secret) is
split on its own. The one with the private key of a leaf gives `tls.crt`
and `tls.key` (two such inputs are an error). `ca.crt` holds the
certificates of the inputs without a key (truststores, CA files), each
once and none already in `tls.crt`; with no such input, the roots found
beside the key, so a truststore wins over the CA inside a keystore. No CA
at all leaves `ca.crt` empty (the command line leaves it out). Each input
has its own password; one without takes the first password given, so one
password opens a keystore and truststore that share it. A password is
asked for only when the key cannot be had without it: a Secret with
`tls.key` beside its `keystore.p12` needs none. A pasted
text without PEM or YAML is read as base64 blobs, one after the other: a
blob ends at an empty line, or after a line with `=` padding, shorter than
the blob's first line, or over 100 characters (no tool wraps that wide). A
wrapped blob whose last line is full and unpadded runs on into the next:
put an empty line after it. On the command line all parts of one `-bundle`
file share its password.
A truststore made with `openssl pkcs12 -nokeys` but without `-jdktrust`
has no Java trust marker and cannot be read (Java does not trust it
either).

## Details

### Sealing

The SealedSecret is what `kubeseal` makes, in the same format, so the
sealed-secrets controller unseals it as its own: each value is encrypted on
its own with a fresh AES-256-GCM key, and that key with the controller's RSA
public key (RSA-OAEP, SHA-256). The scope is part of the encryption:

- `strict`: only a Secret with this name in this namespace
- `namespace-wide`: any name in this namespace (annotation
  `sealedsecrets.bitnami.com/namespace-wide`)
- `cluster-wide`: any name, any namespace (annotation
  `sealedsecrets.bitnami.com/cluster-wide`); no namespace needed

Strict and namespace-wide always seal for a namespace. kubeseal takes it
from the Secret, else from your kubectl context (`default` when the context
sets none). dvool does not read your kubeconfig: without a namespace it
seals for `default` and says so in a warning; give the namespace when the
Secret goes elsewhere.

The controller's certificate is public; get it with `kubeseal --fetch-cert`
(or from the controller's logs or `/v1/cert.pem`). A certificate past its
date still seals: the controller keeps its old keys, but fetch the current
one when you can.

### TLS Secrets

`tls.crt` must be PEM, the leaf certificate first, then its intermediates;
`tls.key` one unencrypted PEM private key (PKCS#8, PKCS#1 or EC) that
matches the leaf. An expired leaf or a chain in the wrong order is a
warning; a key that does not match, or input that is not PEM, stops it.
The `ca.crt` check says whether it signs `tls.crt`; either is fine, as
`ca.crt` often verifies the other side (servers the app connects to, or
client certificates), so read it when the CA should be `tls.crt`'s.
`ca.crt` is optional, but an empty `ca.crt` row is an error (a CA more
likely forgotten than left out): remove the row for a Secret without one.

### Names and keys

Names follow Kubernetes: the Secret name lowercase letters, digits, `-` and
`.` (at most 253), the namespace lowercase letters, digits and `-` (at most
63); keys letters, digits, `-`, `_` and `.`. Keys are written sorted, as
`kubectl` does; names that YAML would read as numbers or booleans are
quoted.

## Limits

- all keys and values together up to 1 MiB, the most Kubernetes stores in
  a Secret; at most 1000 keys
- the sealing certificate: an RSA key of 2048 to 8192 bits (controllers
  use 4096 by default)
- TLS split: at most 32 inputs, and 32 base64 parts in a paste; opening
  keystores stops after about 10 seconds per request
- types: Opaque and `kubernetes.io/tls`
- YAML only
