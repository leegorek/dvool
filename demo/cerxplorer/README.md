# cerxplorer demo data

Dummy certificates for presenting cerxplorer. All names are fake
(`*.dvool.demo`, "dvool Demo … CA") and the keys are throwaway.

Files are generated into `demo/cerxplorer/local/` (see Generating). Open or
drop a file onto the cerxplorer box, or paste its text and press Decode.

| File | What it shows |
| --- | --- |
| `01-valid-chain.pem` | Correct leaf → intermediate → root chain; every link green. |
| `02-wrong-order.pem` | Same chain pasted root-first; the Chain column flags the wrong order. |
| `03-incomplete-chain.pem` | Leaf only; reports the missing issuer. |
| `04-expiring-soon.pem` | Leaf expiring in 10 days; amber "Expiring soon". |
| `05-expired.pem` | Leaf expired on 2025-01-01; red "Expired". |
| `06-chain-and-key.pem` | Chain plus the leaf's private key; key check: "Matches certificate #1". |
| `07-key-mismatch.pem` | Chain plus an unrelated key; key check: "Does not match any certificate". |
| `08-k8s-tls-crt.b64` | One-line base64, as in a Kubernetes TLS secret's `tls.crt`. |
| `09-bundle-p7b.b64` | Base64 of a PKCS#7 `.p7b` bundle; expanded into its three certificates. |
| `10-bundle.p7b` | Binary `.p7b` bundle — use **Open file…** or drop it on the box. |
| `11-bundle-p7b.pem` | The same bundle in PEM form (`-----BEGIN PKCS7-----`); pasteable. |
| `12-leaf.der` | A single binary DER certificate — open or drop it. |
| `13-k8s-secret.yaml` | Full `kubectl get secret -o yaml`: name/namespace shown, `tls.crt` + `ca.crt` chained, `tls.key` matches, `keystore.p12` and `truststore.p12` ask for a password (`demo`), `server.der` listed as ignored. |
| `14-k8s-secret.json` | The same as `-o json`. |
| `15-k8s-secret-snippet.txt` | Only the `tls.crt` / `tls.key` data lines: still detected, no name. |
| `16-k8s-secret-key-mismatch.yaml` | Secret whose `tls.key` does not match its certificate. |
| `17-k8s-secret-wrong-ca.yaml` | `ca.crt` is an unrelated CA: "Issuer does not match subject of #3". |
| `18-k8s-secret-rotated-ca.yaml` | `ca.crt` has the right name but a new key (CA rotated, secret not updated): "Signature does not verify against #3". |
| `19-self-signed-leaf.pem` | Self-signed dev certificate (`CA:false`): "End-entity (self-signed)", "Self-signed — no issuer needed". |
| `20-issuer-not-ca.pem` | A certificate signed by a leaf: "Signed by #2, but #2 is not a CA". |
| `21-k8s-secret-java-stores.yaml` | Java app Secret with only `keystore.p12` + `truststore.p12`: nothing to show until the password `demo` is entered; then the keystore chain, its key match and the truststore root. |
| `22-keystore.p12` | Binary PKCS#12 keystore (password `demo`) — open or drop it: leaf + intermediate, key matches #1. |
| `23-truststore.p12` | Binary Java truststore (password `demo`): the root CA. |
| `24-keystore.jks` | Java KeyStore (JKS, password `changeit`): leaf + intermediate and its key. Only made when `keytool` (Java) is installed. |
| `25-truststore.jks` | JKS truststore (password `changeit`): the root CA. Without the password the certificates still show. Needs `keytool`. |
| `26-k8s-secret-jks.yaml` | Secret with `keystore.jks` + `truststore.jks` (password `changeit`): certificates show at once, the key check and integrity need the password. Needs `keytool`. |
| `27-k8s-secret-stale-stores.yaml` | `tls.crt` renewed, stores not (password `demo`): red "holds an older certificate than tls.crt" for `keystore.p12`, red "lacks dvool Demo Root CA from ca.crt" for `truststore.p12`; `-check` fails. |
| `28-k8s-secret-stringdata.yaml` | Secret written with `stringData`: plain PEM indented in YAML `|` blocks. Read as PEM (no Secret name shown): leaf → intermediate → root, `tls.key` matches #1. |
| `29-vault-pki-issue.json` | Vault PKI answer (`vault write -format=json pki/issue/…`): PEM in JSON strings with `\n` escapes. Leaf, intermediate (as issuer and again in `ca_chain`, as Vault sends it: yellow "Same certificate as #3 — listed twice"), root; key matches #1; `-check` passes. |
| `30-k8s-secret-ca-rotation.yaml` | CA rotation in progress: `ca.crt` holds the new root, then the old one (same name, other key). Both roots are green on their own; the intermediate is "Signed by #4" (the old root); `-check` passes. With the password `demo`, `truststore.p12 ↔ ca.crt` turns red: the truststore was not given the new root yet. |
| `31-trusted-root.pem` | Leaf + intermediate + the root as OpenSSL `TRUSTED CERTIFICATE` (`openssl x509 -trustout`, as in Fedora / RHEL `ca-bundle.trust.crt`): read like a plain chain, trust settings ignored. |
| `32-cut-off-chain.pem` | A paste cut off in the middle of the intermediate: "PEM block #2 is damaged or cut off"; exit code 1. |

The badge next to Decode shows what was detected and what was inside, e.g.
`binary file → PKCS#7 bundle` or `PEM · 3× CERTIFICATE, 1× PRIVATE KEY`.

Fields worth pointing at in the leaf card: DNS/IP SANs, key usage and
extended key usage, OCSP and issuer URLs, SHA-256 fingerprint, and the PEM
toggle.

The same files work on the command line, e.g.
`dvool cerxplorer demo/cerxplorer/local/13-k8s-secret.yaml`, or with `-check`
on `05-expired.pem` / `16-k8s-secret-key-mismatch.yaml` to show exit code 1.
For the `.p12` entries, pass the password in the environment:
`CERXPLORER_PASSWORD=demo dvool cerxplorer demo/cerxplorer/local/21-k8s-secret-java-stores.yaml`.

## Check after UI changes

In a real browser, after `sh demo/cerxplorer/gen.sh` and a fresh `make run`:

- `22-keystore.p12`: the password box appears with focus, the store is yellow
  "Password needed"; `demo` + Enter turns it green and shows the chain and
  key check; a wrong password gives red "Wrong password"
- `24-keystore.jks` without a password: certificates show at once, the store
  is yellow; `changeit` + Enter adds the key check
- the password box hides for `01-valid-chain.pem` and on Clear, and is empty
  when it comes back
- `13-k8s-secret.yaml` with `demo`: Secret section with two green check rows
  and `server.der` under Ignored; Keystores (2); keys from `tls.key` and
  `keystore.p12`
- `27-k8s-secret-stale-stores.yaml` with `demo`: both check rows red with the
  reason; "Expired" sits on its row like "Valid"
- a file over 4 MiB, dropped after a decode: "too large" message, nothing sent, the old results gone
- light and dark theme, laptop and phone width: text readable, no sideways
  scrolling outside the tables (`dev/uishot.py` pre-checks this)

## Generating

The sample files are not in git; generate them into `local/` before a demo:

```sh
sh demo/cerxplorer/gen.sh
```

Each run makes fresh keys and dates relative to today (leaf valid 90 days,
"soon" 10 days), so run it shortly before presenting. Needs `openssl` 3.4+;
the `.jks` samples also need `keytool` (Java).
