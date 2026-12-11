# secreator demo data

`sh demo/secreator/gen.sh` (needs `openssl` 3.4+) writes made-up input to
`demo/secreator/local/` (git-ignored).

| File | Shows |
|---|---|
| `password.txt` | a value from a file (no trailing newline) |
| `db.env` | `KEY=value` lines for `-from-env-file`, with a comment |
| `blob.bin` | a binary value (base64 in the UI, bytes as they are) |
| `tls.crt`, `tls.key` | a TLS pair: leaf `www.dvool.demo`, its key |
| `ca.crt` | the CA that signed `tls.crt`, for `ca.crt` |
| `bundle.pem` | key, CA and leaf in one file: split by `-bundle` / Fill |
| `keystore.p12` | the same as a PKCS#12 keystore, password `demo` |
| `stores.b64` | the two below as base64, an empty line between: paste into Fill, each part gets its own password box |
| `keystore-noca.p12`, `truststore.p12` | keystore without the CA (password `demo`), Java truststore with it (password `trust`): give both, `ca.crt` comes from the truststore |
| `other.key` | a key that does not match `tls.crt`: the TLS check fails |
| `sealing.crt` | a sealed-secrets controller's certificate (RSA 4096) |
| `sealing.der` | the same certificate as DER (binary): detected too |
| `sealing-expired.crt` | the same key, expired: seals with a warning |
| `sealing.key` | its private key, to unseal the demo SealedSecrets again |

```
cd demo/secreator/local
dvool secreator -name db -namespace demo -from-env-file db.env -from-file password.txt
dvool secreator -name db -namespace demo -from-env-file db.env -seal sealing.crt
dvool secreator -name web-tls -namespace demo -cert tls.crt -key tls.key -ca ca.crt
dvool secreator -name web-tls -namespace demo -cert tls.crt -key other.key        # exit 1
dvool secreator -name db -namespace demo -from-file blob.bin -seal sealing-expired.crt
dvool secreator -name web-tls -bundle bundle.pem -seal sealing.der    # namespace default, warning
SECREATOR_PASSWORD=demo dvool secreator -name web-tls -namespace demo -bundle keystore.p12
SECREATOR_PASSWORD=demo SECREATOR_PASSWORD_2=trust dvool secreator -name web-tls -bundle keystore-noca.p12 -bundle truststore.p12
```

With kubeseal, check that a SealedSecret unseals (no cluster needed):

```
dvool secreator -name db -namespace demo -from-env-file db.env -seal sealing.crt > sealed-db.yaml
kubeseal --recovery-unseal --recovery-private-key sealing.key < sealed-db.yaml
```
