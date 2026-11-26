# cerxplorer backlog

Open work only: what the tool does is in `AGENTS.md` "Current State", the
history in `git log`. Workflow: see "Feature Workflow" in the root `AGENTS.md`.

## Next
- `TRUSTED CERTIFICATE` blocks (`openssl -trustout`; Fedora / RHEL `ca-bundle.trust.crt`) fail with "x509: trailing data": parse the certificate and ignore the trust settings after it
- UTF-8 text that is not ASCII (`# owner: José` in a Secret YAML) is treated as a binary file, in the CLI (`isText`) and the UI (`isText`): valid UTF-8 without control characters is text
- a `.jks` with a wrong password shows nothing, though its certificates need no password: list them, store red "Wrong password" (as PKCS#12 falls back to the empty password)
- DoS: the PBE iteration cap misses bags inside encrypted data (a 307-byte .p12 without MAC can ask for 2^31 PBKDF2 iterations inside; go-pkcs12 has no cap): check inner parameters before go-pkcs12 runs, or a time budget
- DoS: the iteration cap is per keystore; a Secret can hold thousands of `.p12` entries: cap entries and/or total iterations per input
- DoS: `DescribeChains` is quadratic when all certs share one name (JKS truststore of 1000 same-name CAs: 1 min 45 s): limit signature checks per cert
- CLI `clean` lets Unicode format characters (U+202E, U+2066, U+200B) through: they can reorder terminal text; also replace `unicode.Cf`

## To test manually (in a real browser; layout is pre-checked with `dev/uishot.py`)

## Ideas
- encrypted private keys (`ENCRYPTED PRIVATE KEY`, legacy `Proc-Type`): decrypt with the password box to check them; needs own PBES2 / legacy PEM decryption (not in the stdlib or go-pkcs12)
- one password per keystore: Java apps often use different keystore and truststore passwords; today one password opens all stores
