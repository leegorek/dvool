# cerxplorer backlog

Open work only: what the tool does is in `AGENTS.md` "Current State", the
history in `git log`. Workflow: see "Feature Workflow" in the root `AGENTS.md`.

## Next

## To test manually (in a real browser; layout is pre-checked with `dev/uicheck.sh`)

## Ideas
- ssl material cna be saved in pem format on demand, should be saved into default tls.key, tls.crt, ca.crt, warn (confirm button) when key is going to be saved

- encrypted private keys (`ENCRYPTED PRIVATE KEY`, legacy `Proc-Type`): decrypt with the password box to check them; needs own PBES2 / legacy PEM decryption (not in the stdlib or go-pkcs12) (skip for now)
- one password per keystore: Java apps often use different keystore and truststore passwords; today one password opens all stores (skip for now)
