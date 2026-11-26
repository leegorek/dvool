# cerxplorer backlog

Open work only: what the tool does is in `AGENTS.md` "Current State", the
history in `git log`. Workflow: see "Feature Workflow" in the root `AGENTS.md`.

## Next
- chain links across chains (`DescribeChains`): every cert is tried as issuer with a signature check; compare `RawIssuer` with `RawSubject` first, so big truststores of intermediates stay fast

## To test manually (in a real browser; layout is pre-checked with `dev/uishot.py`)

## Ideas
- encrypted private keys (`ENCRYPTED PRIVATE KEY`, legacy `Proc-Type`): decrypt with the password box to check them; needs own PBES2 / legacy PEM decryption (not in the stdlib or go-pkcs12)
- one password per keystore: Java apps often use different keystore and truststore passwords; today one password opens all stores
