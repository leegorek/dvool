# cerxplorer backlog

Open work only: what the tool does is in `AGENTS.md` "Current State", the
history in `git log`. Workflow: see "Feature Workflow" in the root `AGENTS.md`.

## Next
- tab bar: after a rename or auto-name makes the active tab wider, it is not scrolled fully into view (`dev/uicheck.sh cerxplorer` → `screenshot/tabs-many-tab-bar-1280.png`): scroll the active tab into view in `setName`

## To test manually (in a real browser; layout is pre-checked with `dev/uicheck.sh`)
- tabs (the rest is in `uitest/tabs-*.json`, run by `dev/uicheck.sh cerxplorer`):
  - start a slow keystore decode, switch tabs: the result appears in the tab that sent it
  - drop a file: it lands in the active tab

## Ideas
- encrypted private keys (`ENCRYPTED PRIVATE KEY`, legacy `Proc-Type`): decrypt with the password box to check them; needs own PBES2 / legacy PEM decryption (not in the stdlib or go-pkcs12)
- one password per keystore: Java apps often use different keystore and truststore passwords; today one password opens all stores
