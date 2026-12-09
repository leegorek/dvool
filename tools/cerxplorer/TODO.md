# cerxplorer backlog

Open work only: what the tool does is in `AGENTS.md` "Current State", the
history in `git log`. Workflow: see "Feature Workflow" in the root `AGENTS.md`.

## Next
- small: a chain pasted twice (`cat fullchain.pem chain.pem`) says "out of order"; say the chain repeats
- small: tab bar re-check in "To test manually" passed `dev/uicheck.sh` (2026-12-09): update that note
- small: `dev/uicheck.sh` comment: NAME only names the screenshots; the page is `/cerxplorer/` unless `--url`
- deps: `go-pkcs12` 0.7.4 → 0.8.0, `golang.org/x/crypto` 0.59 → 0.60

## To test manually (in a real browser; layout is pre-checked with `dev/uishot.py`)
- tabs (layout passed `dev/uicheck.sh` with one tab; tab bar's vertical scrollbar fixed with `overflow-y: hidden`, not yet re-checked: run `dev/uicheck.sh tabs --input demo/cerxplorer/local/01-valid-chain.pem`; steps below become `dev/uitest.py` scenarios once it exists):
  - page opens with one tab `tab1`, no × on it; **+** adds `tab2` and switches to it; closing a tab never reuses its number
  - decode a chain → tab renamed to the leaf CN; same chain in another tab → `<CN> (2)`; key-only input or error → name unchanged
  - double-click a tab → rename field; Enter keeps, Escape cancels, empty → `tabN`; a later decode keeps the manual name
  - Clear on an auto-named tab → back to `tabN`
  - start a slow keystore decode, switch tabs: the result appears in the tab that sent it
  - drop a file, Ctrl+Enter, password Enter all act on the active tab; keyboard: Tab to a tab, Enter selects, F2 renames, Delete closes
  - many tabs / long CN: tab bar scrolls sideways, long names end in "…"

## Ideas
- encrypted private keys (`ENCRYPTED PRIVATE KEY`, legacy `Proc-Type`): decrypt with the password box to check them; needs own PBES2 / legacy PEM decryption (not in the stdlib or go-pkcs12)
- one password per keystore: Java apps often use different keystore and truststore passwords; today one password opens all stores
