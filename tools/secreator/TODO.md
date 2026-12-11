# secreator backlog

Open work only: what the tool does is in `AGENTS.md` "Current State", the
history in `git log`. Workflow: see "Feature Workflow" in the root `AGENTS.md`.

## Next
- wrong JKS password ("Wrong password — JKS …") not seen as a password problem: "no private key …", no `needPassword`, leaf may land in ca.crt
- `needPassword` index off when the handler drops blank inputs: the page opens the wrong file's password box; keep input numbering
- busy decode slot (`errBusy`, warn) reported as password needed; count only password needed / wrong password
- cert-manager Secret with PEM tls.* plus `keystore.p12` asks for a password it does not need; ask only when the split cannot succeed without it
- base64 `tls.crt` and `tls.key` as two pieces (copied from a Secret's data) fail ("no certificates found"); base64 that decodes to PEM joins the PEM inputs
- two base64 keystores pasted together get one password box; one box per pasted part
- CLI errors (file names, Secret key names) printed without `cerxplorer.Clean`: escape codes reach the terminal
- UI cuts Fill files and the sealing certificate at 1 MiB silently (damaged input); refuse with a message as `loadFile` does
- `-bundle` content errors (e.g. "no private key") exit 2 (usage / read); should be 1 like a `-cert` / `-key` mismatch
- flag help stale: `-namespace` "needed for sealing" (default is used now), `-seal` PEM only (base64, DER work)
- CLI password message reads like UI text ("enter it to open this store"); one file with a wrong password is not named (`-bundle: Wrong password`)
- env file `B = 2` gives key `B`, value " 2"; kubectl rejects it: error on blanks around the key
- env file with a BOM: `key "\ufeffA" is not valid`; drop a leading BOM

## To test manually (in a real browser; layout is pre-checked with `dev/uicheck.sh`)
- unseal in a real cluster: create a SealedSecret with the cluster's `kubeseal --fetch-cert` (strict, namespace-wide, cluster-wide), `kubectl apply` it, check the Secret appears with the right values (or `kubeseal --recovery-unseal` with the controller's key)
- Open file… for a value and for the certificate (PEM and a DER `.der` / `.crt`); Save downloads `<name>.yaml` and `sealed-<name>.yaml`; Copy
- TLS: Fill from files or paste with your own bundle, a `.p12` / `.jks` keystore + truststore opened together, and their base64 pasted with an empty line between (password boxes appear only for keystores; each its own password, and one password for both); `tls.crt` + `tls.key` (+ `ca.crt`) as separate PEM files; keystore with CA + truststore → `ca.crt` from the truststore; no CA → Create refuses the empty `ca.crt` until the row is removed; the rows fill, Create checks them

## Ideas
- type `kubernetes.io/dockerconfigjson`: registry server, user, password → `.dockerconfigjson`
- types `kubernetes.io/basic-auth` (username, password) and `kubernetes.io/ssh-auth` (ssh-privatekey)
- JSON output besides YAML (low priority)
