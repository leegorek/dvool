# secreator backlog

Open work only: what the tool does is in `AGENTS.md` "Current State", the
history in `git log`. Workflow: see "Feature Workflow" in the root `AGENTS.md`.

## Next

## To test manually (in a real browser; layout is pre-checked with `dev/uicheck.sh`)
- unseal in a real cluster: create a SealedSecret with the cluster's `kubeseal --fetch-cert` (strict, namespace-wide, cluster-wide), `kubectl apply` it, check the Secret appears with the right values (or `kubeseal --recovery-unseal` with the controller's key)
- Open file… for a value and for the certificate (PEM and a DER `.der` / `.crt`); Save opens the save dialog (folder of your choice) with `<name>.yml` / `sealed-<name>.yml`; Copy
- TLS: Fill from files or paste with your own bundle, a `.p12` / `.jks` keystore + truststore opened together, and their base64 pasted, on consecutive lines and with an empty line between (each pasted part its own password box; password boxes appear only for keystores; each its own password, and one password for both); `tls.crt` + `tls.key` (+ `ca.crt`) as separate PEM files; keystore with CA + truststore → `ca.crt` from the truststore; no CA → Create refuses the empty `ca.crt` until the row is removed; the rows fill, Create checks them
- a file over 1 MiB in Fill's Open files… or as the sealing certificate: refused with a message, nothing filled

## Ideas
- type `kubernetes.io/dockerconfigjson`: registry server, user, password → `.dockerconfigjson`
- types `kubernetes.io/basic-auth` (username, password) and `kubernetes.io/ssh-auth` (ssh-privatekey)
- JSON output besides YAML (low priority)
