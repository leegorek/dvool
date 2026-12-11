# secreator backlog

Open work only: what the tool does is in `AGENTS.md` "Current State", the
history in `git log`. Workflow: see "Feature Workflow" in the root `AGENTS.md`.

## Next

## To test manually (in a real browser; layout is pre-checked with `dev/uicheck.sh`)
- unseal in a real cluster: create a SealedSecret with the cluster's `kubeseal --fetch-cert` (strict, namespace-wide, cluster-wide), `kubectl apply` it, check the Secret appears with the right values (or `kubeseal --recovery-unseal` with the controller's key)
- tabs: two Secrets in two tabs (one TLS with Fill, one Opaque), switching keeps each form and its results; Create names the tab, double-click renames it, × closes it; Save from a tab other than the first

## Ideas
- type `kubernetes.io/dockerconfigjson`: registry server, user, password → `.dockerconfigjson`
- types `kubernetes.io/basic-auth` (username, password) and `kubernetes.io/ssh-auth` (ssh-privatekey)
- JSON output besides YAML (low priority)
