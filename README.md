<p align="center">
  <img src="web/favicon.svg" width="72" height="72" alt="dvool logo: two linked o's">
</p>

<h1 align="center">dvool — devops tools</h1>

<p align="center">
  Certificates, keystores, TLS endpoints and Kubernetes Secrets — locally, in your browser or terminal.
</p>

<p align="center">
  <a href="https://github.com/leegorek/dvool/releases"><img src="https://img.shields.io/github/v/release/leegorek/dvool" alt="latest release"></a>
  <img src="https://img.shields.io/github/go-mod/go-version/leegorek/dvool" alt="Go version">
  <a href="LICENSE"><img src="https://img.shields.io/github/license/leegorek/dvool" alt="MIT license"></a>
</p>

A small set of DevOps tools that runs on your own machine: one static Go
binary with a web UI built in. Start it, and it opens the UI in your browser;
every tool also works from the command line.

- **One file:** a static binary for Linux and macOS, no runtime, no install
  steps beyond copying it
- **Local only:** your data never leaves the process: nothing is uploaded,
  nothing calls home; the only connections out are the ones you ask
  sslxplorer to make
- **Browser and terminal:** the same checks in the web UI and on the command
  line, with `-check` exit codes for scripts and CI

## Tools

### cerxplorer — certificate explorer

Paste, open or drop what you have; the format is detected for you.

![cerxplorer with two tabs, showing a Kubernetes Secret: keystores match tls.crt and ca.crt, keys match, Save as PEM, chain links checked](docs/cerxplorer.png)

- **Reads** PEM and base64 chains, DER certificates, PKCS#7 bundles
  (`.p7b`), keystores and truststores (PKCS#12 `.p12` / `.pfx`, Java
  `.jks`), and Kubernetes Secrets (`kubectl get secret -o yaml|json`, or
  just their data lines)
- **Checks** each certificate's expiry, whether every certificate is really
  signed by the next one (wrong order, missing intermediate, issuer that is
  not a CA), and which certificate a private key belongs to
- **Compares** a Secret's keystores with its PEM entries: does
  `keystore.p12` hold the same certificate and key as `tls.crt` /
  `tls.key`, and the truststore the same CAs as `ca.crt`
- **Shows** every field of every certificate: names, SANs, serial, key
  usage, fingerprints, PEM
- **Saves** what you need as PEM: `tls.crt` (leaf + intermediates), `ca.crt`
  (roots) and, only when you ask, `tls.key`; in the UI or with `-out`
- **Tabs** keep several inputs side by side, each named after its
  certificate
- `-check` on the command line exits 1 when something is wrong, for scripts
  and CI

Full description: [tools/cerxplorer/README.md](tools/cerxplorer/README.md).

### sslxplorer — TLS endpoint explorer

Type `host:port` (443 by default) and see what the server presents, like
`openssl s_client -showcerts`, but readable.

![sslxplorer with two tabs: a local demo endpoint trusted through an extra CA, TLS 1.2 and 1.3 accepted, name matches, chain as sent](docs/sslxplorer.png)

- **Shows** where it connected (IP, SNI), TLS version, cipher suite, ALPN,
  OCSP stapling, and the chain in the order the server sent it
- **Resolves** the host with this system's resolver, or with a DNS server
  you give (internal or split-horizon DNS)
- **STARTTLS** for SMTP, IMAP, POP3, FTP, LDAP and PostgreSQL, picked by
  port or chosen by hand
- **Checks** whether this system trusts the chain (plus extra CAs you give,
  e.g. your company's root), whether the certificate is valid for the name,
  whether the server asks for a client certificate (mutual TLS), and flags
  TLS 1.0 / 1.1 (`-versions` tests each version the server accepts)
- **Same chain view as cerxplorer**: expiry, links, every field, PEM;
  **Open in cerxplorer** takes the chain there to save it
- **Tabs** keep several targets side by side
- `-pem` prints the chain the server sent, `-check` exits 1 on problems

Full description: [tools/sslxplorer/README.md](tools/sslxplorer/README.md).

### secreator — Kubernetes Secret creator

Fill in keys and values (or open files) and get the Secret as YAML, sealed
like `kubeseal` if you give the controller's certificate.

![secreator sealing an Opaque Secret: two keys, the controller certificate, the SealedSecret and the Secret with Save and Copy](docs/secreator.png)

- **Makes** Opaque and TLS Secrets (`tls.crt`, `tls.key`, `ca.crt`), keys
  sorted and values base64-encoded, as `kubectl` writes them; a TLS Secret
  can come from one PEM bundle, keystore (`.p12`, `.jks`) or Secret
- **Seals** them into a SealedSecret the sealed-secrets controller unseals,
  with scope strict, namespace-wide or cluster-wide; dvool never contacts
  the cluster: you give it the certificate from `kubeseal --fetch-cert`
- **Checks** that a TLS key matches its certificate, the names Kubernetes
  allows, and the 1 MiB limit
- **Saves** `<name>.yaml` and `sealed-<name>.yaml`
- on the command line, values come from files or environment variables,
  never from the command line itself

Full description: [tools/secreator/README.md](tools/secreator/README.md).

## Install

Packages and binaries are on the
[Releases](https://github.com/leegorek/dvool/releases) page:

```sh
sudo dnf install ./dvool*.x86_64.rpm      # Fedora, RHEL
sudo apt install ./dvool_*_amd64.deb      # Debian, Ubuntu
tar xzf dvool_*_darwin_arm64.tar.gz       # macOS and other Linux: one binary
```

Or with Go: `go install github.com/leegorek/dvool@latest`.

## Getting started

Building needs Go 1.26 or newer; the binary itself needs nothing.

```sh
make build        # or: go build -o dvool .
./dvool           # serves http://127.0.0.1:8088/ and opens the browser
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `-addr` | `127.0.0.1:8088` | Listen address. Port `0` picks a free one. |
| `-no-browser` | off | Don't open a browser on start. |
| `-version` | | Print the version and exit. |

There is no login: keep the default loopback address unless you know who
can reach the port. Requests from other websites open in the same browser
are refused (Host check against DNS rebinding, JSON-only API).

## Command line

Each tool runs without the server as `dvool <tool> [args]`:

```sh
dvool cerxplorer chain.pem
kubectl get secret my-tls -o yaml | dvool cerxplorer -check
CERXPLORER_PASSWORD=changeit dvool cerxplorer keystore.jks
dvool help cerxplorer      # or: dvool cerxplorer -h
dvool sslxplorer -check example.com
dvool sslxplorer -pem internal.example.com:8443 | dvool cerxplorer
dvool secreator -name db -namespace prod -from-env-file db.env -seal cert.pem > sealed-db.yaml
dvool sslxplorer mail.example.com:587 -versions
```

Flags may come before or after the target or file. A tool's help is built
from its README, so the two always agree.

## Demo data

`demo/cerxplorer/gen.sh` (needs `openssl` 3.4+; `keytool` for the `.jks`
samples) writes sample chains, keystores and Secrets — valid, expired,
misordered, mismatched — to `demo/cerxplorer/local/`. Its
[README](demo/cerxplorer/README.md) says what each one shows.

`demo/sslxplorer/gen.sh` and `serve.sh` run local TLS endpoints
(127.0.0.1:9441–9449) with a complete chain, a missing intermediate, an
expired certificate, a wrong name, mutual TLS and STARTTLS (SMTP,
PostgreSQL); see its
[README](demo/sslxplorer/README.md).

`demo/secreator/gen.sh` writes values, a TLS pair (and a key that does not
fit), and a stand-in controller certificate with its key, so demo
SealedSecrets can be unsealed again; see its
[README](demo/secreator/README.md).

## Portable binaries

```sh
make cross
```

Static binaries for Linux and macOS (amd64 and arm64) in `dist/`. cgo is
off for every build (`CGO_ENABLED=0`), so all four cross-compile from any
machine and run without a C library or runtime on the target.

## Development

```sh
make check   # gofmt, go vet, build, all tests
```

GitHub Actions runs the same checks, plus `make cross`, on pull requests and
on `main` (`.github/workflows/ci.yml`).

```
main.go              server, tool registry
guard.go             refuses requests from other websites
internal/cli/        command-line flag parsing shared by the tools
internal/help/       builds a tool's built-in help from its README
tools/<name>/        Go package per tool (Register(mux), optional Run for the CLI)
web/                 UI: home page, sidebar, shared styles, icons, tabs and certificate view
web/<name>/          a tool's page
demo/<name>/         generator for sample input
dev/uishot.py        headless Chromium screenshot of a tool page (layout checks)
dev/uitest.py        UI scenarios with real mouse and keys (tools/<name>/uitest/*.json)
dev/uicheck.sh       builds dvool, runs uishot and the tool's scenarios
docs/                README images (made by tools/<name>/uitest/readme.json)
```

The only third-party Go module is
[go-pkcs12](https://github.com/SSLMate/go-pkcs12); the UI is plain
HTML, CSS and JavaScript with no build step. To add a tool, see "Adding a
New Tool" in [AGENTS.md](AGENTS.md), which also holds the project conventions.

## License

MIT — see [LICENSE](LICENSE).
