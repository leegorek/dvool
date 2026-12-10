# dvool — devops tools

A small set of DevOps tools that runs on your own machine: one static Go
binary with a web UI built in. Start it, and it opens the UI in your browser;
every tool also works from the command line. Your data never leaves the
process — nothing is uploaded, nothing calls home; the only connections out
are the ones you ask sslxplorer to make.

## Tools

### cerxplorer — certificate explorer

Paste, open or drop what you have; the format is detected for you.

![cerxplorer showing a Kubernetes Secret: keystores match tls.crt and ca.crt, keys match, chain links checked](docs/cerxplorer.png)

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
- `-check` on the command line exits 1 when something is wrong, for scripts
  and CI

Full description: [tools/cerxplorer/README.md](tools/cerxplorer/README.md).

### sslxplorer — TLS endpoint explorer

Type `host:port` (443 by default) and see what the server presents, like
`openssl s_client -showcerts`, but readable.

![sslxplorer showing a local demo endpoint: TLS 1.3, untrusted private root, name matches, chain as sent](docs/sslxplorer.png)

- **Shows** where it connected (IP, SNI), TLS version, cipher suite, ALPN,
  OCSP stapling, and the chain in the order the server sent it
- **Resolves** the host with this system's resolver, or with a DNS server
  you give (internal or split-horizon DNS)
- **Checks** whether this system trusts the chain, whether the certificate
  is valid for the name, and flags TLS 1.0 / 1.1 (`-versions` tests each
  version the server accepts)
- **Same chain view as cerxplorer**: expiry, links, every field, PEM
- `-pem` prints the chain the server sent, `-check` exits 1 on problems

Full description: [tools/sslxplorer/README.md](tools/sslxplorer/README.md).

## Install

Packages and binaries are on the
[Releases](https://github.com/leegorek/dvool/releases) page:

```sh
sudo dnf install ./dvool_*_x86_64.rpm     # Fedora, RHEL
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
```

A tool's help is built from its README, so the two always agree.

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

```
main.go              server, tool registry
guard.go             refuses requests from other websites
internal/help/       builds a tool's built-in help from its README
tools/<name>/        Go package per tool (Register(mux), optional Run for the CLI)
web/                 UI: home page, sidebar, shared styles, icons and certificate view
web/<name>/          a tool's page
demo/<name>/         generator for sample input
dev/uishot.py        headless Chromium screenshot of a tool page (layout checks)
dev/uitest.py        UI scenarios with real mouse and keys (tools/<name>/uitest/*.json)
dev/uicheck.sh       builds dvool, runs uishot and the tool's scenarios
docs/                README images
```

The only third-party Go module is
[go-pkcs12](https://github.com/SSLMate/go-pkcs12); the UI is plain
HTML, CSS and JavaScript with no build step. To add a tool, see "Adding a
New Tool" in [AGENTS.md](AGENTS.md), which also holds the project conventions.

## License

MIT — see [LICENSE](LICENSE).
