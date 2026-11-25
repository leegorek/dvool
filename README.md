# dvool — devops tools

A local, web-based tool set for DevOps work. Each tool has its own tab in the
UI; the home page lists them all.

It is a single static Go binary with the UI embedded in it. On start it listens
on a loopback port and opens your browser. All data is processed locally in
that process.

## Tools

| Tool | Description |
| --- | --- |
| [cerxplorer](tools/cerxplorer/README.md) | Decode X.509 certificate chains (PEM, base64, PKCS#7) and check how they link. |

## Running

```sh
go run .          # or: make build && ./dvool
```

Then open <http://127.0.0.1:8088/> (opened automatically unless `-no-browser`).

| Flag | Default | Meaning |
| --- | --- | --- |
| `-addr` | `127.0.0.1:8088` | Listen address. Port `0` picks a free one. |
| `-no-browser` | off | Don't open a browser on start. |

## Command line

Tools can also run without the server: `dvool <tool> [args]`, e.g.

```sh
dvool cerxplorer chain.pem
dvool help cerxplorer      # or: dvool cerxplorer -h
```

A tool's help page is built from its README, so both say the same.

## Building portable binaries

```sh
make cross
```

Produces static binaries for Linux and macOS (amd64 and arm64) in `dist/`.
cgo is switched off (`CGO_ENABLED=0`, also for `make build`), so all four
cross-compile from any one of those machines, and the resulting file needs
no runtime or C library installed on the target.

## Layout

```
main.go              server and tool registry
internal/help/       builds a tool's built-in help from its README
tools/<name>/        Go package per tool (Register(mux), optional Run for the CLI) + README.md
web/index.html       home page; web/nav.js builds the sidebar
web/help.js          Help button on a tool page, text from the tool's README
web/<name>/          a tool's UI
```

To add a tool: create `tools/<name>/` and `web/<name>/`, then add an entry to
the `tools` registry in `main.go`.
