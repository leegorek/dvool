# sslxplorer — TLS endpoint explorer

User-facing description: `README.md`. Backlog: `TODO.md`. Demo endpoints: `demo/sslxplorer/` (`gen.sh`, then `serve.sh`; `starttls.py` serves the SMTP and PostgreSQL STARTTLS ones).

## Current State

### Probe (`probe.go`)
- `Probe(ctx, Request)` holds the whole flow and returns `Result`; the API handler and the CLI both call it; `probe(…, roots)` takes a root pool for tests (nil = system trust store)
- `parseTarget`: `host`, `host:port`, `[IPv6]:port`, bare IPv6, URL (scheme ignored, host and port kept), `host/path` (path dropped); port "" when not given (`pickStartTLS` picks 443 or the protocol's), else 1–65535; host ≤ 253 characters, no spaces, `@` or stray `:`
- SNI: `Request.SNI`, else the host; none for an IP target; a name with spaces, `/` or `:` is refused
- DNS: `Request.DNS` (`parseDNS`: IP or IP:port, port 53 by default, host names refused) → `lookup` with a Go `net.Resolver` dialing only that server (A + AAAA; the hosts file still wins); empty = the system resolver (`net.DefaultResolver`); every host name target is looked up first, `Result.Resolved` stays empty for an IP target; `Result.DNS` = the server given
- extra CAs: `Request.CA` (`parseCA`: `cerxplorer.ParseChain`, so PEM, base64 DER or PKCS#7; at most `maxCA` 256 KiB; read before connecting, errors start with `extra CA:`) → `withExtra` clones the roots (nil: `x509.SystemCertPool`) and adds them; any certificate given is a trust anchor; `Result.ExtraCAs` = their names
- STARTTLS (`starttls.go`): `Request.StartTLS` → `pickStartTLS`: "" / `auto` = by port (`startByPort`: 25, 587 smtp; 143 imap; 110 pop3; 21 ftp; 389 ldap; 5432 postgres), `none` = direct TLS, else one of `StartTLSProtocols` (default port from `startPorts`); `startTLS` plays the opening on the raw connection under the probe deadline (SMTP EHLO must offer STARTTLS; IMAP `a1 STARTTLS`; POP3 `STLS`; FTP `AUTH TLS`; LDAP ExtendedRequest, result 0; PostgreSQL SSLRequest → `S`), text protocols via `textproto`, nothing may be buffered before the handshake; errors `STARTTLS (<proto>) failed: …` with the server's reply (`said`), a timeout hints at a direct TLS port; no ALPN with STARTTLS; `Result.StartTLS` = protocol spoken
- versions (`versions.go`): `Request.Versions` → after the main probe (`probeOnce`), `withVersions` (own timeout, `requestTimeout`) runs `scanVersions` when the TCP connection worked and STARTTLS did not fail: for each of `tlsVersions` (1.0–1.3) but the negotiated one, `tryVersion` = new connection to `Result.Address`, STARTTLS again, `Min = Max = v`; accepted when the server sent its certificate (`VerifyPeerCertificate`), so a client-certificate refusal still counts; a connection failure or timeout → `VersionResult.Error` (untested); `versionsCheck` replaces (or adds) the Protocol check: "Accepts …", warn when 1.0 / 1.1 is accepted, error when none, untested ones named
- `Resolved` sorted numerically, IPv4 before IPv6 (`sortIPs`); `dial` tries them in that order, each with an equal share of the time left (like `net.Dialer`); when several fail, the error lists each `address: reason` (`shortDialError`), one address keeps Go's error
- one TCP connection (`net.Dialer`), then `tls.Client` with `InsecureSkipVerify` (the chain is verified afterwards, so an untrusted one is still shown), TLS 1.0–1.3 offered, ALPN `h2`, `http/1.1`; closed right after the handshake, no HTTP request
- timeout: `TimeoutSec` (default 10 s, at most `maxTimeout` 30 s) for resolving, connecting and the handshake together; a deadline is reported as "timed out"
- the sent chain is kept as it arrives (`VerifyPeerCertificate` → `sent`), so a handshake that fails later still has chain, checks and whatever `ConnectionState` holds (version, maybe cipher)
- client certificate: `GetClientCertificate` records the request (`asked`) and sends none; TLS 1.3 + asked → `awaitRefusal` reads once for up to `refusalWait` (1 s): an alert or close = required, a timeout = optional; `ClientCAs` = the request's CA names (`caNames`, at most `maxClientCAs` 32)
- errors: `could not resolve <host> via <server | the system resolver>: <reason>`, `could not connect: …` (no `Address`), `TLS handshake failed: …` (`Address` set; EOF → "the server closed the connection (…)", `handshakeError`; not when the server asked for a client certificate and sent its chain: that refusal is the Client certificate warning; "the server requires a client certificate (…)" if it sent no chain), `the server sent no certificate`
- `Result`: target, dns, resolved, address (IP:port that answered), starttls, versions, sni, protocol, cipher, alpn, ocspStapled, handshakeMs, checks, extraCAs, clientCAs, certs, error; `sent` (unexported) keeps the chain as sent for `-pem`

### Checks
- Trust (`verify`): leaf `Verify` with the sent certs as intermediates, `ExtKeyUsageAny`, system roots plus extra CAs; ok names the root and where it is ("in this system's trust store" or ", an extra CA you gave", `isExtra`); error = Go's reason
- Name (`nameCheck`): `VerifyHostname(SNI or IP)`; error lists the certificate's DNS and IP SANs
- Protocol (`protocolCheck`): TLS 1.2 / 1.3 ok, older warn; left out when the version is unknown; with versions: `versionsCheck` instead
- Client certificate (`clientCertCheck`), only when asked: `warn` = required (handshake refused, the reason in brackets; no `Result.Error`, not a `-check` problem), `info` = optional (UI: plain badge with key icon; CLI: no colour)
- `Result.Problems()` (used by `-check`): connection error, error checks, and cerxplorer's certificate problems (expired / not yet valid, broken link)

### Chain
- `cerxplorer.Describe` on the sent chain, in the server's order; the trusted root that completes the chain is appended (source `trust store`, or `extra CA`) when the server did not send it; sent certs have no source
- cerxplorer's "Issuer is not present in this input" link text becomes "Issuer not sent by the server, and not found in this system's trust store" (+ " or the extra CAs" when some were given); a certificate that is itself an extra CA gets "Trusted as an extra CA you gave; its issuer is not needed" instead

### CLI and API
- `dvool sslxplorer [-sni name] [-dns ip[:port]] [-ca file] [-starttls proto] [-versions] [-timeout 10s] [-v] [-json | -pem] [-check] host[:port]` (`cli.go`, `Run`; flags also after the target, `cli.Parse`): `-ca` reads a file (at most `maxCA`; binary = DER/PKCS#7, passed on as base64; unreadable = exit 2); text = Resolved line (host name targets), Connected line (", STARTTLS <proto>"), TLS line, Extra CAs line, Versions line ("TLS 1.0 no, …, TLS 1.3 yes", `?` = untested; also printed with the checks when the main handshake failed), one line per check (coloured), accepted client CAs, cerxplorer's chain table (`cerxplorer.PrintChain`), `-v` details (`cerxplorer.PrintDetails`); `-pem` prints only the sent certs as PEM; `-json` = the API's JSON; exit 1 on a connection error or `-check` problems, 2 on usage errors (no target, two targets, `-json` with `-pem`, timeout ≤ 0)
- API: `POST /api/sslxplorer/probe` `{target, sni?, dns?, ca?, starttls?, versions?, timeoutSec?}` → `Result`; body capped at `maxRequest` (`maxCA` + 4 KiB)

### UI (`web/sslxplorer/`)
- tabs (shared `web/tabs.js` / `web/tabs.css`, as cerxplorer): each tab is a clone of `#tab-template` (form, error box, results) with its own fields and `seq`; a reply lands only in the tab that sent it; the reply names the tab after `target` (at most 100 characters; `autoName`, made unique, unless renamed by hand); Clear resets an automatic name; elements are found by class in the tab's panel (wrappers are `target-field` etc., so `.target` is the input); in memory only
- form: Target, Server name (SNI), DNS server inputs and STARTTLS select (`#starttls`, auto / none / protocols; auto is not sent); "Extra trusted CA" fold-out (`<details id="extra-ca">`, textarea `#ca`, sent only when not blank, kept across probes); Connect (Enter submits), Clear (also empties and folds the extra CA, STARTTLS back to auto, versions off) and the "Test each TLS version" checkbox (`#versions`); one-line hint
- results: Connection section (target, "Resolved via <server | system resolver>" for a host name, address, SNI, STARTTLS, extra CAs, cipher, ALPN, OCSP stapling, handshake time, TLS versions (with the version test), then the checks as badges and the accepted client CAs), then the chain table (`summarySection(certs, "as the server sent them")`, its heading with the "Open in cerxplorer" link `.open-cerx`) and the certificate cards from `/certview.js`
- Open in cerxplorer (`openButton`): an `<a target="_blank" rel="noopener">` to `/cerxplorer/#name=<target>&pem=<chain as shown>` (`URLSearchParams`); the fragment never reaches the server; cerxplorer's `takeHandoff` takes it (the contract between the two pages)
- while a probe runs: "Connecting…" pill (`.state`) and old results dimmed (`.results.stale`); probes numbered per tab (`seq`), only the latest reply shown, Clear drops a pending one
- errors: `result.error` in the error box, the Connection section stays when the TCP connection worked; non-JSON reply → "Server answered HTTP <code>: <text>"; no reply → "Could not reach the local dvool process"

## Rules
- outbound connections: only to the target the user gave (and the DNS server, when given), one per request (up to 3 more with the version test, to the same address), closed after the handshake (with STARTTLS: only the protocol's opening before it, no login or other commands); nothing else is contacted (no OCSP, CRL or AIA fetches)
- new probe behaviour goes into `Probe`, never into the handler or the CLI
- tests run against `httptest` TLS servers and their own certificates (`tlsServer`, `trusting` in `probe_test.go`); never against the internet or `demo/sslxplorer/local/`
- untrusted input: certificate and server data pass `cerxplorer.Clean` in the CLI and `visibleText` + `textContent` in the UI (shared `web/certview.js`)
- shared certificate rendering lives in `web/certview.js` / `web/certview.css` and cerxplorer's exported printers (`PrintChain`, `PrintDetails`, `Clean`, `Paint`, `UseColor`): a change there affects both tools; run `dev/uicheck.sh` for both
- UI help: Help button (shared `web/help.js`), text from `Readme` via `GET /api/sslxplorer/help`; CLI `-h` from the README (`printHelp`); new flag → `usageLine`, README "Command line" (`TestReadmeMentionsFlags` checks both)
- UI layout: `dev/uicheck.sh sslxplorer` (starts `demo/sslxplorer/serve.sh`, needs `gen.sh` run once; scenarios in `uitest/`)
