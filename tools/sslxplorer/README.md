# sslxplorer — TLS endpoint explorer

Connects to a TLS endpoint (`host:port`, port 443 by default) and shows what
it presents: TLS version, cipher, ALPN, the certificate chain as the server
sends it, whether this system trusts it and whether it is valid for the name.
Like `openssl s_client -showcerts`, but readable. It makes one connection to
the target (up to 3 more with the version test) and nothing else; no data is
sent anywhere else.

<!-- The intro above and the sections Input, Output, Command line and Web UI
     are also the tool's built-in help (`dvool sslxplorer -h`). Keep them
     brief and in simple Markdown; long explanations go under Details. -->

## Input

- a target: `host`, `host:port`, `[IPv6]:port` or a URL
  (`https://host:8443/path`; only host and port are used); the port defaults
  to 443 (or the STARTTLS protocol's port)
- STARTTLS for servers that start in plain text: SMTP, IMAP, POP3, FTP,
  LDAP, PostgreSQL; **auto** uses it on their usual ports (25, 587, 143, 110,
  21, 389, 5432), **none** forces a direct TLS handshake
- optionally a server name (SNI) to send instead of the host, e.g. to reach
  a virtual host by its IP address; an IP target sends no SNI unless one is
  given
- optionally a DNS server (`IP` or `IP:port`, port 53 by default) to resolve
  the host with, e.g. an internal or split-horizon DNS; by default this
  system's resolver is used
- optionally: test each TLS version (1.0 to 1.3) on its own, to see every
  version the server accepts, not only the one it picks
- optionally extra CA certificates to trust besides this system's trust
  store, e.g. a private PKI root (PEM, a base64 or DER certificate, or a
  PKCS#7 bundle)

## Output

- where it connected: the addresses the host resolved to (sorted, IPv4
  first) and which resolver answered, the IP address that answered, the SNI
  sent, and the STARTTLS protocol spoken
- TLS version, cipher suite, ALPN (`h2`, `http/1.1`), whether an OCSP
  response was stapled, handshake time; with the version test, each TLS
  version accepted or not
- checks: **Trust** (the chain leads to a root in this system's trust
  store or one of the extra CAs given), **Name** (the certificate is valid
  for the SNI or IP), **Protocol** (TLS 1.0 and 1.1 are flagged as
  outdated; with the version test, also when the server only accepts them
  besides newer ones), and **Client certificate** when the server asks for one (mutual
  TLS), with the CAs it accepts
- a server that requires a client certificate ends the handshake; that is
  shown as a warning, with its chain and the checks
- the chain in the order the server sent it, with the same table and details
  as cerxplorer: type, common name, key, expiry, and whether each certificate
  is signed by the next one; the trusted root that completes the chain is
  added at the end (source `trust store` or `extra CA`) when the server did
  not send it

## Command line

```
dvool sslxplorer example.com
dvool sslxplorer -sni www.example.com 203.0.113.10:8443
dvool sslxplorer -dns 10.0.0.53 intranet.example.com
dvool sslxplorer -ca company-root.pem intranet.example.com
dvool sslxplorer mail.example.com:587
dvool sslxplorer -starttls ldap ldap.example.com
dvool sslxplorer -versions example.com
dvool sslxplorer -check -timeout 5s internal.example.com:636
dvool sslxplorer -pem example.com > chain.pem
dvool sslxplorer mail.example.com:587 -timeout 2s
```

Flags may come before or after the target.

- `-sni name`: server name to send and check against
- `-dns ip[:port]`: DNS server to resolve the host with (default: this
  system's resolver)
- `-ca file`: extra CA certificates to trust besides the system's (PEM, DER
  or PKCS#7)
- `-starttls proto`: `auto` (default: by port), `none`, `smtp`, `imap`,
  `pop3`, `ftp`, `ldap` or `postgres`
- `-versions`: also test each TLS version 1.0 to 1.3 (up to 3 more
  connections)
- `-timeout 10s`: time allowed for resolving, connecting and the handshake
  (at most 30 s)
- `-v`: also the main fields of each certificate
- `-json`: the full result as JSON, as the API returns it
- `-pem`: only the certificates the server sent, as PEM, e.g. for cerxplorer
- `-check`: exit 1 when the chain is not trusted, the name does not match, a
  certificate is expired or a chain link is broken

Exit codes: 0 ok, 1 the input was wrong (target, DNS server, extra CA
content), the connection failed or `-check` found problems, 2 usage error
(also a `-ca` file that cannot be read).

## Web UI

- type the target (and a server name or DNS server if needed), then **Connect** or Enter
- each tab holds one target, its settings and results; **+** opens a new tab,
  × closes one; a tab is named after its target once connected; double-click
  a tab to give it your own name
- **Test each TLS version**: the TLS versions row and the Protocol check list
  every version the server accepts
- **STARTTLS**: auto picks it by port; choose a protocol for other ports, or
  none for direct TLS
- **Extra CA**: paste CA certificates to trust besides the system's, e.g.
  your company's root; kept for further probes until Clear
- the Connection section lists the TLS parameters and the checks; below it
  the chain table and one card per certificate, each with its PEM and Copy
- **Open in cerxplorer** (on the Chain heading) opens the chain as shown in
  cerxplorer, in a new browser tab, to save or export it there

## API

`POST /api/sslxplorer/probe` with `{"target": "example.com:443", "sni":
"…", "dns": "10.0.0.53", "ca": "-----BEGIN CERTIFICATE-----…", "starttls":
"smtp", "versions": true, "timeoutSec": 10}` (all but `target` optional)
returns `{target, dns, resolved, address, starttls, sni, protocol, cipher, alpn, ocspStapled, handshakeMs, checks, extraCAs,
versions,
clientCAs, certs, error}`; `certs` are cerxplorer's certificate records; the
root added from the trust store has `source` `trust store`, one from the
extra CAs `extra CA`.

## Details

### What is checked

- **Trust** uses this system's trust store (on Linux the CA bundle files,
  e.g. `/etc/pki/tls/certs/ca-bundle.crt` or `/etc/ssl/certs`), the
  certificates the server sent as intermediates, and the current time. An
  expired certificate, a missing intermediate or a private CA all show up
  here, with Go's reason. Extra CAs are trusted besides the system's, for
  that probe only; any certificate given counts as a trust anchor, also an
  intermediate.
- **Name** checks the leaf against the SNI sent, or against the IP address
  when there is no SNI (an IP SAN).
- **Protocol** is the version the server chose. dvool offers TLS 1.0 to 1.3,
  so a server that still picks 1.0 or 1.1 is visible.
- The chain table checks the order as sent: a server that sends its chain in
  the wrong order, an unrelated certificate, or the root after all is shown
  as it is, even when the trust check passes (Go and browsers reorder
  chains; other clients may not).

### What it does not do

- STARTTLS only for SMTP, IMAP, POP3, FTP, LDAP and PostgreSQL (not MySQL,
  XMPP or others)
- no SSL 3.0 and only the cipher suites Go implements: a server that accepts
  nothing newer closes the connection during the handshake, shown as "the
  server closed the connection"
- no list of the cipher suites the server accepts: Go can offer only some
  (no DHE, export or NULL suites, and the TLS 1.3 ones always together), so
  such a list would miss the weak ones. Protocol versions can be tested
  (`-versions`).
- no client certificate: dvool never sends one. A server that requires one
  (mutual TLS) ends the handshake; the chain it sent before that, the checks
  and the CA names it accepts are still shown, and the refusal is a warning
  on the Client certificate check, not an error (exit 0, also with
  `-check`). In TLS 1.3 the server refuses only after the handshake,
  so dvool waits up to 1 s for that answer; no answer means the client
  certificate was optional (shown neutral, not as a problem).
- no proxy: it connects directly

### TLS versions

With the version test, after the main handshake dvool connects once more
for each TLS version it did not negotiate, offering only that version. A
version counts as accepted when the server sends its certificate in it (so
a server that requires a client certificate still counts). One that could
not be tested (connection failed, timed out) is marked `?` and named in the
Protocol check. These connections have their own timeout, the same as the
main one.

### STARTTLS

Before the TLS handshake dvool plays the protocol's opening, like
`openssl s_client -starttls`, and nothing after it (no login, no mail):

- SMTP: greeting, `EHLO dvool` (the server must offer STARTTLS), `STARTTLS`
- IMAP: greeting, `a1 STARTTLS`; POP3: greeting, `STLS`; FTP: greeting,
  `AUTH TLS`
- LDAP: the StartTLS extended request (OID `1.3.6.1.4.1.1466.20037`)
- PostgreSQL: the SSLRequest message; `N` means the server has no TLS

A refusal shows the server's reply. A server that never greets is often a
direct TLS port: choose STARTTLS none. ALPN is not offered with STARTTLS.

## Limits

- one connection per request (up to 4 with the version test); resolving,
  connecting and the handshake together have 10 s by default, at most 30 s
  (the version test as much again)
- names in this system's hosts file (`/etc/hosts`) resolve from there, also
  with a DNS server given; the DNS server must be an IP address
- the addresses are tried one after another, IPv4 first
- the connection is closed right after the handshake; no HTTP request is
  made
