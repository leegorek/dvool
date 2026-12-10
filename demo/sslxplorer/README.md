# sslxplorer demo endpoints

```sh
sh demo/sslxplorer/gen.sh     # certificates into demo/sslxplorer/local/ (openssl 3.4+)
sh demo/sslxplorer/serve.sh   # TLS endpoints on 127.0.0.1 until Ctrl+C
dvool sslxplorer 127.0.0.1:9441
```

All endpoints use a private demo root, so **Trust** is always "Not trusted"
(unknown authority, or expired for 9443).
To see the trusted path, give the demo root as an extra CA:
`dvool sslxplorer -ca demo/sslxplorer/local/root.pem 127.0.0.1:9441` (in the
web UI: paste `root.pem` into **Extra trusted CA**). Trust is then ok, and
the root is added with source `extra CA`.

| Endpoint | Sends | Shows |
| --- | --- | --- |
| `127.0.0.1:9441` | leaf + intermediate | the usual chain; Name matches `127.0.0.1` and `localhost` |
| `127.0.0.1:9442` | leaf only | missing intermediate: the leaf's issuer was not sent |
| `127.0.0.1:9443` | expired leaf + intermediate | expired certificate (red), Trust says why |
| `127.0.0.1:9444` | leaf for `other.dvool.demo` | Name does not match |
| `127.0.0.1:9445` | leaf + intermediate + root | root sent too, chain ends at it |
| `127.0.0.1:9446` | leaf + intermediate, asks for a client certificate | mutual TLS: the server ends the handshake, shown as a Client certificate warning with the chain and checks, with the accepted client CA (`dvool Demo Root CA`) |
| `127.0.0.1:9447` | leaf + intermediate, asks for an optional client certificate | Client certificate "Optional", neutral; the handshake works |
| `127.0.0.1:9448` | SMTP greeting, then leaf + intermediate after STARTTLS | STARTTLS with `-starttls smtp` (STARTTLS **SMTP** in the UI) |
| `127.0.0.1:9449` | PostgreSQL SSLRequest, then leaf + intermediate | STARTTLS with `-starttls postgres` |

Try `localhost:9441` (SNI `localhost`), or `127.0.0.1:9441` with the server
name `localhost` in the SNI box. `dev/uicheck.sh sslxplorer` starts
`serve.sh` for the UI scenarios.
