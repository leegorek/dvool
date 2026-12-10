# sslxplorer demo endpoints

```sh
sh demo/sslxplorer/gen.sh     # certificates into demo/sslxplorer/local/ (openssl 3.4+)
sh demo/sslxplorer/serve.sh   # TLS endpoints on 127.0.0.1 until Ctrl+C
dvool sslxplorer 127.0.0.1:9441
```

All endpoints use a private demo root, so **Trust** is always "Not trusted"
(unknown authority, or expired for 9443).
To see the trusted path, let Go use the demo root as the trust store:
`SSL_CERT_FILE=demo/sslxplorer/local/root.pem dvool sslxplorer 127.0.0.1:9441`
(Trust ok, and the root is added as `trust store`).

| Endpoint | Sends | Shows |
| --- | --- | --- |
| `127.0.0.1:9441` | leaf + intermediate | the usual chain; Name matches `127.0.0.1` and `localhost` |
| `127.0.0.1:9442` | leaf only | missing intermediate: the leaf's issuer was not sent |
| `127.0.0.1:9443` | expired leaf + intermediate | expired certificate (red), Trust says why |
| `127.0.0.1:9444` | leaf for `other.dvool.demo` | Name does not match |
| `127.0.0.1:9445` | leaf + intermediate + root | root sent too, chain ends at it |
| `127.0.0.1:9446` | leaf + intermediate, asks for a client certificate | mutual TLS: the server ends the handshake, shown as a Client certificate warning with the chain and checks, with the accepted client CA (`dvool Demo Root CA`) |
| `127.0.0.1:9447` | leaf + intermediate, asks for an optional client certificate | Client certificate "Optional", neutral; the handshake works |

Try `localhost:9441` (SNI `localhost`), or `127.0.0.1:9441` with the server
name `localhost` in the SNI box. `dev/uicheck.sh sslxplorer` starts
`serve.sh` for the UI scenarios.
