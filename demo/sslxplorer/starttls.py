#!/usr/bin/env python3
"""STARTTLS demo endpoints for sslxplorer (serve.sh starts it).

    127.0.0.1:9448  SMTP: greeting, EHLO offers STARTTLS, then TLS
    127.0.0.1:9449  PostgreSQL: SSLRequest answered 'S', then TLS

Only the plain-text part before TLS and the handshake are played; after the
handshake the connection is closed. Uses the demo certificates in local/
(leaf + intermediate). Standard library only; runs until killed.
"""

import os
import socket
import ssl
import sys
import threading

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "local")


def context():
    chain = os.path.join(HERE, "leaf-chain.pem")
    with open(chain, "w") as out:
        for name in ("leaf.pem", "int.pem"):
            with open(os.path.join(HERE, name)) as f:
                out.write(f.read())
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(chain, os.path.join(HERE, "leaf.key"))
    return ctx


def smtp(conn):
    f = conn.makefile("rb")
    conn.sendall(b"220 smtp.dvool.demo ESMTP demo\r\n")
    f.readline()  # EHLO
    conn.sendall(b"250-smtp.dvool.demo\r\n250-PIPELINING\r\n250 STARTTLS\r\n")
    if f.readline().strip().upper() != b"STARTTLS":
        return False
    conn.sendall(b"220 go ahead\r\n")
    return True


def postgres(conn):
    req = b""
    while len(req) < 8:
        chunk = conn.recv(8 - len(req))
        if not chunk:
            return False
        req += chunk
    conn.sendall(b"S")
    return True


def serve(port, script, ctx):
    ln = socket.create_server(("127.0.0.1", port))
    while True:
        conn, _ = ln.accept()
        threading.Thread(target=handle, args=(conn, script, ctx), daemon=True).start()


def handle(conn, script, ctx):
    try:
        conn.settimeout(10)
        if script(conn):
            with ctx.wrap_socket(conn, server_side=True):
                pass
    except (OSError, ssl.SSLError):
        pass
    finally:
        conn.close()


def main():
    ctx = context()
    for port, script in ((9448, smtp), (9449, postgres)):
        threading.Thread(target=serve, args=(port, script, ctx), daemon=True).start()
    threading.Event().wait()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
