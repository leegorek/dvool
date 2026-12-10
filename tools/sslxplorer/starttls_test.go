package sslxplorer

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"strings"
	"testing"
)

func TestPickStartTLS(t *testing.T) {
	for _, tc := range []struct{ choice, port, proto, outPort string }{
		{"", "", "", "443"},
		{"", "25", "smtp", "25"},
		{"auto", "587", "smtp", "587"},
		{"auto", "993", "", "993"},
		{"", "5432", "postgres", "5432"},
		{"none", "25", "", "25"},
		{"none", "", "", "443"},
		{"smtp", "", "smtp", "25"},
		{" LDAP ", "10389", "ldap", "10389"},
		{"imap", "", "imap", "143"},
	} {
		proto, port, err := pickStartTLS(tc.choice, tc.port)
		if err != nil || proto != tc.proto || port != tc.outPort {
			t.Errorf("pickStartTLS(%q, %q) = %q, %q, %v; want %q, %q", tc.choice, tc.port, proto, port, err, tc.proto, tc.outPort)
		}
	}
	if _, _, err := pickStartTLS("xmpp", ""); err == nil || !strings.Contains(err.Error(), "smtp, imap") {
		t.Errorf("unknown protocol: %v", err)
	}
}

// starttlsServer runs a server that plays script (the plain-text part) on
// each connection and, when it returns true, does a TLS handshake with an
// httptest certificate for example.com. It returns the address and roots
// that trust the certificate.
func starttlsServer(t *testing.T, script func(c net.Conn, r *bufio.Reader) bool) (string, *x509.CertPool) {
	t.Helper()
	srv := tlsServer(t, nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if script(c, bufio.NewReader(c)) {
					tls.Server(c, srv.TLS).Handshake()
				}
			}()
		}
	}()
	return ln.Addr().String(), trusting(srv)
}

// expect reads one line and reports whether it is want.
func expect(r *bufio.Reader, want string) bool {
	line, err := r.ReadString('\n')
	return err == nil && strings.TrimRight(line, "\r\n") == want
}

func say(c net.Conn, s string) { io.WriteString(c, s) }

// ldapOK and ldapRefused are ExtendedResponses: result 0, and result 2
// (protocolError) with the message "nope".
var (
	ldapOK      = []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00}
	ldapRefused = []byte{0x30, 0x10, 0x02, 0x01, 0x01, 0x78, 0x0b, 0x0a, 0x01, 0x02, 0x04, 0x00, 0x04, 0x04, 'n', 'o', 'p', 'e'}
)

// readExact reports whether the next bytes from r are want.
func readExact(r io.Reader, want []byte) bool {
	got := make([]byte, len(want))
	_, err := io.ReadFull(r, got)
	return err == nil && bytes.Equal(got, want)
}

var starttlsScripts = map[string]func(c net.Conn, r *bufio.Reader) bool{
	"smtp": func(c net.Conn, r *bufio.Reader) bool {
		say(c, "220 mx.test ESMTP\r\n")
		if !expect(r, "EHLO dvool") {
			return false
		}
		say(c, "250-mx.test\r\n250-PIPELINING\r\n250 STARTTLS\r\n")
		if !expect(r, "STARTTLS") {
			return false
		}
		say(c, "220 go ahead\r\n")
		return true
	},
	"imap": func(c net.Conn, r *bufio.Reader) bool {
		say(c, "* OK IMAP ready\r\n")
		if !expect(r, "a1 STARTTLS") {
			return false
		}
		say(c, "* CAPABILITY IMAP4rev1\r\na1 OK begin TLS\r\n")
		return true
	},
	"pop3": func(c net.Conn, r *bufio.Reader) bool {
		say(c, "+OK POP3 ready\r\n")
		if !expect(r, "STLS") {
			return false
		}
		say(c, "+OK begin TLS\r\n")
		return true
	},
	"ftp": func(c net.Conn, r *bufio.Reader) bool {
		say(c, "220-welcome\r\n220 ready\r\n")
		if !expect(r, "AUTH TLS") {
			return false
		}
		say(c, "234 AUTH TLS ok\r\n")
		return true
	},
	"ldap": func(c net.Conn, r *bufio.Reader) bool {
		if !readExact(r, ldapStartTLS) {
			return false
		}
		c.Write(ldapOK)
		return true
	},
	"postgres": func(c net.Conn, r *bufio.Reader) bool {
		if !readExact(r, pgSSLRequest) {
			return false
		}
		say(c, "S")
		return true
	},
}

func TestProbeStartTLS(t *testing.T) {
	for _, proto := range StartTLSProtocols {
		addr, roots := starttlsServer(t, starttlsScripts[proto])
		res := probe(context.Background(), Request{Target: addr, SNI: "example.com", StartTLS: proto}, roots)
		if res.Error != "" {
			t.Errorf("%s: %s", proto, res.Error)
			continue
		}
		if res.StartTLS != proto || res.Protocol == "" || res.ALPN != "" || len(res.Certs) != 1 {
			t.Errorf("%s: starttls %q protocol %q alpn %q certs %d", proto, res.StartTLS, res.Protocol, res.ALPN, len(res.Certs))
		}
		check(t, res, checkTrust, "ok", "Trusted")
	}
}

func TestProbeStartTLSRefused(t *testing.T) {
	for proto, tc := range map[string]struct {
		script func(c net.Conn, r *bufio.Reader) bool
		want   string
	}{
		"smtp": {func(c net.Conn, r *bufio.Reader) bool {
			say(c, "220 mx.test\r\n")
			expect(r, "EHLO dvool")
			say(c, "250-mx.test\r\n250 PIPELINING\r\n")
			return false
		}, "STARTTLS (smtp) failed: the server does not offer STARTTLS"},
		"ftp": {func(c net.Conn, r *bufio.Reader) bool {
			say(c, "220 ready\r\n")
			expect(r, "AUTH TLS")
			say(c, "502 not implemented\r\n")
			return false
		}, "STARTTLS (ftp) failed: the server said: 502 not implemented"},
		"imap": {func(c net.Conn, r *bufio.Reader) bool {
			say(c, "* OK ready\r\n")
			expect(r, "a1 STARTTLS")
			say(c, "a1 BAD unknown command\r\n")
			return false
		}, "STARTTLS (imap) failed: the server said: a1 BAD unknown command"},
		"pop3": {func(c net.Conn, r *bufio.Reader) bool {
			say(c, "-ERR go away\r\n")
			return false
		}, "STARTTLS (pop3) failed: the server said: -ERR go away"},
		"ldap": {func(c net.Conn, r *bufio.Reader) bool {
			readExact(r, ldapStartTLS)
			c.Write(ldapRefused)
			return false
		}, "STARTTLS (ldap) failed: the server said: LDAP result 2 nope"},
		"postgres": {func(c net.Conn, r *bufio.Reader) bool {
			readExact(r, pgSSLRequest)
			say(c, "N")
			return false
		}, "STARTTLS (postgres) failed: the server does not support TLS"},
	} {
		addr, roots := starttlsServer(t, tc.script)
		res := probe(context.Background(), Request{Target: addr, StartTLS: proto}, roots)
		if res.Error != tc.want || res.Address == "" {
			t.Errorf("%s: error %q address %q; want %q", proto, res.Error, res.Address, tc.want)
		}
	}
}

// TestProbeStartTLSSilent: a server that never greets times out.
func TestProbeStartTLSSilent(t *testing.T) {
	addr, roots := starttlsServer(t, func(c net.Conn, r *bufio.Reader) bool {
		r.ReadByte() // until the client gives up
		return false
	})
	res := probe(context.Background(), Request{Target: addr, StartTLS: "smtp", TimeoutSec: 1}, roots)
	if res.Error != "STARTTLS (smtp) failed: timed out waiting for the server (a direct TLS port? then STARTTLS none)" {
		t.Errorf("error %q", res.Error)
	}
}
