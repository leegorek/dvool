package sslxplorer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseTarget(t *testing.T) {
	for _, tc := range []struct{ in, host, port string }{
		{"example.com", "example.com", ""},
		{" example.com:8443 ", "example.com", "8443"},
		{"https://example.com/path?q=1", "example.com", ""},
		{"https://example.com:9443/", "example.com", "9443"},
		{"example.com/path", "example.com", ""},
		{"192.0.2.1", "192.0.2.1", ""},
		{"192.0.2.1:636", "192.0.2.1", "636"},
		{"2001:db8::1", "2001:db8::1", ""},
		{"[2001:db8::1]", "2001:db8::1", ""},
		{"[2001:db8::1]:8443", "2001:db8::1", "8443"},
	} {
		host, port, err := parseTarget(tc.in)
		if err != nil || host != tc.host || port != tc.port {
			t.Errorf("parseTarget(%q) = %q, %q, %v; want %q, %q", tc.in, host, port, err, tc.host, tc.port)
		}
	}
	for _, in := range []string{"", "   ", "example.com:0", "example.com:99999", "example.com:https", "a b.com", ":443", "user@host:443", "https://", strings.Repeat("a", 254)} {
		if _, _, err := parseTarget(in); err == nil {
			t.Errorf("parseTarget(%q): want an error", in)
		}
	}
}

// tlsServer starts an HTTPS test server with cfg's certificate and
// versions (httptest's own self-signed one, for example.com and 127.0.0.1,
// when cfg has none).
func tlsServer(t *testing.T, cfg *tls.Config) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	if cfg != nil {
		srv.TLS = cfg
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// trusting is a root pool holding the test server's certificate.
func trusting(srv *httptest.Server) *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return pool
}

func target(srv *httptest.Server) string { return strings.TrimPrefix(srv.URL, "https://") }

func check(t *testing.T, res Result, name, status, want string) {
	t.Helper()
	for _, c := range res.Checks {
		if c.Name == name {
			if c.Status != status || !strings.Contains(c.Result, want) {
				t.Errorf("check %s = %s %q; want %s containing %q", name, c.Status, c.Result, status, want)
			}
			return
		}
	}
	t.Errorf("no check %s in %+v", name, res.Checks)
}

func TestProbeTrusted(t *testing.T) {
	srv := tlsServer(t, nil)
	res := probe(context.Background(), Request{Target: target(srv), SNI: "example.com"}, trusting(srv))
	if res.Error != "" {
		t.Fatal(res.Error)
	}
	check(t, res, checkTrust, "ok", "Trusted")
	check(t, res, checkName, "ok", "Matches example.com")
	check(t, res, checkProtocol, "ok", "TLS 1.3")
	if res.Protocol != "TLS 1.3" || res.Cipher == "" || res.Address == "" || res.SNI != "example.com" {
		t.Errorf("connection fields: %+v", res)
	}
	if len(res.Certs) != 1 || res.Certs[0].Source != "" {
		t.Errorf("certs: want the one sent by the server, got %+v", res.Certs)
	}
	if p := res.Problems(); len(p) != 0 {
		t.Errorf("Problems() = %q; want none", p)
	}
}

func TestProbeUntrustedAndWrongName(t *testing.T) {
	srv := tlsServer(t, nil)
	res := probe(context.Background(), Request{Target: target(srv), SNI: "other.test"}, x509.NewCertPool())
	if res.Error != "" {
		t.Fatal(res.Error)
	}
	check(t, res, checkTrust, "error", "Not trusted")
	check(t, res, checkName, "error", "is for example.com")
	if p := res.Problems(); len(p) != 2 {
		t.Errorf("Problems() = %q; want trust and name", p)
	}
}

func TestProbeIPWithoutSNI(t *testing.T) {
	srv := tlsServer(t, nil)
	res := probe(context.Background(), Request{Target: target(srv)}, trusting(srv))
	if res.SNI != "" {
		t.Errorf("SNI = %q; want none for an IP target", res.SNI)
	}
	check(t, res, checkName, "ok", "Matches 127.0.0.1")
}

// TestProbeAddsRoot: a server that sends only its leaf gets the trusted
// root added at the end, linked and marked as from the trust store.
// rootedServer runs a TLS server whose leaf ("leaf.test") is signed by a
// root ("Test Root") that it does not send.
func rootedServer(t *testing.T) (*httptest.Server, *x509.Certificate) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"leaf.test"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	srv := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}}})
	return srv, ca
}

// rootedLeaf returns the leaf certificate a rootedServer sends.
func rootedLeaf(t *testing.T, srv *httptest.Server) *x509.Certificate {
	t.Helper()
	leaf, err := x509.ParseCertificate(srv.TLS.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func TestProbeAddsRoot(t *testing.T) {
	srv, ca := rootedServer(t)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	res := probe(context.Background(), Request{Target: target(srv), SNI: "leaf.test"}, roots)
	check(t, res, checkTrust, "ok", "chains to Test Root in this system's trust store")
	if len(res.Certs) != 2 || res.Certs[1].Source != "trust store" || res.Certs[1].CommonName != "Test Root" || !res.Certs[0].LinkOK {
		t.Fatalf("certs: want leaf linked to the added root, got %+v", res.Certs)
	}
	if len(res.sent) != 1 {
		t.Errorf("sent = %d certificates; want 1 (the root is not sent)", len(res.sent))
	}
}

// TestProbeExtraCA: a root given as an extra CA makes the chain trusted
// besides an (here empty) system trust store, in each format cerxplorer
// reads; a bad one fails before connecting.
func TestProbeExtraCA(t *testing.T) {
	srv, ca := rootedServer(t)
	other := newCA(t, "Other CA")
	pemOf := func(cs ...*x509.Certificate) string {
		var b strings.Builder
		for _, c := range cs {
			pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
		}
		return b.String()
	}
	for name, in := range map[string]string{
		"PEM":        pemOf(ca),
		"PEM bundle": pemOf(other, ca),
		"base64 DER": base64.StdEncoding.EncodeToString(ca.Raw),
	} {
		res := probe(context.Background(), Request{Target: target(srv), SNI: "leaf.test", CA: in}, x509.NewCertPool())
		if res.Error != "" {
			t.Fatalf("%s: %s", name, res.Error)
		}
		check(t, res, checkTrust, "ok", "chains to Test Root, an extra CA you gave")
		if len(res.Certs) != 2 || res.Certs[1].Source != "extra CA" {
			t.Errorf("%s: certs %+v; want the root added with source \"extra CA\"", name, res.Certs)
		}
		if res.ExtraCAs[len(res.ExtraCAs)-1] != "Test Root" {
			t.Errorf("%s: extraCAs %q", name, res.ExtraCAs)
		}
	}

	// A certificate given as extra CA is trusted as is; its own issuer
	// (here Test Root, not given) is not reported as missing.
	leaf := pemOf(rootedLeaf(t, srv))
	res := probe(context.Background(), Request{Target: target(srv), SNI: "leaf.test", CA: leaf}, x509.NewCertPool())
	check(t, res, checkTrust, "ok", "an extra CA you gave")
	if len(res.Certs) != 1 || res.Certs[0].Link != "Trusted as an extra CA you gave; its issuer is not needed" {
		t.Errorf("leaf as extra CA: certs %+v", res.Certs)
	}

	res = probe(context.Background(), Request{Target: target(srv), SNI: "leaf.test", CA: pemOf(other)}, x509.NewCertPool())
	check(t, res, checkTrust, "error", "Not trusted")
	if len(res.Certs) != 1 || !strings.HasSuffix(res.Certs[0].Link, "or the extra CAs") {
		t.Errorf("unrelated CA: certs %+v", res.Certs)
	}

	for _, bad := range []string{"not a certificate", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", strings.Repeat("A", maxCA+1)} {
		res := probe(context.Background(), Request{Target: "127.0.0.1:1", CA: bad}, nil)
		if !strings.HasPrefix(res.Error, "extra CA:") || res.Address != "" {
			t.Errorf("bad CA %.20q: error %q, address %q", bad, res.Error, res.Address)
		}
	}
}

func TestProbeOldProtocol(t *testing.T) {
	srv := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS11, MaxVersion: tls.VersionTLS11})
	res := probe(context.Background(), Request{Target: target(srv)}, trusting(srv))
	if res.Error != "" {
		t.Skip("TLS 1.1 not available here:", res.Error)
	}
	check(t, res, checkProtocol, "warn", "outdated")
}

func TestProbeErrors(t *testing.T) {
	// a closed port: nothing listens
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := ln.Addr().String()
	ln.Close()
	if res := Probe(context.Background(), Request{Target: closed}); !strings.HasPrefix(res.Error, "could not connect") {
		t.Errorf("closed port: error %q", res.Error)
	}

	// a server that is not TLS: it closes right away
	plain, _ := net.Listen("tcp", "127.0.0.1:0")
	defer plain.Close()
	go func() {
		for {
			c, err := plain.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	if res := Probe(context.Background(), Request{Target: plain.Addr().String()}); !strings.HasPrefix(res.Error, "TLS handshake failed") || res.Address == "" {
		t.Errorf("plain TCP: error %q, address %q", res.Error, res.Address)
	}

	// a server that accepts but never answers: the timeout ends it
	silent, _ := net.Listen("tcp", "127.0.0.1:0")
	defer silent.Close()
	start := time.Now()
	if res := Probe(context.Background(), Request{Target: silent.Addr().String(), TimeoutSec: 1}); res.Error != "TLS handshake failed: timed out" {
		t.Errorf("silent server: error %q", res.Error)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("timeout took %v", d)
	}

	if res := Probe(context.Background(), Request{Target: "bad host"}); res.Error == "" || res.Address != "" {
		t.Errorf("bad target: %+v", res)
	}
	if res := Probe(context.Background(), Request{Target: "example.com", SNI: "a/b"}); !strings.Contains(res.Error, "not a host name") {
		t.Errorf("bad SNI: error %q", res.Error)
	}
}

// TestProbeClientCert: a server that requires a client certificate ends
// the handshake (TLS 1.2) or refuses right after it (TLS 1.3); its chain,
// the checks and the CA names it accepts are still reported, as a warning.
func TestProbeClientCert(t *testing.T) {
	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(newCA(t, "Client Issuing CA"))
	for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		srv := tlsServer(t, &tls.Config{MaxVersion: v, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCAs})
		res := probe(context.Background(), Request{Target: target(srv), SNI: "example.com"}, trusting(srv))
		name := tls.VersionName(v)
		if res.Error != "" {
			t.Errorf("%s: error %q; want only the client certificate warning", name, res.Error)
		}
		if len(res.Certs) != 1 || res.Protocol != name {
			t.Errorf("%s: want the chain and protocol despite the failure, got %d certs, %q", name, len(res.Certs), res.Protocol)
		}
		check(t, res, checkTrust, "ok", "Trusted")
		check(t, res, checkClient, "warn", "Required")
		if p := res.Problems(); len(p) != 0 {
			t.Errorf("%s: Problems() = %q; want none", name, p)
		}
		if len(res.ClientCAs) != 1 || !strings.Contains(res.ClientCAs[0], "Client Issuing CA") {
			t.Errorf("%s: client CAs %q", name, res.ClientCAs)
		}
	}

	srv := tlsServer(t, &tls.Config{ClientAuth: tls.RequestClientCert})
	res := probe(context.Background(), Request{Target: target(srv), SNI: "example.com"}, trusting(srv))
	if res.Error != "" {
		t.Fatalf("optional client certificate: error %q", res.Error)
	}
	check(t, res, checkClient, "info", "Optional: the server asks for one")
}

// newCA makes a self-signed CA certificate named cn.
func newCA(t *testing.T, cn string) *x509.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

// dnsServer answers A queries for name with 127.0.0.1 over UDP, other
// names with NXDOMAIN, and returns its address.
func dnsServer(t *testing.T, name string) string {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := buf[:n]
			i, labels := 12, []string{}
			for i < n && q[i] != 0 && i+1+int(q[i]) < n {
				labels = append(labels, string(q[i+1:i+1+int(q[i])]))
				i += 1 + int(q[i])
			}
			if n < 12 || i+5 > n {
				continue
			}
			qtype := binary.BigEndian.Uint16(q[i+1:])
			resp := append([]byte{}, q[:i+5]...) // header + question
			resp[2], resp[3] = 0x81, 0x80        // response, recursion desired + available
			resp[5], resp[6], resp[7] = 1, 0, 0  // 1 question, no answers yet
			resp[8], resp[9], resp[10], resp[11] = 0, 0, 0, 0
			switch {
			case strings.Join(labels, ".") != name:
				resp[3] |= 3 // NXDOMAIN
			case qtype == 1: // A
				resp[7] = 1
				resp = append(resp, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1)
			}
			pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestParseDNS(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.53":       "10.0.0.53:53",
		" 10.0.0.53:5353": "10.0.0.53:5353",
		"::1":             "[::1]:53",
		"[::1]:53":        "[::1]:53",
	} {
		if got, err := parseDNS(in); err != nil || got != want {
			t.Errorf("parseDNS(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"dns.example.com", "10.0.0.53:0", "10.0.0.53:x", "1.2.3"} {
		if got, err := parseDNS(in); err == nil {
			t.Errorf("parseDNS(%q) = %q; want an error", in, got)
		}
	}
}

func TestSortIPs(t *testing.T) {
	var in []net.IPAddr
	for _, s := range []string{"2001:db8::2", "10.0.0.10", "2001:db8::1", "10.0.0.9", "::ffff:10.0.0.1"} {
		in = append(in, net.IPAddr{IP: net.ParseIP(s)})
	}
	got := strings.Join(sortIPs(in), " ")
	if want := "10.0.0.1 10.0.0.9 10.0.0.10 2001:db8::1 2001:db8::2"; got != want {
		t.Errorf("sortIPs = %q; want %q", got, want)
	}
}

func TestProbeDNS(t *testing.T) {
	srv := tlsServer(t, nil)
	dns := dnsServer(t, "example.com")
	_, port, _ := net.SplitHostPort(target(srv))

	res := probe(context.Background(), Request{Target: "example.com:" + port, DNS: dns}, trusting(srv))
	if res.Error != "" {
		t.Fatal(res.Error)
	}
	if res.DNS != dns || len(res.Resolved) != 1 || res.Resolved[0] != "127.0.0.1" || res.Address != "127.0.0.1:"+port {
		t.Errorf("dns %q resolved %q address %q", res.DNS, res.Resolved, res.Address)
	}
	check(t, res, checkName, "ok", "Matches example.com")

	res = probe(context.Background(), Request{Target: "nosuch.example.com:" + port, DNS: dns}, trusting(srv))
	if want := "could not resolve nosuch.example.com via " + dns + ": no such host"; res.Error != want {
		t.Errorf("unknown name: error %q; want %q", res.Error, want)
	}

	res = probe(context.Background(), Request{Target: target(srv), DNS: dns}, trusting(srv))
	if res.Error != "" || res.Resolved != nil {
		t.Errorf("IP target: want no lookup, got resolved %q error %q", res.Resolved, res.Error)
	}

	res = probe(context.Background(), Request{Target: "localhost:" + port}, trusting(srv))
	if res.Error != "" || res.DNS != "" || len(res.Resolved) == 0 || res.Resolved[0] != "127.0.0.1" || res.Address != "127.0.0.1:"+port {
		t.Errorf("system resolver: dns %q resolved %q address %q error %q", res.DNS, res.Resolved, res.Address, res.Error)
	}

	res = probe(context.Background(), Request{Target: target(srv), DNS: "dns.example.com"}, trusting(srv))
	if !strings.Contains(res.Error, "not an IP address") {
		t.Errorf("bad DNS server: error %q", res.Error)
	}
}

// TestDialErrors: with several addresses each failure is listed; with one,
// Go's error is kept.
func TestDialErrors(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := dial(ctx, []string{"127.0.0.1:1", "127.0.0.1:2"})
	want := "127.0.0.1:1: connect: connection refused; 127.0.0.1:2: connect: connection refused"
	if err == nil || err.Error() != want {
		t.Errorf("two addresses: %v; want %q", err, want)
	}
	if _, err := dial(ctx, []string{"127.0.0.1:1"}); err == nil || !strings.Contains(err.Error(), "dial tcp 127.0.0.1:1") {
		t.Errorf("one address: %v", err)
	}
}

// TestProbeHandshakeEOF: a server that reads the ClientHello and closes
// gets an explanation instead of a bare EOF.
func TestProbeHandshakeEOF(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		c.Read(make([]byte, 4096))
		c.Close()
	}()
	res := Probe(context.Background(), Request{Target: ln.Addr().String()})
	if want := "TLS handshake failed: the server closed the connection"; !strings.HasPrefix(res.Error, want) {
		t.Errorf("error %q; want it to start with %q", res.Error, want)
	}
}
