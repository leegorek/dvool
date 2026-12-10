// Package sslxplorer connects to a TLS endpoint (host:port) and reports
// what it presents: protocol, cipher, ALPN, the certificate chain and
// whether it is trusted by this system and valid for the name, like
// `openssl s_client -showcerts`.
package sslxplorer

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/leegorek/dvool/tools/cerxplorer"
)

// defaultTimeout bounds one probe: connecting and the TLS handshake.
const defaultTimeout = 10 * time.Second

// maxTimeout caps the timeout a request may ask for, so a probe ends well
// before the server's own response timeout (60 s).
const maxTimeout = 30 * time.Second

// Request is one probe: the endpoint and, optionally, the server name to
// send (SNI) and the timeout.
type Request struct {
	// Target is "host", "host:port", "[IPv6]:port" or a URL such as
	// "https://host:8443/path"; the port defaults to 443.
	Target string `json:"target"`
	// SNI is the server name sent in the handshake and checked against the
	// certificate; empty means the target's host (none for an IP address).
	SNI string `json:"sni,omitempty"`
	// TimeoutSec bounds resolving, connecting and the handshake; 0 means
	// 10 s.
	TimeoutSec int `json:"timeoutSec,omitempty"`
	// DNS is the DNS server ("IP" or "IP:port", port 53 by default) that
	// resolves the target's host; empty means this system's resolver.
	DNS string `json:"dns,omitempty"`
	// CA holds extra CA certificates to trust besides this system's trust
	// store, for this probe only: PEM, base64 DER or a PKCS#7 bundle, as
	// cerxplorer reads them.
	CA string `json:"ca,omitempty"`
	// StartTLS is the plain-text protocol to speak before the TLS handshake:
	// smtp, imap, pop3, ftp, ldap or postgres; "none" for direct TLS; empty
	// or "auto" picks it by port (25, 587, 143, 110, 21, 389, 5432).
	StartTLS string `json:"starttls,omitempty"`
	// Versions also tests each TLS version (1.0 to 1.3) with a handshake of
	// its own: up to 3 more connections, with their own timeout.
	Versions bool `json:"versions,omitempty"`
}

// Result is what the endpoint presented. Certs are the certificates the
// server sent, in its order, plus the root that completes the chain, if it
// was not sent: from this system's trust store (source "trust store") or
// one of the extra CAs (source "extra CA").
type Result struct {
	Target      string                `json:"target"`             // host:port connected to
	DNS         string                `json:"dns,omitempty"`      // DNS server asked (IP:port); "" = the system resolver
	Resolved    []string              `json:"resolved,omitempty"` // addresses the host resolved to (sorted); none for an IP target
	Address     string                `json:"address,omitempty"`  // IP:port that answered
	StartTLS    string                `json:"starttls,omitempty"` // protocol spoken before the handshake, "" for direct TLS
	SNI         string                `json:"sni,omitempty"`      // server name sent, "" for none
	Protocol    string                `json:"protocol,omitempty"`
	Cipher      string                `json:"cipher,omitempty"`
	ALPN        string                `json:"alpn,omitempty"` // negotiated protocol, e.g. "h2"
	OCSPStapled bool                  `json:"ocspStapled"`
	HandshakeMS int64                 `json:"handshakeMs"`
	Checks      []cerxplorer.Check    `json:"checks,omitempty"`
	ExtraCAs    []string              `json:"extraCAs,omitempty"`  // names of the extra CAs given, trusted besides the system's
	Versions    []VersionResult       `json:"versions,omitempty"`  // with Request.Versions: each TLS version, accepted or not
	ClientCAs   []string              `json:"clientCAs,omitempty"` // CAs the server accepts client certificates from, when it asked for one
	Certs       []cerxplorer.CertInfo `json:"certs,omitempty"`
	Error       string                `json:"error,omitempty"`

	sent []*x509.Certificate // the chain as sent, for -pem
}

// Check names, in the order they are listed.
const (
	checkTrust    = "Trust"
	checkName     = "Name"
	checkProtocol = "Protocol"
	checkClient   = "Client certificate"
)

// maxClientCAs caps the CA names listed from a client certificate request.
const maxClientCAs = 32

// refusalWait is how long a TLS 1.3 server that asked for a client
// certificate gets to refuse the empty one.
const refusalWait = time.Second

// awaitRefusal reads once from a TLS 1.3 connection whose server asked for
// a client certificate: an alert or a close means it required one; nothing
// within refusalWait (the server waits for a request) means it was
// optional.
func awaitRefusal(ctx context.Context, conn *tls.Conn) error {
	deadline := time.Now().Add(refusalWait)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	conn.SetReadDeadline(deadline)
	var b [1]byte
	_, err := conn.Read(b[:])
	var ne net.Error
	if err == nil || errors.As(err, &ne) && ne.Timeout() {
		return nil
	}
	if errors.Is(err, io.EOF) {
		return errors.New("the server closed the connection")
	}
	return err
}

// caNames turns the DER names of a client certificate request into
// readable distinguished names, at most maxClientCAs.
func caNames(raw [][]byte) []string {
	var out []string
	for _, der := range raw {
		if len(out) == maxClientCAs {
			out = append(out, fmt.Sprintf("… and %d more", len(raw)-maxClientCAs))
			break
		}
		var rdn pkix.RDNSequence
		if rest, err := asn1.Unmarshal(der, &rdn); err != nil || len(rest) > 0 {
			out = append(out, "(unreadable name)")
			continue
		}
		var n pkix.Name
		n.FillFromRDNSequence(&rdn)
		out = append(out, n.String())
	}
	return out
}

// clientCertCheck reports a client certificate request: a warning when the
// server ended the handshake without one (refused, the reason; the endpoint
// itself is fine, dvool just has no certificate to send), else "info"
// (neutral: the server just asks).
func clientCertCheck(refused error, cas int) cerxplorer.Check {
	which := "any CA"
	if cas > 0 {
		which = "the CAs listed"
	}
	if refused != nil {
		return cerxplorer.Check{Name: checkClient, Status: "warn",
			Result: "Required (mutual TLS): the server asks for one from " + which + " and ends the handshake without it (" + dialError(refused) + "); dvool sends none"}
	}
	return cerxplorer.Check{Name: checkClient, Status: "info",
		Result: "Optional: the server asks for one from " + which + ", but also accepts connections without it"}
}

// Probe connects to the request's target with the system's trust store.
func Probe(ctx context.Context, r Request) Result {
	return probe(ctx, r, nil)
}

// probe is Probe with the roots to verify against; nil means the system's.
func probe(ctx context.Context, r Request, roots *x509.CertPool) Result {
	res := probeOnce(ctx, r, roots)
	if r.Versions {
		res = withVersions(ctx, res, requestTimeout(r))
	}
	return res
}

// requestTimeout is the request's timeout: default 10 s, at most maxTimeout.
func requestTimeout(r Request) time.Duration {
	if r.TimeoutSec > 0 {
		return min(time.Duration(r.TimeoutSec)*time.Second, maxTimeout)
	}
	return defaultTimeout
}

// probeOnce is the main probe: one connection and handshake.
func probeOnce(ctx context.Context, r Request, roots *x509.CertPool) Result {
	host, port, err := parseTarget(r.Target)
	if err != nil {
		return Result{Target: strings.TrimSpace(r.Target), Error: err.Error()}
	}
	proto, port, err := pickStartTLS(r.StartTLS, port)
	if err != nil {
		return Result{Target: strings.TrimSpace(r.Target), Error: err.Error()}
	}
	target := net.JoinHostPort(host, port)
	res := Result{Target: target, StartTLS: proto}

	// Extra CAs are read before connecting, so a bad one fails fast.
	extra, err := parseCA(r.CA)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	if len(extra) > 0 {
		if roots, err = withExtra(roots, extra); err != nil {
			res.Error = err.Error()
			return res
		}
		for _, c := range extra {
			res.ExtraCAs = append(res.ExtraCAs, rootName(c))
		}
	}

	sni := strings.TrimSpace(r.SNI)
	if sni == "" && net.ParseIP(host) == nil {
		sni = host
	}
	if strings.ContainsAny(sni, " \t\r\n/:") {
		res.Error = fmt.Sprintf("server name %q is not a host name", sni)
		return res
	}
	res.SNI = sni

	ctx, cancel := context.WithTimeout(ctx, requestTimeout(r))
	defer cancel()

	addrs := []string{target}
	if strings.TrimSpace(r.DNS) != "" {
		if res.DNS, err = parseDNS(r.DNS); err != nil {
			res.Error = err.Error()
			return res
		}
	}
	if net.ParseIP(host) == nil { // an IP target needs no lookup
		if res.Resolved, err = lookup(ctx, res.DNS, host); err != nil {
			via := res.DNS
			if via == "" {
				via = "the system resolver"
			}
			res.Error = fmt.Sprintf("could not resolve %s via %s: %s", host, via, err)
			return res
		}
		addrs = addrs[:0]
		for _, ip := range res.Resolved {
			addrs = append(addrs, net.JoinHostPort(ip, port))
		}
	}

	raw, err := dial(ctx, addrs)
	if err != nil {
		res.Error = "could not connect: " + dialError(err)
		return res
	}
	defer raw.Close()
	res.Address = raw.RemoteAddr().String()
	if proto != "" {
		dl, _ := ctx.Deadline()
		if err := startTLS(raw, proto, dl); err != nil {
			res.Error = err.Error()
			return res
		}
	}
	alpn := []string{"h2", "http/1.1"}
	if proto != "" {
		alpn = nil // not HTTP
	}

	// The chain is verified below, after the handshake, so that an
	// untrusted or mismatched certificate is still shown. It is kept as
	// soon as it arrives (sent), so that a handshake the server ends later,
	// e.g. for want of a client certificate, still shows it.
	var asked *tls.CertificateRequestInfo
	conn := tls.Client(raw, &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10, // to see (and flag) old servers
		NextProtos:         alpn,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			for _, der := range rawCerts {
				if c, err := x509.ParseCertificate(der); err == nil {
					res.sent = append(res.sent, c)
				}
			}
			return nil
		},
		// A server that asks for a client certificate gets none: dvool
		// has none to give, and only reports that it was asked.
		GetClientCertificate: func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			asked = cri
			return &tls.Certificate{}, nil
		},
	})
	start := time.Now()
	err = conn.HandshakeContext(ctx)
	res.HandshakeMS = time.Since(start).Milliseconds()
	if err == nil && asked != nil && conn.ConnectionState().Version == tls.VersionTLS13 {
		// In TLS 1.3 the client's handshake is done before the server
		// has looked at the (empty) client certificate; a server that
		// requires one says so in its next message.
		err = awaitRefusal(ctx, conn)
	}
	st := conn.ConnectionState()
	conn.Close()

	if st.Version != 0 {
		res.Protocol = tls.VersionName(st.Version)
	}
	if st.CipherSuite != 0 {
		res.Cipher = tls.CipherSuiteName(st.CipherSuite)
	}
	res.ALPN = st.NegotiatedProtocol
	res.OCSPStapled = len(st.OCSPResponse) > 0
	if err != nil && (asked == nil || len(res.sent) == 0) {
		// A refusal for want of a client certificate is the client
		// certificate check's warning, not an error: the chain was sent.
		res.Error = "TLS handshake failed: " + handshakeError(err)
		if asked != nil {
			res.Error = "TLS handshake failed: the server requires a client certificate (" + dialError(err) + ")"
		}
		if len(res.sent) == 0 {
			res.HandshakeMS = 0
			return res
		}
	}
	if len(res.sent) == 0 {
		res.Error = "the server sent no certificate"
		return res
	}

	name := sni
	if name == "" {
		name = host
	}
	trust, root := verify(res.sent, roots, extra)
	res.Checks = []cerxplorer.Check{trust, nameCheck(res.sent[0], name)}
	if st.Version != 0 {
		res.Checks = append(res.Checks, protocolCheck(st.Version))
	}
	if asked != nil {
		res.ClientCAs = caNames(asked.AcceptableCAs)
		res.Checks = append(res.Checks, clientCertCheck(err, len(res.ClientCAs)))
	}

	certs := res.sent
	if root != nil {
		certs = append(append([]*x509.Certificate{}, res.sent...), root)
	}
	res.Certs = cerxplorer.Describe(certs)
	for i := range res.Certs {
		c := &res.Certs[i]
		if i >= len(res.sent) {
			c.Source = "trust store"
			if isExtra(root, extra) {
				c.Source = "extra CA"
			}
		}
		// Describe speaks of an input; here the input is what the server sent.
		// An extra CA is trusted as given, so its own issuer does not matter.
		switch {
		case !strings.HasPrefix(c.Link, "Issuer is not present in this input"):
		case isExtra(certs[i], extra):
			c.Link = "Trusted as an extra CA you gave; its issuer is not needed"
		default:
			c.Link = "Issuer not sent by the server, and not found in this system's trust store"
			if len(extra) > 0 {
				c.Link += " or the extra CAs"
			}
		}
	}
	return res
}

// verify checks that the sent chain leads to a trusted root. It returns the
// root that completes the chain when the server did not send it itself.
func verify(sent []*x509.Certificate, roots *x509.CertPool, extra []*x509.Certificate) (cerxplorer.Check, *x509.Certificate) {
	inter := x509.NewCertPool()
	for _, c := range sent[1:] {
		inter.AddCert(c)
	}
	chains, err := sent[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return cerxplorer.Check{Name: checkTrust, Status: "error", Result: "Not trusted: " + err.Error()}, nil
	}
	chain := chains[0]
	top := chain[len(chain)-1]
	where := " in this system's trust store"
	if isExtra(top, extra) {
		where = ", an extra CA you gave"
	}
	ok := cerxplorer.Check{Name: checkTrust, Status: "ok",
		Result: "Trusted: chains to " + rootName(top) + where}
	for _, c := range sent {
		if c.Equal(top) {
			return ok, nil
		}
	}
	return ok, top
}

// rootName is a root's common name, else its whole subject.
// maxCA caps the extra CA text (Request.CA): enough for a bundle of
// dozens of CA certificates.
const maxCA = 256 << 10

// parseCA reads the extra CAs of a request; none for empty text.
func parseCA(s string) ([]*x509.Certificate, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	if len(s) > maxCA {
		return nil, fmt.Errorf("extra CA: larger than %d KiB", maxCA>>10)
	}
	certs, _, err := cerxplorer.ParseChain(s)
	if err != nil {
		return nil, errors.New("extra CA: " + err.Error())
	}
	if len(certs) == 0 {
		return nil, errors.New("extra CA: no certificate found")
	}
	return certs, nil
}

// withExtra returns a copy of roots (nil: the system's) with the extra CAs
// added, so they are trusted besides the others.
func withExtra(roots *x509.CertPool, extra []*x509.Certificate) (*x509.CertPool, error) {
	if roots == nil {
		sys, err := x509.SystemCertPool()
		if err != nil {
			return nil, errors.New("could not read this system's trust store: " + err.Error())
		}
		roots = sys
	}
	pool := roots.Clone()
	for _, c := range extra {
		pool.AddCert(c)
	}
	return pool, nil
}

// isExtra reports whether c is one of the extra CAs.
func isExtra(c *x509.Certificate, extra []*x509.Certificate) bool {
	for _, e := range extra {
		if c != nil && c.Equal(e) {
			return true
		}
	}
	return false
}

func rootName(c *x509.Certificate) string {
	if c.Subject.CommonName != "" {
		return c.Subject.CommonName
	}
	return c.Subject.String()
}

// nameCheck checks that the leaf is valid for name (a DNS name or IP).
func nameCheck(leaf *x509.Certificate, name string) cerxplorer.Check {
	if err := leaf.VerifyHostname(name); err != nil {
		var names []string
		names = append(names, leaf.DNSNames...)
		for _, ip := range leaf.IPAddresses {
			names = append(names, ip.String())
		}
		got := "has no names (SANs)"
		if len(names) > 0 {
			got = "is for " + strings.Join(names, ", ")
		}
		return cerxplorer.Check{Name: checkName, Status: "error",
			Result: fmt.Sprintf("Does not match %s: the certificate %s", name, got)}
	}
	return cerxplorer.Check{Name: checkName, Status: "ok", Result: "Matches " + name}
}

// protocolCheck flags TLS versions older than 1.2.
func protocolCheck(v uint16) cerxplorer.Check {
	name := tls.VersionName(v)
	if v < tls.VersionTLS12 {
		return cerxplorer.Check{Name: checkProtocol, Status: "warn", Result: name + " is outdated: TLS 1.2 or newer is expected"}
	}
	return cerxplorer.Check{Name: checkProtocol, Status: "ok", Result: name}
}

// dial connects to the first of addrs that answers. Like net.Dialer with
// several addresses, each attempt gets an equal share of the time left, so
// one that hangs does not use up the timeout. When several fail, the error
// lists each address with its reason.
func dial(ctx context.Context, addrs []string) (net.Conn, error) {
	var d net.Dialer
	var err error
	var failed []string
	for i, a := range addrs {
		actx := ctx
		if dl, ok := ctx.Deadline(); ok && i < len(addrs)-1 {
			var cancel context.CancelFunc
			actx, cancel = context.WithTimeout(ctx, time.Until(dl)/time.Duration(len(addrs)-i))
			defer cancel()
		}
		var c net.Conn
		if c, err = d.DialContext(actx, "tcp", a); err == nil {
			return c, nil
		}
		failed = append(failed, a+": "+shortDialError(err))
		if ctx.Err() != nil {
			break
		}
	}
	if len(failed) > 1 {
		// Each address failed on its own: say why for each, not only the
		// last (e.g. IPv4 timed out, then IPv6 is unreachable).
		return nil, errors.New(strings.Join(failed, "; "))
	}
	return nil, err
}

// shortDialError is one address's failure: "timed out", or the system's
// reason without Go's "dial tcp <addr>:" prefix.
func shortDialError(err error) string {
	if msg := dialError(err); msg == "timed out" {
		return msg
	}
	var oe *net.OpError
	if errors.As(err, &oe) && oe.Err != nil {
		return oe.Err.Error()
	}
	return err.Error()
}

// parseDNS checks a DNS server given as "IP", "IP:port" or "[IPv6]:port"
// and returns it as IP:port (port 53 by default). A host name is refused:
// it would need a DNS server itself.
func parseDNS(s string) (string, error) {
	s = strings.TrimSpace(s)
	host, port := s, "53"
	if h, p, err := net.SplitHostPort(s); err == nil {
		host, port = h, p
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return "", fmt.Errorf("DNS server %q is not an IP address (IP or IP:port)", s)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("DNS server port %q is not a number from 1 to 65535", port)
	}
	return net.JoinHostPort(ip.String(), port), nil
}

// lookup asks the DNS server (IP:port), or the system resolver when server
// is empty, for host's IPv4 and IPv6 addresses. Go's resolver answers names
// listed in this system's hosts file itself either way.
func lookup(ctx context.Context, server, host string) ([]string, error) {
	r := net.DefaultResolver
	if server != "" {
		r = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, server)
			},
		}
	}
	ips, err := r.LookupIPAddr(ctx, host)
	if err != nil {
		// DNSError names the system's server, not ours: keep only the reason.
		var de *net.DNSError
		if errors.As(err, &de) {
			if de.IsTimeout {
				return nil, errors.New("timed out")
			}
			return nil, errors.New(de.Err)
		}
		return nil, errors.New(dialError(err))
	}
	return sortIPs(ips), nil
}

// sortIPs orders addresses numerically, IPv4 before IPv6, so the same
// answer always reads (and is dialed) in the same order.
func sortIPs(ips []net.IPAddr) []string {
	addrs := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if a, ok := netip.AddrFromSlice(ip.IP); ok {
			addrs = append(addrs, a.Unmap())
		}
	}
	slices.SortFunc(addrs, netip.Addr.Compare)
	out := make([]string, len(addrs))
	for i, a := range addrs {
		out[i] = a.String()
	}
	return out
}

// handshakeError explains a failed handshake. A server that just closes
// the connection (EOF) often speaks only old SSL/TLS versions or ciphers
// that Go does not offer.
func handshakeError(err error) string {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "the server closed the connection (it may accept only SSL/TLS versions or ciphers that dvool does not offer)"
	}
	return dialError(err)
}

// dialError shortens Go's network errors: the deadline is the timeout.
func dialError(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "timed out"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timed out"
	}
	return err.Error()
}

// parseTarget splits a target into host and port ("" when not given; the
// caller picks the default, see pickStartTLS). It accepts
// "host", "host:port", "[IPv6]:port", a bare IPv6 address and URLs
// ("https://host:8443/path"); a path without a scheme ("host/path") is
// dropped too.
func parseTarget(s string) (host, port string, err error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", "", errors.New("no target: give a host, host:port or URL")
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", "", fmt.Errorf("%q is not a valid URL", s)
		}
		s = u.Host
	} else if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	if h, p, err := net.SplitHostPort(s); err == nil {
		host, port = h, p
	} else if ip := net.ParseIP(strings.Trim(s, "[]")); ip != nil {
		host, port = ip.String(), ""
	} else {
		host, port = s, ""
	}
	if host == "" || strings.ContainsAny(host, " \t\r\n:[]@") && net.ParseIP(host) == nil || len(host) > 253 {
		return "", "", fmt.Errorf("%q is not a host name or IP address", host)
	}
	if n, err := strconv.Atoi(port); port != "" && (err != nil || n < 1 || n > 65535) {
		return "", "", fmt.Errorf("port %q is not a number from 1 to 65535", port)
	}
	return host, port, nil
}

// Problems lists what -check fails on: a failed connection, error checks
// (untrusted, wrong name), and the certificates' own problems (expired,
// broken chain link).
func (r Result) Problems() []string {
	if r.Error != "" {
		return []string{r.Error}
	}
	var out []string
	for _, c := range r.Checks {
		if c.Status == "error" {
			out = append(out, c.Name+": "+c.Result)
		}
	}
	return append(out, cerxplorer.Result{Certs: r.Certs}.Problems()...)
}
