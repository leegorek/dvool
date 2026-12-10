package sslxplorer

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"strings"
	"testing"
)

// accepted lists the versions a scan accepted, e.g. "TLS 1.2 TLS 1.3".
func accepted(vs []VersionResult) string {
	var out []string
	for _, v := range vs {
		if v.Accepted {
			out = append(out, v.Version)
		}
	}
	return strings.Join(out, " ")
}

func TestProbeVersions(t *testing.T) {
	// Go servers accept TLS 1.2 and 1.3 by default.
	srv := tlsServer(t, nil)
	res := probe(context.Background(), Request{Target: target(srv), SNI: "example.com", Versions: true}, trusting(srv))
	if res.Error != "" || len(res.Versions) != 4 || accepted(res.Versions) != "TLS 1.2 TLS 1.3" {
		t.Fatalf("default server: error %q versions %+v", res.Error, res.Versions)
	}
	check(t, res, checkProtocol, "ok", "Accepts TLS 1.2, TLS 1.3")

	// A server that still accepts TLS 1.0 gets a warning, even though it
	// negotiates TLS 1.3 with a modern client.
	srv = tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS10})
	res = probe(context.Background(), Request{Target: target(srv), SNI: "example.com", Versions: true}, trusting(srv))
	if res.Protocol != "TLS 1.3" || accepted(res.Versions) != "TLS 1.0 TLS 1.1 TLS 1.2 TLS 1.3" {
		t.Fatalf("old server: protocol %q versions %+v", res.Protocol, res.Versions)
	}
	check(t, res, checkProtocol, "warn", "TLS 1.0 and TLS 1.1 are outdated")

	// Without Versions nothing extra is tested.
	res = probe(context.Background(), Request{Target: target(srv), SNI: "example.com"}, trusting(srv))
	if res.Versions != nil {
		t.Errorf("without Versions: %+v", res.Versions)
	}
	check(t, res, checkProtocol, "ok", "TLS 1.3")
}

// TestProbeVersionsClientCert: a server that requires a client certificate
// still counts as accepting the versions it sent its certificate in.
func TestProbeVersionsClientCert(t *testing.T) {
	cas := x509.NewCertPool()
	cas.AddCert(newCA(t, "Client CA"))
	srv := tlsServer(t, &tls.Config{MaxVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: cas})
	res := probe(context.Background(), Request{Target: target(srv), SNI: "example.com", Versions: true}, trusting(srv))
	if accepted(res.Versions) != "TLS 1.2" {
		t.Errorf("versions %+v", res.Versions)
	}
	check(t, res, checkProtocol, "ok", "Accepts TLS 1.2")
}

func TestProbeVersionsStartTLS(t *testing.T) {
	addr, roots := starttlsServer(t, starttlsScripts["smtp"])
	res := probe(context.Background(), Request{Target: addr, SNI: "example.com", StartTLS: "smtp", Versions: true}, roots)
	if res.Error != "" || accepted(res.Versions) != "TLS 1.2 TLS 1.3" {
		t.Errorf("error %q versions %+v", res.Error, res.Versions)
	}
}

func TestVersionsCheck(t *testing.T) {
	for _, tc := range []struct {
		vs           []VersionResult
		status, want string
	}{
		{[]VersionResult{{Version: "TLS 1.0"}, {Version: "TLS 1.1"}, {Version: "TLS 1.2"}, {Version: "TLS 1.3"}}, "error", "Accepts none of TLS 1.0 to 1.3"},
		{[]VersionResult{{Version: "TLS 1.0", Accepted: true}, {Version: "TLS 1.1"}, {Version: "TLS 1.2", Accepted: true}, {Version: "TLS 1.3", Error: "timed out"}}, "warn", "Accepts TLS 1.0, TLS 1.2; TLS 1.0 is outdated: TLS 1.2 or newer is expected; not tested: TLS 1.3 (timed out)"},
		{[]VersionResult{{Version: "TLS 1.0", Error: "timed out"}, {Version: "TLS 1.1", Error: "timed out"}, {Version: "TLS 1.2", Error: "timed out"}, {Version: "TLS 1.3", Error: "timed out"}}, "warn", "No version confirmed; not tested:"},
	} {
		c := versionsCheck(tc.vs)
		if c.Status != tc.status || !strings.HasPrefix(c.Result, tc.want) {
			t.Errorf("versionsCheck = %s %q; want %s %q", c.Status, c.Result, tc.status, tc.want)
		}
	}
}
