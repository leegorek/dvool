package sslxplorer

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/leegorek/dvool/tools/cerxplorer"
)

// tlsVersions are the versions tested with Request.Versions, oldest first:
// all that Go can speak (no SSL 3.0).
var tlsVersions = []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13}

// VersionResult is whether the server accepts one TLS version.
type VersionResult struct {
	Version  string `json:"version"`         // e.g. "TLS 1.2"
	Accepted bool   `json:"accepted"`        // the server sent its certificate in this version
	Error    string `json:"error,omitempty"` // set when it could not be tested (connection failed, timed out)
}

// scanVersions tests each TLS version the main probe did not negotiate,
// with one connection each, to the address that answered. A version is
// accepted once the server sends its certificate in it, so a server that
// then wants a client certificate still counts.
func scanVersions(ctx context.Context, res Result, negotiated uint16) []VersionResult {
	var out []VersionResult
	for _, v := range tlsVersions {
		r := VersionResult{Version: tls.VersionName(v)}
		if v == negotiated {
			r.Accepted = true
		} else {
			r.Accepted, r.Error = tryVersion(ctx, res, v)
		}
		out = append(out, r)
	}
	return out
}

// tryVersion makes one handshake offering only version v.
func tryVersion(ctx context.Context, res Result, v uint16) (accepted bool, failure string) {
	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", res.Address)
	if err != nil {
		return false, "could not connect: " + dialError(err)
	}
	defer raw.Close()
	if res.StartTLS != "" {
		dl, _ := ctx.Deadline()
		if err := startTLS(raw, res.StartTLS, dl); err != nil {
			return false, err.Error()
		}
	}
	gotCert := false
	conn := tls.Client(raw, &tls.Config{
		ServerName:         res.SNI,
		InsecureSkipVerify: true,
		MinVersion:         v,
		MaxVersion:         v,
		VerifyPeerCertificate: func([][]byte, [][]*x509.Certificate) error {
			gotCert = true
			return nil
		},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &tls.Certificate{}, nil
		},
	})
	err = conn.HandshakeContext(ctx)
	if err == nil || gotCert {
		return true, ""
	}
	if errors.Is(err, context.DeadlineExceeded) || dialError(err) == "timed out" {
		return false, "timed out"
	}
	return false, "" // refused: an alert or a closed connection
}

// versionsCheck is the Protocol check from a version scan: the accepted
// versions, a warning when TLS 1.0 or 1.1 is among them, and the versions
// that could not be tested.
func versionsCheck(vs []VersionResult) cerxplorer.Check {
	var accepted, old, untested []string
	for i, v := range vs {
		switch {
		case v.Error != "":
			untested = append(untested, v.Version+" ("+v.Error+")")
		case v.Accepted:
			accepted = append(accepted, v.Version)
			if tlsVersions[i] < tls.VersionTLS12 {
				old = append(old, v.Version)
			}
		}
	}
	c := cerxplorer.Check{Name: checkProtocol, Status: "ok"}
	switch {
	case len(accepted) > 0:
		c.Result = "Accepts " + strings.Join(accepted, ", ")
	case len(untested) == 0:
		c.Status, c.Result = "error", "Accepts none of TLS 1.0 to 1.3"
	default:
		c.Status, c.Result = "warn", "No version confirmed"
	}
	if len(old) > 0 {
		c.Status = "warn"
		verb := " is"
		if len(old) > 1 {
			verb = " are"
		}
		c.Result += "; " + strings.Join(old, " and ") + verb + " outdated: TLS 1.2 or newer is expected"
	}
	if len(untested) > 0 {
		c.Result += "; not tested: " + strings.Join(untested, ", ")
	}
	return c
}

// withVersions runs the version scan for a probe that reached the server
// (with its own timeout) and puts its result into the Protocol check.
func withVersions(ctx context.Context, res Result, timeout time.Duration) Result {
	if res.Address == "" || strings.HasPrefix(res.Error, "STARTTLS") {
		return res
	}
	var negotiated uint16
	for _, v := range tlsVersions {
		if tls.VersionName(v) == res.Protocol {
			negotiated = v
		}
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res.Versions = scanVersions(ctx, res, negotiated)
	check := versionsCheck(res.Versions)
	for i := range res.Checks {
		if res.Checks[i].Name == checkProtocol {
			res.Checks[i] = check
			return res
		}
	}
	res.Checks = append(res.Checks, check)
	return res
}
