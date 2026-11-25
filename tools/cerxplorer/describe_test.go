package cerxplorer

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

// selfSigned issues a self-signed certificate from tmpl.
func selfSigned(t *testing.T, tmpl *x509.Certificate) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl.SerialNumber = big.NewInt(1)
	tmpl.NotBefore = time.Now().Add(-time.Hour)
	tmpl.NotAfter = time.Now().Add(90 * 24 * time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSelfSigned(t *testing.T) {
	tests := []struct {
		name     string
		tmpl     *x509.Certificate
		position string
		link     string
	}{
		{"root CA", &x509.Certificate{
			Subject: pkix.Name{CommonName: "root"}, IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign,
		}, "Root CA (self-signed)", "Self-signed — chain ends at a root"},
		{"leaf CA:false", &x509.Certificate{
			Subject: pkix.Name{CommonName: "dev.test"}, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageDigitalSignature,
		}, "End-entity (self-signed)", "Self-signed — no issuer needed"},
		{"leaf without basic constraints", &x509.Certificate{
			Subject: pkix.Name{CommonName: "dev.test"},
		}, "End-entity (self-signed)", "Self-signed — no issuer needed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info := Describe([]*x509.Certificate{selfSigned(t, tt.tmpl)})[0]
			if info.Position != tt.position {
				t.Errorf("position = %q, want %q", info.Position, tt.position)
			}
			if !info.LinkOK || info.Link != tt.link {
				t.Errorf("link = %q (ok %v), want %q", info.Link, info.LinkOK, tt.link)
			}
		})
	}
}

func TestSelfSignedFollowedByCert(t *testing.T) {
	leaf := selfSigned(t, &x509.Certificate{Subject: pkix.Name{CommonName: "a.test"}})
	other := selfSigned(t, &x509.Certificate{Subject: pkix.Name{CommonName: "b.test"}})
	info := Describe([]*x509.Certificate{leaf, other})[0]
	if info.LinkOK || info.Link != "Self-signed, but #2 follows it — chain is out of order" {
		t.Errorf("link = %q (ok %v)", info.Link, info.LinkOK)
	}
}
