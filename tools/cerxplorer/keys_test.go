package cerxplorer

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestCheckKeys(t *testing.T) {
	c := validChain(t)
	leaf, err := x509.ParseCertificate(c.leafDER)
	if err != nil {
		t.Fatal(err)
	}
	other := validChain(t)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaCert := certFor(t, &rsaKey.PublicKey, rsaKey)
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecCert := certFor(t, &ecKey.PublicKey, ecKey)
	ecDER, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}

	block := func(typ string, b []byte, h map[string]string) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: typ, Headers: h, Bytes: b}))
	}
	pkcs1 := block("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsaKey), nil)
	sec1 := block("EC PRIVATE KEY", ecDER, nil)

	tests := []struct {
		name       string
		in         string
		certs      []*x509.Certificate
		wantKey    string
		wantStatus string
		wantResult string
	}{
		{"PKCS#8 match", c.leafKeyPEM, []*x509.Certificate{leaf}, "EC P-256", "ok", "Matches certificate #1 (leaf.test)"},
		{"PKCS#8 mismatch", other.leafKeyPEM, []*x509.Certificate{leaf}, "EC P-256", "error", "Does not match any certificate"},
		{"PKCS#1 RSA", pkcs1, []*x509.Certificate{leaf, rsaCert}, "RSA 2048 bits", "ok", "Matches certificate #2"},
		{"SEC 1 EC", sec1, []*x509.Certificate{ecCert}, "EC P-384", "ok", "Matches certificate #1"},
		{"base64-wrapped PEM", base64.StdEncoding.EncodeToString([]byte(c.leafKeyPEM)), []*x509.Certificate{leaf}, "EC P-256", "ok", "Matches"},
		{"encrypted PKCS#8", block("ENCRYPTED PRIVATE KEY", []byte{1}, nil), nil, "encrypted", "warn", "Key is encrypted"},
		{"encrypted legacy PEM", block("RSA PRIVATE KEY", []byte{1}, map[string]string{"Proc-Type": "4,ENCRYPTED"}), nil, "encrypted", "warn", "Key is encrypted"},
		{"unreadable", block("PRIVATE KEY", []byte("junk"), nil), nil, "PRIVATE KEY", "error", "Could not read key"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := CheckKeys(tt.in, tt.certs)
			if len(got) != 1 {
				t.Fatalf("got %d keys, want 1", len(got))
			}
			k := got[0]
			if k.Key != tt.wantKey || k.Status != tt.wantStatus || !strings.Contains(k.Result, tt.wantResult) {
				t.Errorf("got %+v, want key %q, status %q, result containing %q", k, tt.wantKey, tt.wantStatus, tt.wantResult)
			}
		})
	}

	if got := CheckKeys(c.leafPEM, []*x509.Certificate{leaf}); len(got) != 0 {
		t.Errorf("input without keys: %+v", got)
	}
	if got := CheckKeys(c.leafKeyPEM+other.leafKeyPEM, []*x509.Certificate{leaf}); len(got) != 2 || got[1].Index != 2 {
		t.Errorf("two keys: %+v", got)
	}
}

// certFor issues a self-signed certificate for pub, signed with key.
func certFor(t *testing.T, pub, key any) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "key.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
