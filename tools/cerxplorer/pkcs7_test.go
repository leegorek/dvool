package cerxplorer

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"testing"
)

var oidData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}

// p7b builds a DER PKCS#7 certificate bundle, as `openssl crl2pkcs7` writes.
func p7b(t *testing.T, certs ...[]byte) []byte {
	t.Helper()
	return p7bWith(t, oidSignedData, &asn1.RawValue{
		Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: bytes.Join(certs, nil),
	})
}

// p7bWith builds a ContentInfo of the given type around a SignedData whose
// certificate bag is bag (nil leaves it out).
func p7bWith(t *testing.T, contentType asn1.ObjectIdentifier, bag *asn1.RawValue) []byte {
	t.Helper()
	marshal := func(v any) []byte {
		b, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	emptySet := marshal(asn1.RawValue{Tag: asn1.TagSet, IsCompound: true})
	body := marshal(1) // version
	body = append(body, emptySet...)
	body = append(body, marshal(struct{ ContentType asn1.ObjectIdentifier }{oidData})...)
	if bag != nil {
		body = append(body, marshal(*bag)...)
	}
	body = append(body, emptySet...) // signerInfos
	signedData := marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: body})

	return marshal(struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue
	}{contentType, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: signedData}})
}

func TestParsePKCS7(t *testing.T) {
	c := validChain(t)
	bag := func(b []byte) *asn1.RawValue {
		return &asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: b}
	}

	tests := []struct {
		name    string
		in      []byte
		wantN   int
		wantErr string
	}{
		{"bundle", p7b(t, c.leafDER, c.rootDER), 2, ""},
		{"no certificate bag", p7bWith(t, oidSignedData, nil), 0, "PKCS#7 bundle contains no certificates"},
		{"empty bag", p7bWith(t, oidSignedData, bag(nil)), 0, "PKCS#7 certificate bag is empty"},
		{"broken bag", p7bWith(t, oidSignedData, bag([]byte{0x30, 0x03, 1, 2, 3})), 0, "PKCS#7 certificate bag:"},
		{"not signed-data", p7bWith(t, oidData, bag(c.leafDER)), 0, "not signed-data"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			certs, err := ParsePKCS7(tt.in)
			checkErr(t, err, tt.wantErr)
			if len(certs) != tt.wantN {
				t.Errorf("got %d certificates, want %d", len(certs), tt.wantN)
			}
		})
	}

	if _, err := ParsePKCS7([]byte("not ASN.1")); !errors.Is(err, errNotPKCS7) {
		t.Errorf("junk: error = %v, want errNotPKCS7", err)
	}
}

// A broken bundle says what is wrong with it, not "not PEM, DER or PKCS#7".
func TestCertsFromBytesBrokenPKCS7(t *testing.T) {
	_, err := certsFromBytes(p7bWith(t, oidSignedData, nil))
	checkErr(t, err, "PKCS#7 bundle contains no certificates")
}

func commonNames(certs []*x509.Certificate) []string {
	var out []string
	for _, c := range certs {
		out = append(out, c.Subject.CommonName)
	}
	return out
}
