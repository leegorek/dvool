package cerxplorer

import (
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

// secretData builds the data lines of a Secret from name, value pairs; the
// values are base64-encoded here.
func secretData(pairs ...string) string {
	var b strings.Builder
	b.WriteString("data:\n")
	for i := 0; i+1 < len(pairs); i += 2 {
		b.WriteString("  " + pairs[i] + ": " + base64.StdEncoding.EncodeToString([]byte(pairs[i+1])) + "\n")
	}
	return b.String() + "kind: Secret\n"
}

// keystoreOf encodes key + certs (first is the leaf) as a .p12 with password "pw".
func keystoreOf(t *testing.T, keyPEM string, certs ...[]byte) string {
	t.Helper()
	b, _ := pem.Decode([]byte(keyPEM))
	key, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	var parsed []*x509.Certificate
	for _, der := range certs {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		parsed = append(parsed, c)
	}
	data, err := pkcs12.Modern.Encode(key.(crypto.Signer), parsed[0], parsed[1:], "pw")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func truststoreOf(t *testing.T, certs ...[]byte) string {
	t.Helper()
	var parsed []*x509.Certificate
	for _, der := range certs {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		parsed = append(parsed, c)
	}
	data, err := pkcs12.Modern.EncodeTrustStore(parsed, "pw")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestSecretConsistency(t *testing.T) {
	c := validChain(t)
	old := newTestChain(t, time.Now().Add(10*24*time.Hour)) // other key, other root, expires sooner
	b, _ := pem.Decode([]byte(c.leafKeyPEM))
	jks := string(writeJKS(t, 2, "pw", jksTestEntry{alias: "www", key: b.Bytes, keyPassword: "pw", certs: [][]byte{c.leafDER, c.rootDER}}))

	tests := []struct {
		name     string
		in       string
		password string
		want     []Check // name, status, and a part of the result
	}{
		{"consistent",
			secretData("tls.crt", c.leafPEM, "ca.crt", c.rootPEM, "tls.key", c.leafKeyPEM,
				"keystore.p12", keystoreOf(t, c.leafKeyPEM, c.leafDER, c.rootDER), "truststore.p12", truststoreOf(t, c.rootDER)),
			"pw",
			[]Check{
				{"keystore.p12 ↔ tls.crt + tls.key", "ok", "same certificate chain and private key"},
				{"truststore.p12 ↔ ca.crt", "ok", "same CA certificates as ca.crt"},
			}},
		{"stale keystore, other truststore (tls.crt renewed, stores not)",
			secretData("tls.crt", c.leafPEM, "ca.crt", c.rootPEM, "tls.key", c.leafKeyPEM,
				"keystore.p12", keystoreOf(t, old.leafKeyPEM, old.leafDER, old.rootDER), "truststore.p12", truststoreOf(t, old.rootDER)),
			"pw",
			[]Check{
				{"keystore.p12 ↔ tls.crt + tls.key", "error", "holds an older certificate than tls.crt: leaf.test"},
				{"truststore.p12 ↔ ca.crt", "error", "lacks Test Root CA from ca.crt; also trusts Test Root CA, which is not in ca.crt"},
			}},
		{"keystore without the intermediate",
			// The root stands in for an intermediate in tls.crt.
			secretData("tls.crt", c.leafPEM+c.rootPEM, "tls.key", c.leafKeyPEM, "keystore.p12", keystoreOf(t, c.leafKeyPEM, c.leafDER)),
			"pw",
			[]Check{{"keystore.p12 ↔ tls.crt + tls.key", "warn", "lacks Test Root CA from tls.crt"}}},
		{"misordered tls.crt: compared by its leaf, not its first certificate",
			secretData("tls.crt", c.rootPEM+c.leafPEM, "tls.key", c.leafKeyPEM, "keystore.p12", keystoreOf(t, c.leafKeyPEM, c.leafDER, c.rootDER)),
			"pw",
			[]Check{{"keystore.p12 ↔ tls.crt + tls.key", "ok", "same certificate chain and private key"}}},
		{"no tls.key",
			secretData("tls.crt", c.leafPEM, "keystore.p12", keystoreOf(t, c.leafKeyPEM, c.leafDER)),
			"pw",
			[]Check{{"keystore.p12 ↔ tls.crt", "ok", "same certificate chain; no tls.key to compare"}}},
		{"JKS without the password",
			secretData("tls.crt", c.leafPEM, "ca.crt", c.rootPEM, "tls.key", c.leafKeyPEM, "keystore.jks", jks),
			"",
			[]Check{{"keystore.jks ↔ tls.crt", "ok", "key not compared (locked without the password)"}}},
		{"stores only: nothing to compare",
			secretData("keystore.p12", keystoreOf(t, c.leafKeyPEM, c.leafDER), "truststore.p12", truststoreOf(t, c.rootDER)),
			"pw",
			nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := Parse(Request{Input: tt.in, Password: tt.password})
			if res.Secret == nil {
				t.Fatalf("not a Secret: %+v", res)
			}
			got := res.Secret.Checks
			if len(got) != len(tt.want) {
				t.Fatalf("checks = %+v, want %d", got, len(tt.want))
			}
			for i, w := range tt.want {
				if got[i].Name != w.Name || got[i].Status != w.Status || !strings.Contains(got[i].Result, w.Result) {
					t.Errorf("check %d = %+v, want %+v", i, got[i], w)
				}
			}

			// Errors are -check problems, warnings are not.
			errors := 0
			for _, ch := range got {
				if ch.Status == "error" {
					errors++
				}
			}
			n := 0
			for _, p := range res.Problems() {
				if strings.Contains(p, " ↔ ") {
					n++
				}
			}
			if n != errors {
				t.Errorf("problems = %v, want %d from checks", res.Problems(), errors)
			}
		})
	}
}

func TestCheckKeystoreDifferentKeySameCert(t *testing.T) {
	c, other := validChain(t), validChain(t)
	// A keystore whose key does not belong to tls.key (but whose certificate does).
	in := secretData("tls.crt", c.leafPEM, "tls.key", other.leafKeyPEM, "keystore.p12", keystoreOf(t, c.leafKeyPEM, c.leafDER))
	got := Parse(Request{Input: in, Password: "pw"}).Secret.Checks
	if len(got) != 1 || got[0].Status != "error" || got[0].Result != "its private key differs from tls.key" {
		t.Errorf("checks = %+v", got)
	}
}
