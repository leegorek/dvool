package secreator

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/leegorek/dvool/internal/help"
	"software.sslmate.com/src/go-pkcs12"
)

// selfSigned makes a certificate for key, valid until notAfter, as PEM.
func selfSigned(t *testing.T, cn string, key any, notAfter time.Time) string {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    notAfter.Add(-365 * 24 * time.Hour),
		NotAfter:     notAfter,
	}
	pub := key.(crypto.Signer).Public()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func keyPEM(t *testing.T, key any) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func ecKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

var (
	sealKey *rsa.PrivateKey // the "controller's" key, made once
	inAYear = time.Now().Add(365 * 24 * time.Hour)
)

func controller(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	if sealKey == nil {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		sealKey = k
	}
	return sealKey, selfSigned(t, "sealed-secret", sealKey, inAYear)
}

// hybridDecrypt is the controller's side of hybridEncrypt.
func hybridDecrypt(priv *rsa.PrivateKey, ct, label []byte) ([]byte, error) {
	n := int(binary.BigEndian.Uint16(ct))
	key, err := rsa.DecryptOAEP(sha256.New(), nil, priv, ct[2:2+n], label)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, make([]byte, gcm.NonceSize()), ct[2+n:], nil)
}

// encrypted reads encryptedData from a SealedSecret manifest.
func encrypted(t *testing.T, yaml string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	in := false
	for _, line := range strings.Split(yaml, "\n") {
		switch {
		case line == "  encryptedData:":
			in = true
		case in && strings.HasPrefix(line, "    "):
			k, v, _ := strings.Cut(strings.TrimSpace(line), ": ")
			b, err := base64.StdEncoding.DecodeString(v)
			if err != nil {
				t.Fatalf("%s: %v", k, err)
			}
			out[strings.Trim(k, `"`)] = b
		default:
			in = false
		}
	}
	return out
}

func TestSecretYAML(t *testing.T) {
	res := Process(Request{Name: "app", Namespace: "prod", Data: []Entry{
		{Key: "user", Value: "admin"},
		{Key: "", Value: ""}, // empty row: skipped
		{Key: "blob", Value: base64.StdEncoding.EncodeToString([]byte{0, 1, 2}), Binary: true},
		{Key: "1st", Value: "x"},
	}})
	want := `apiVersion: v1
kind: Secret
metadata:
  name: app
  namespace: prod
type: Opaque
data:
  "1st": eA==
  blob: AAEC
  user: YWRtaW4=
`
	if res.Error != "" || res.Secret != want || res.Sealed != "" {
		t.Errorf("got %+v\n%s", res, res.Secret)
	}
	if strings.Join(res.Keys, ",") != "1st,blob,user" {
		t.Errorf("keys = %v", res.Keys)
	}
}

func TestBuildErrors(t *testing.T) {
	big := strings.Repeat("a", maxData/2+1)
	for _, tt := range []struct {
		req  Request
		want string
	}{
		{Request{Data: []Entry{{Key: "a", Value: "b"}}}, "needs a name"},
		{Request{Name: "My_App", Data: []Entry{{Key: "a", Value: "b"}}}, "is not valid"},
		{Request{Name: "app", Namespace: "a.b", Data: []Entry{{Key: "a", Value: "b"}}}, "namespace"},
		{Request{Name: "app"}, "no data"},
		{Request{Name: "app", Data: []Entry{{Key: "a b", Value: "x"}}}, "entry #1: key \"a b\" is not valid"},
		{Request{Name: "app", Data: []Entry{{Key: "..", Value: "x"}}}, "is not valid"},
		{Request{Name: "app", Data: []Entry{{Value: "x"}}}, "a value without a key"},
		{Request{Name: "app", Data: []Entry{{Key: "a", Value: "1"}, {Key: "a", Value: "2"}}}, "given twice"},
		{Request{Name: "app", Data: []Entry{{Key: "a", Value: "%%", Binary: true}}}, "not valid base64"},
		{Request{Name: "app", Data: []Entry{{Key: "a", Value: big}, {Key: "b", Value: big}}}, "more than 1 MiB"},
		{Request{Name: "app", Type: "Other", Data: []Entry{{Key: "a", Value: "b"}}}, "not supported"},
		{Request{Name: "app", Type: TypeTLS, Data: []Entry{{Key: "tls.crt", Value: "x"}}}, "needs tls.key"},
	} {
		if res := Process(tt.req); !strings.Contains(res.Error, tt.want) || res.Secret != "" {
			t.Errorf("%+v: error %q, want %q", tt.req, res.Error, tt.want)
		}
	}
}

func TestScalar(t *testing.T) {
	for in, want := range map[string]string{
		"app": "app", "tls.crt": "tls.crt", "kubernetes.io/tls": "kubernetes.io/tls",
		"123": `"123"`, "1e3": `"1e3"`, ".env": `".env"`, "true": `"true"`, "No": `"No"`, "-x": `"-x"`, "_a": `"_a"`,
	} {
		if got := scalar(in); got != want {
			t.Errorf("scalar(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestTLS(t *testing.T) {
	key := ecKey(t)
	cert := selfSigned(t, "www.example.com", key, inAYear)
	tlsReq := func(crt, k string, extra ...Entry) Request {
		return Request{Name: "web-tls", Type: TypeTLS, Data: append([]Entry{{Key: "tls.crt", Value: crt}, {Key: "tls.key", Value: k}}, extra...)}
	}

	// ca.crt says whether it signs tls.crt; green either way (a truststore
	// is often the other side's CA).
	other := selfSigned(t, "Other CA", ecKey(t), inAYear)
	for ca, want := range map[string]string{cert: "; signs tls.crt", other: "; does not sign tls.crt (fine when"} {
		res := Process(tlsReq(cert, keyPEM(t, key), Entry{Key: "ca.crt", Value: ca}))
		if len(res.Checks) != 3 || res.Checks[2].Status != "ok" || !strings.Contains(res.Checks[2].Result, want) {
			t.Errorf("ca.crt: %+v, want %q", res.Checks, want)
		}
	}

	// An empty ca.crt row is an error: fill it or remove the row.
	if res := Process(tlsReq(cert, keyPEM(t, key), Entry{Key: "ca.crt", Value: " "})); !strings.Contains(res.Error, "ca.crt is empty") {
		t.Errorf("empty ca.crt: %q", res.Error)
	}

	res := Process(tlsReq(cert, keyPEM(t, key)))
	if res.Error != "" || len(res.Checks) != 2 || res.Checks[0].Status != "ok" || res.Checks[1].Status != "ok" {
		t.Fatalf("good pair: %+v", res)
	}
	if !strings.Contains(res.Secret, "type: kubernetes.io/tls") || strings.Contains(res.Secret, "ca.crt") {
		t.Errorf("secret:\n%s", res.Secret)
	}

	res = Process(tlsReq(cert, keyPEM(t, ecKey(t))))
	if res.Secret != "" || !strings.Contains(res.Error, "tls.key: EC P-256: does not match") {
		t.Errorf("wrong key: %+v", res)
	}
	res = Process(tlsReq("not a cert", keyPEM(t, key)))
	if res.Secret != "" || !strings.Contains(res.Error, "tls.crt: no PEM certificate") {
		t.Errorf("bad cert: %+v", res)
	}
	res = Process(tlsReq(cert, "nothing"))
	if !strings.Contains(res.Error, "tls.key: no private key") {
		t.Errorf("no key: %q", res.Error)
	}
	res = Process(tlsReq(cert, keyPEM(t, key)+keyPEM(t, key)))
	if !strings.Contains(res.Error, "2 private keys") {
		t.Errorf("two keys: %q", res.Error)
	}
	res = Process(tlsReq(cert, keyPEM(t, key), Entry{Key: "ca.crt", Value: "junk"})) // the empty ca.crt row is skipped
	if res.Secret != "" || !strings.Contains(res.Error, "ca.crt: no PEM certificate") {
		t.Errorf("bad ca.crt: %q", res.Error)
	}

	// Expired: a warning, the Secret is still made.
	old := selfSigned(t, "old.example.com", key, time.Now().Add(-time.Hour))
	res = Process(tlsReq(old, keyPEM(t, key)))
	if res.Error != "" || res.Secret == "" || res.Checks[0].Status != "warn" {
		t.Errorf("expired: %+v", res)
	}
	if strings.Contains(res.Secret, "PRIVATE") {
		t.Error("the key must be base64 in the manifest")
	}
}

func TestSeal(t *testing.T) {
	priv, cert := controller(t)
	data := []Entry{{Key: "password", Value: "s3cret"}, {Key: "token", Value: "abc"}}
	for _, tt := range []struct {
		scope, label, annotation string
	}{
		{"", "prod/app", ""},
		{ScopeStrict, "prod/app", ""},
		{ScopeNamespaceWide, "prod", "sealedsecrets.bitnami.com/namespace-wide"},
		{ScopeClusterWide, "", "sealedsecrets.bitnami.com/cluster-wide"},
	} {
		res := Process(Request{Name: "app", Namespace: "prod", Data: data, SealCert: cert, Scope: tt.scope})
		if res.Error != "" || res.Sealed == "" || res.Secret == "" {
			t.Fatalf("%s: %+v", tt.scope, res)
		}
		if c := res.Checks[len(res.Checks)-1]; c.Name != "Sealing certificate" || c.Status != "ok" || !strings.Contains(c.Result, "CN=sealed-secret, RSA 2048 bits") {
			t.Errorf("%s: check %+v", tt.scope, c)
		}
		for _, want := range []string{"apiVersion: bitnami.com/v1alpha1\nkind: SealedSecret\nmetadata:\n  name: app\n  namespace: prod\n", "  template:\n    metadata:\n      name: app\n      namespace: prod\n", "    type: Opaque\n"} {
			if !strings.Contains(res.Sealed, want) {
				t.Errorf("%s: sealed lacks %q:\n%s", tt.scope, want, res.Sealed)
			}
		}
		if n := strings.Count(res.Sealed, tt.annotation+`: "true"`); tt.annotation != "" && n != 2 {
			t.Errorf("%s: annotation %d times:\n%s", tt.scope, n, res.Sealed)
		}
		if strings.Contains(res.Sealed, "s3cret") || strings.Contains(res.Sealed, base64.StdEncoding.EncodeToString([]byte("s3cret"))) {
			t.Errorf("%s: the value is readable in the SealedSecret", tt.scope)
		}
		enc := encrypted(t, res.Sealed)
		if len(enc) != 2 {
			t.Fatalf("%s: encryptedData %v", tt.scope, enc)
		}
		for _, e := range data {
			got, err := hybridDecrypt(priv, enc[e.Key], []byte(tt.label))
			if err != nil || string(got) != e.Value {
				t.Errorf("%s: %s = %q, %v", tt.scope, e.Key, got, err)
			}
			if tt.label != "" {
				if _, err := hybridDecrypt(priv, enc[e.Key], []byte("other/app")); err == nil {
					t.Errorf("%s: unsealed with another label", tt.scope)
				}
			}
		}
	}
}

// TestSealCertFormats: the controller certificate as PEM, base64 of the
// PEM, base64 of the DER.
func TestSealCertFormats(t *testing.T) {
	priv, cert := controller(t)
	block, _ := pem.Decode([]byte(cert))
	for name, in := range map[string]string{
		"pem":        cert,
		"base64 pem": base64.StdEncoding.EncodeToString([]byte(cert)),
		"base64 der": base64.StdEncoding.EncodeToString(block.Bytes),
	} {
		res := Process(Request{Name: "app", Namespace: "prod", Data: []Entry{{Key: "a", Value: "b"}}, SealCert: in})
		if res.Error != "" {
			t.Errorf("%s: %s", name, res.Error)
			continue
		}
		if got, err := hybridDecrypt(priv, encrypted(t, res.Sealed)["a"], []byte("prod/app")); err != nil || string(got) != "b" {
			t.Errorf("%s: unseal %q %v", name, got, err)
		}
	}
	// The command line reads a binary (DER) certificate file too.
	dir := t.TempDir()
	der, val := filepath.Join(dir, "cert.der"), filepath.Join(dir, "a")
	if os.WriteFile(der, block.Bytes, 0o600) != nil || os.WriteFile(val, []byte("b"), 0o600) != nil {
		t.Fatal("write")
	}
	if code, out, errOut := run("", "-name", "app", "-namespace", "prod", "-from-file", val, "-seal", der); code != 0 || !strings.Contains(out, "kind: SealedSecret") {
		t.Errorf("-seal DER: %d %q", code, errOut)
	}
}

// TestSealDefaultNamespace: without a namespace, strict and namespace-wide
// seal for "default" (as kubeseal with a fresh kubectl context), with a
// warning; cluster-wide needs none.
func TestSealDefaultNamespace(t *testing.T) {
	priv, cert := controller(t)
	for scope, label := range map[string]string{ScopeStrict: "default/app", ScopeNamespaceWide: "default"} {
		res := Process(Request{Name: "app", Data: []Entry{{Key: "a", Value: "b"}}, SealCert: cert, Scope: scope})
		last := res.Checks[len(res.Checks)-1]
		if res.Error != "" || last.Name != "Namespace" || last.Status != "warn" {
			t.Errorf("%s: %+v", scope, res)
		}
		if !strings.Contains(res.Sealed, "  namespace: default\n") || !strings.Contains(res.Secret, "  namespace: default\n") {
			t.Errorf("%s: namespace default not written:\n%s", scope, res.Sealed)
		}
		if got, err := hybridDecrypt(priv, encrypted(t, res.Sealed)["a"], []byte(label)); err != nil || string(got) != "b" {
			t.Errorf("%s: unseal with %q: %q %v", scope, label, got, err)
		}
	}
	res := Process(Request{Name: "app", Data: []Entry{{Key: "a", Value: "b"}}, SealCert: cert, Scope: ScopeClusterWide})
	if res.Error != "" || strings.Contains(res.Sealed, "namespace:") || len(res.Checks) != 1 {
		t.Errorf("cluster-wide: %+v", res)
	}
}

// TestSplit: one PEM bundle (root, leaf, key in any order) gives the three
// TLS keys; without a matching key it is an error.
func TestSplit(t *testing.T) {
	caKey, leafKey := ecKey(t), ecKey(t)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: inAYear, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "www.example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: inAYear}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	pemOf := func(der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	bundle := keyPEM(t, leafKey) + pemOf(caDER) + pemOf(leafDER)

	f := Split(ins("", []byte(bundle)))
	if f.Error != "" || !strings.Contains(f.TLSKey, "PRIVATE KEY") || f.CACrt != pemOf(caDER) || f.TLSCrt != pemOf(leafDER) {
		t.Fatalf("split: %+v", f)
	}
	res := Process(Request{Name: "web", Type: TypeTLS, Data: []Entry{{Key: "tls.crt", Value: f.TLSCrt}, {Key: "tls.key", Value: f.TLSKey}, {Key: "ca.crt", Value: f.CACrt}}})
	if res.Error != "" || len(res.Checks) != 3 {
		t.Errorf("split into Process: %+v", res)
	}
	if f := Split(ins("", []byte(pemOf(caDER)+pemOf(leafDER)))); !strings.Contains(f.Error, "no private key") {
		t.Errorf("no key: %+v", f)
	}
	if f := Split(ins("", []byte("junk"))); f.Error == "" {
		t.Error("junk: no error")
	}

	// A keystore without the CA and a truststore with it, as files and as
	// base64 pasted together (an empty line between): ca.crt from the
	// truststore.
	ks, err := pkcs12.Modern.Encode(leafKey, mustParse(t, leafDER), nil, "pw")
	if err != nil {
		t.Fatal(err)
	}
	ts, err := pkcs12.Modern.EncodeTrustStore([]*x509.Certificate{caCert}, "pw")
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString
	for name, in := range map[string][][]byte{
		"files":       {ts, ks},
		"pasted":      {[]byte(b64(ks) + "\n\n" + b64(ts) + "\n")},
		"ks + ca pem": {ks, []byte(pemOf(caDER))},
		"ca twice":    {ks, ts, []byte(pemOf(caDER))},
	} {
		f := Split(ins("pw", in...))
		if f.Error != "" || f.TLSCrt != pemOf(leafDER) || f.CACrt != pemOf(caDER) || !strings.Contains(f.TLSKey, "PRIVATE KEY") {
			t.Errorf("%s: %+v", name, f)
		}
	}
	if f := Split(ins("pw", ks, ks)); !strings.Contains(f.Error, "input #1 and input #2 both hold a private key") {
		t.Errorf("two keystores: %q", f.Error)
	}
	if f := Split(ins("pw", ts)); !strings.Contains(f.Error, "no private key") {
		t.Errorf("truststore only: %q", f.Error)
	}
	if f := Split(ins("s3cret-pw", ks, ts)); !strings.Contains(f.Error, "wrong password") || strings.Contains(f.Error, "s3cret") {
		t.Errorf("wrong password: %q", f.Error)
	}

	// PEM files on their own (tls.crt, tls.key, ca.crt) are read as one.
	keyText := keyPEM(t, leafKey)
	f = Split(ins("", []byte(pemOf(leafDER)), []byte(keyText), []byte(pemOf(caDER))))
	if f.Error != "" || f.TLSCrt != pemOf(leafDER) || f.CACrt != pemOf(caDER) || f.TLSKey == "" {
		t.Errorf("pem files: %+v", f)
	}
	res = Process(Request{Name: "web", Type: TypeTLS, Data: []Entry{{Key: "tls.crt", Value: f.TLSCrt}, {Key: "tls.key", Value: f.TLSKey}, {Key: "ca.crt", Value: f.CACrt}}})
	if len(res.Checks) != 3 || !strings.HasSuffix(res.Checks[2].Result, "; signs tls.crt") {
		t.Errorf("CA signs the leaf: %+v", res.Checks)
	}
	// No CA anywhere: tls.crt and tls.key, ca.crt empty.
	if f := Split(ins("", []byte(pemOf(leafDER)), []byte(keyText))); f.Error != "" || f.TLSKey == "" || f.CACrt != "" {
		t.Errorf("no CA: %+v", f)
	}
	// A keystore with its CA and a truststore with another: ca.crt from the
	// truststore only.
	ksCA, err := pkcs12.Modern.Encode(leafKey, mustParse(t, leafDER), []*x509.Certificate{caCert}, "pw")
	if err != nil {
		t.Fatal(err)
	}
	otherBlock, _ := pem.Decode([]byte(selfSigned(t, "Other Root", ecKey(t), inAYear)))
	other := mustParse(t, otherBlock.Bytes)
	tsOther, err := pkcs12.Modern.EncodeTrustStore([]*x509.Certificate{other}, "pw")
	if err != nil {
		t.Fatal(err)
	}
	if f := Split(ins("pw", ksCA, tsOther)); f.Error != "" || f.CACrt != pemOf(other.Raw) {
		t.Errorf("truststore wins: %+v", f)
	}
	if f := Split(ins("pw", ksCA)); f.CACrt != pemOf(caDER) {
		t.Errorf("keystore's CA alone: %+v", f)
	}
	// Which inputs need a password: missing or wrong, each listed.
	if f := Split([]Input{{Data: []byte(pemOf(caDER))}, {Data: ks, Name: "keystore.p12"}, {Data: ts}}); !strings.Contains(f.Error, "keystore.p12: password needed") || fmt.Sprint(f.NeedPassword) != "[2 3]" {
		t.Errorf("need password: %q %v", f.Error, f.NeedPassword)
	}
	if f := Split([]Input{{Data: ks, Password: "nope"}}); fmt.Sprint(f.NeedPassword) != "[1]" {
		t.Errorf("wrong password: %+v", f)
	}

	// A Secret with PEM keys beside a locked keystore (cert-manager): no
	// password needed, the PEM keys give the split.
	certManager := "apiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\ndata:\n  tls.crt: " + b64([]byte(pemOf(leafDER))) +
		"\n  tls.key: " + b64([]byte(keyText)) + "\n  ca.crt: " + b64([]byte(pemOf(caDER))) + "\n  keystore.p12: " + b64(ksCA) + "\n"
	if f := Split(ins("", []byte(certManager))); f.Error != "" || f.TLSKey == "" || f.CACrt != pemOf(caDER) || f.NeedPassword != nil {
		t.Errorf("cert-manager Secret, no password: %q %v", f.Error, f.NeedPassword)
	}
	if f := Split(ins("wrong", []byte(certManager))); f.Error != "" {
		t.Errorf("cert-manager Secret, wrong password: %q", f.Error)
	}
	// Base64 of tls.crt and tls.key, as a Secret's data fields: joined as
	// PEM, as files and pasted together.
	b64crt, b64key := []byte(b64([]byte(pemOf(leafDER)))), []byte(b64([]byte(keyText)))
	for name, in := range map[string][]Input{
		"files":  ins("", b64crt, b64key),
		"pasted": ins("", []byte(string(b64crt)+"\n\n"+string(b64key)+"\n")),
	} {
		if f := Split(in); f.Error != "" || f.TLSCrt != pemOf(leafDER) || f.TLSKey == "" {
			t.Errorf("base64 PEM %s: %+v", name, f)
		}
	}
	// Blank inputs keep their numbers: needPassword names the keystore.
	if f := Split([]Input{{Data: []byte("  ")}, {Data: ks}}); fmt.Sprint(f.NeedPassword) != "[2]" {
		t.Errorf("blank first: %v %q", f.NeedPassword, f.Error)
	}
	if f := Split([]Input{{Data: []byte(" ")}}); !strings.Contains(f.Error, "nothing to split") {
		t.Errorf("all blank: %q", f.Error)
	}

	// A password per input; an input without one takes the first given.
	ts2, err := pkcs12.Modern.EncodeTrustStore([]*x509.Certificate{caCert}, "other")
	if err != nil {
		t.Fatal(err)
	}
	for name, in := range map[string][]Input{
		"each its own":     {{Data: ks, Password: "pw"}, {Data: ts2, Password: "other"}},
		"first for both":   {{Data: ks, Password: "pw"}, {Data: ts}},
		"second for first": {{Data: ks}, {Data: ts, Password: "pw"}},
	} {
		if f := Split(in); f.Error != "" || f.CACrt != pemOf(caDER) {
			t.Errorf("%s: %+v", name, f.Error)
		}
	}
	if f := Split([]Input{{Data: ks, Password: "pw"}, {Data: ts2}}); f.Error == "" {
		t.Error("truststore with another password opened with the first")
	}

	// The command line's -bundle, and -bundle with -cert is a usage error.
	dir := t.TempDir()
	p := filepath.Join(dir, "bundle.pem")
	if err := os.WriteFile(p, []byte(bundle), 0o600); err != nil {
		t.Fatal(err)
	}
	kp, tp := filepath.Join(dir, "keystore.p12"), filepath.Join(dir, "truststore.p12")
	if os.WriteFile(kp, ks, 0o600) != nil || os.WriteFile(tp, ts, 0o600) != nil {
		t.Fatal("write")
	}
	t.Setenv(passwordEnv, "pw")
	if code, out, errOut := run("", "-name", "web", "-bundle", kp, "-bundle", tp); code != 0 || !strings.Contains(out, "  ca.crt: "+b64([]byte(pemOf(caDER)))) {
		t.Errorf("-bundle twice: %d %q\n%s", code, errOut, out)
	}
	t2 := filepath.Join(dir, "truststore2.p12")
	if os.WriteFile(t2, ts2, 0o600) != nil {
		t.Fatal("write")
	}
	t.Setenv(passwordEnv+"_2", "other")
	if code, _, errOut := run("", "-name", "web", "-bundle", kp, "-bundle", t2); code != 0 {
		t.Errorf("SECREATOR_PASSWORD_2: %d %q", code, errOut)
	}
	t.Setenv(passwordEnv+"_2", "")
	cp, kpem := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if os.WriteFile(cp, []byte(pemOf(leafDER)), 0o600) != nil || os.WriteFile(kpem, []byte(keyText), 0o600) != nil {
		t.Fatal("write")
	}
	if code, out, errOut := run("", "-name", "web", "-bundle", cp, "-bundle", kpem); code != 0 || strings.Contains(out, "ca.crt") {
		t.Errorf("-bundle PEM files, no CA: %d %q\n%s", code, errOut, out)
	}
	code, out, errOut := run("", "-name", "web", "-bundle", p)
	if code != 0 || !strings.Contains(out, "type: kubernetes.io/tls") || !strings.Contains(out, "  ca.crt: ") || !strings.Contains(out, "  tls.key: ") {
		t.Errorf("-bundle: %d %q\n%s", code, errOut, out)
	}
	if code, _, _ := run("", "-name", "web", "-bundle", p, "-cert", p, "-key", p); code != 2 {
		t.Errorf("-bundle with -cert: exit %d", code)
	}
	if code, _, errOut := run("", "-name", "web", "-bundle", filepath.Join(dir, "nope")); code != 2 || !strings.Contains(errOut, "nope") {
		t.Errorf("-bundle missing file: %d %q", code, errOut)
	}
}

func TestSealErrors(t *testing.T) {
	_, cert := controller(t)
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	data := []Entry{{Key: "a", Value: "b"}}
	for _, tt := range []struct {
		req  Request
		want string
	}{
		{Request{Name: "app", Namespace: "x", Data: data, SealCert: cert, Scope: "wide"}, "scope \"wide\" is not valid"},
		{Request{Name: "app", Namespace: "x", Data: data, SealCert: "junk"}, "no certificate found"},
		{Request{Name: "app", Namespace: "x", Data: data, SealCert: selfSigned(t, "ec", ecKey(t), inAYear)}, "not an RSA key"},
		{Request{Name: "app", Namespace: "x", Data: data, SealCert: selfSigned(t, "small", small, inAYear)}, "RSA 1024 bits; sealed-secrets controllers use 2048 to 8192"},
	} {
		if res := Process(tt.req); !strings.Contains(res.Error, tt.want) || res.Sealed != "" || res.Secret != "" {
			t.Errorf("%+v: error %q, want %q", tt.req.Scope, res.Error, tt.want)
		}
	}
	// Cluster-wide needs no namespace; an expired certificate warns.
	res := Process(Request{Name: "app", Data: data, SealCert: selfSigned(t, "sealed-secret", sealKey, time.Now().Add(-time.Hour)), Scope: ScopeClusterWide})
	if res.Error != "" || res.Sealed == "" || res.Checks[0].Status != "warn" || !strings.Contains(res.Checks[0].Result, "expired") {
		t.Errorf("cluster-wide, expired: %+v", res)
	}
}

func run(stdin string, args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = Run(args, strings.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestRun(t *testing.T) {
	dir := t.TempDir()
	write := func(name, data string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	pw := write("password.txt", "pa$$")
	env := write("app.env", "# comment\n\n  USER=admin\nURL=http://x/?a=b\r\n")
	t.Setenv("SECREATOR_TEST_TOKEN", "tok")

	code, out, errOut := run("from-stdin", "-name", "app", "-from-file", pw, "-from-file", "key2="+pw, "-from-env-file", env, "-from-env", "token=SECREATOR_TEST_TOKEN", "-from-file", "in=-")
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	for _, want := range []string{"name: app\n", "  password.txt: " + b64("pa$$"), "  key2: " + b64("pa$$"), "  USER: " + b64("admin"), "  URL: " + b64("http://x/?a=b"), "  token: " + b64("tok"), "  in: " + b64("from-stdin")} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q (exit %d, %s):\n%s", want, code, errOut, out)
		}
	}

	// Sealed, saved into a folder; a second run refuses to overwrite.
	priv, cert := controller(t)
	certFile := write("cert.pem", cert)
	outDir := filepath.Join(dir, "out")
	code, out, errOut = run("", "-name", "app", "-namespace", "prod", "-from-file", pw, "-seal", certFile, "-out", outDir)
	if code != 0 || !strings.Contains(out, "app.yml") || !strings.Contains(out, "sealed-app.yml") {
		t.Fatalf("-out: %d %q %q", code, out, errOut)
	}
	sealed, _ := os.ReadFile(filepath.Join(outDir, "sealed-app.yml"))
	got, err := hybridDecrypt(priv, encrypted(t, string(sealed))["password.txt"], []byte("prod/app"))
	if err != nil || string(got) != "pa$$" {
		t.Errorf("unseal: %q %v", got, err)
	}
	if st, err := os.Stat(filepath.Join(outDir, "app.yml")); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("app.yml mode: %v %v", st, err)
	}
	if code, _, errOut = run("", "-name", "app", "-namespace", "prod", "-from-file", pw, "-seal", certFile, "-out", outDir); code != 2 || !strings.Contains(errOut, "exists; nothing saved") {
		t.Errorf("overwrite: %d %q", code, errOut)
	}

	// -seal prints the SealedSecret only.
	code, out, _ = run("", "-name", "app", "-namespace", "prod", "-from-file", pw, "-seal", certFile)
	if code != 0 || !strings.HasPrefix(out, "apiVersion: bitnami.com/v1alpha1") || strings.Contains(out, b64("pa$$")) {
		t.Errorf("-seal: %d\n%s", code, out)
	}

	// TLS from files; a wrong key fails.
	key := ecKey(t)
	crt := write("tls.crt", selfSigned(t, "www.example.com", key, inAYear))
	code, out, _ = run("", "-name", "web", "-cert", crt, "-key", write("tls.key", keyPEM(t, key)))
	if code != 0 || !strings.Contains(out, "type: kubernetes.io/tls") {
		t.Errorf("tls: %d\n%s", code, out)
	}
	code, out, errOut = run("", "-name", "web", "-cert", crt, "-key", write("other.key", keyPEM(t, ecKey(t))))
	if code != 1 || out != "" || !strings.Contains(errOut, "does not match") {
		t.Errorf("tls wrong key: %d %q %q", code, out, errOut)
	}

	// Usage and read errors: exit 2.
	for _, args := range [][]string{
		{"-from-file", pw},                         // no name
		{"-name", "app", "extra"},                  // positional argument
		{"-name", "app", "-cert", crt},             // -cert without -key
		{"-name", "app", "-from-file", "-"},        // stdin without a key
		{"-name", "app", "-from-file", "nope.txt"}, // missing file
		{"-name", "app", "-from-env", "a=SECREATOR_UNSET_VAR"},
		{"-name", "app", "-from-env-file", write("bad.env", "no equals sign")},
		{"-name", "app", "-from-file", "a=-", "-from-file", "b=-"},
	} {
		if code, _, _ := run("x", args...); code != 2 {
			t.Errorf("%q: exit %d, want 2", args, code)
		}
	}
	if code, _, errOut := run("", "-name", "Bad_Name", "-from-file", pw); code != 1 || !strings.Contains(errOut, "not valid") {
		t.Errorf("bad name: %d %q", code, errOut)
	}
}

// TestReadmeMentionsFlags: the README has the sections the help is built
// from, and its "Command line" section and usageLine mention every flag.
func TestReadmeMentionsFlags(t *testing.T) {
	for _, name := range help.Required {
		if help.Section(Readme, name) == "" {
			t.Errorf("README.md has no %q section", name)
		}
	}
	_, stdout, _ := run("", "-h")
	cmd := help.Section(Readme, help.CommandLine)
	n := 0
	for _, line := range strings.Split(stdout, "\n") {
		f, _, _ := strings.Cut(strings.TrimSpace(line), " ")
		if !strings.HasPrefix(f, "-") || len(f) < 2 {
			continue
		}
		n++
		if !strings.Contains(cmd, "`"+f) {
			t.Errorf("README Command line does not mention %s", f)
		}
		if !strings.Contains(usageLine, f) {
			t.Errorf("usageLine does not mention %s", f)
		}
	}
	if n == 0 {
		t.Error("found no flags in -h")
	}
}

func TestHandler(t *testing.T) {
	mux := http.NewServeMux()
	Register(mux)
	post := func(body string) Result {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("POST", "/api/secreator/run", strings.NewReader(body)))
		var res Result
		if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
			t.Fatalf("reply %q: %v", rec.Body.String(), err)
		}
		return res
	}
	if res := post(`{"name":"app","data":[{"key":"a","value":"b"}]}`); res.Error != "" || !strings.Contains(res.Secret, "  a: Yg==") {
		t.Errorf("run: %+v", res)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("POST", "/api/secreator/split", strings.NewReader(`{"inputs":[{"input":"junk"}]}`)))
	if !strings.Contains(rec.Body.String(), `"error"`) {
		t.Errorf("split junk: %s", rec.Body.String())
	}
	if res := post(`{"name":`); !strings.HasPrefix(res.Error, "could not read request") {
		t.Errorf("bad JSON: %q", res.Error)
	}
	if res := post(`{"name":"` + strings.Repeat("a", maxRequest) + `"}`); !strings.HasPrefix(res.Error, "could not read request") {
		t.Errorf("too large: %q", res.Error)
	}
}

func mustParse(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// ins makes Split inputs that share one password.
func ins(pw string, data ...[]byte) []Input {
	var out []Input
	for _, d := range data {
		out = append(out, Input{Data: d, Password: pw})
	}
	return out
}

func TestLimits(t *testing.T) {
	// Keys: at most maxKeys, and key names count toward maxData.
	var many []Entry
	for i := 0; i <= maxKeys; i++ {
		many = append(many, Entry{Key: fmt.Sprintf("k%d", i), Value: "v"})
	}
	if res := Process(Request{Name: "app", Data: many}); !strings.Contains(res.Error, "more than 1000 keys") {
		t.Errorf("keys: %q", res.Error)
	}
	if res := Process(Request{Name: "app", Data: many[:maxKeys]}); res.Error != "" {
		t.Errorf("%d keys: %q", maxKeys, res.Error)
	}
	long := strings.Repeat("k", 253)
	var big []Entry
	for i := 0; i < 600; i++ {
		big = append(big, Entry{Key: fmt.Sprintf("%s%d", long[:240], i), Value: strings.Repeat("v", 1700)})
	}
	if res := Process(Request{Name: "app", Data: big}); !strings.Contains(res.Error, "keys and values add up to more than 1 MiB") {
		t.Errorf("size with keys: %q", res.Error)
	}

	// Split: at most maxPieces inputs or pasted parts.
	pemIn := Input{Data: []byte("-----BEGIN CERTIFICATE-----\n")}
	var inputs []Input
	for i := 0; i <= maxPieces; i++ {
		inputs = append(inputs, pemIn)
	}
	if f := Split(inputs); !strings.Contains(f.Error, "33 inputs; at most 32") {
		t.Errorf("inputs: %q", f.Error)
	}
	paste := strings.Repeat("QUJD\n\n", maxPieces+1)
	if f := Split([]Input{{Data: []byte(paste)}}); !strings.Contains(f.Error, "33 base64 parts; at most 32") {
		t.Errorf("parts: %q", f.Error)
	}

	// Split: one time budget for the whole request, checked between parts.
	old := splitBudget
	splitBudget = -1
	defer func() { splitBudget = old }()
	ca := base64.StdEncoding.EncodeToString([]byte(selfSigned(t, "ca", ecKey(t), inAYear)))
	if f := Split([]Input{{Data: []byte(ca + "\n\nREVG")}}); !strings.Contains(f.Error, "gave up after") {
		t.Errorf("budget: %q", f.Error)
	}
}

func TestCLIMessages(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	key := ecKey(t)

	// A -bundle file read but useless: exit 1; its name is cleaned.
	bad := write("a\x1b[2Jb.pem", keyPEM(t, key))
	code, _, errOut := run("", "-name", "web", "-bundle", bad)
	if code != 1 || strings.Contains(errOut, "\x1b") || !strings.Contains(errOut, "no certificates found") {
		t.Errorf("-bundle key only: %d %q", code, errOut)
	}
	// A missing file stays a read error: exit 2.
	if code, _, _ := run("", "-name", "web", "-bundle", filepath.Join(dir, "nope.pem")); code != 2 {
		t.Errorf("-bundle missing file: %d", code)
	}

	// Env files: a byte order mark is dropped; a blank before = refused.
	if code, out, errOut := run("", "-name", "app", "-from-env-file", write("bom.env", "\xef\xbb\xbfA=1\n")); code != 0 || !strings.Contains(out, "  A: MQ==") {
		t.Errorf("BOM: %d %q\n%s", code, errOut, out)
	}
	if code, _, errOut := run("", "-name", "app", "-from-env-file", write("sp.env", "B = 2\n")); code != 2 || !strings.Contains(errOut, "line 1: blank before =") {
		t.Errorf("blank before =: %d %q", code, errOut)
	}
}

func TestSplitPaste(t *testing.T) {
	long := func(c string, n int) string { return strings.Repeat(c, n) }
	wrapped := long("A", 76) + "\n" + long("B", 76) + "\n" + long("C", 20) + "=="
	for name, tt := range map[string]struct {
		in   string
		want int
	}{
		"one line":                    {long("A", 1400), 1},
		"one wrapped":                 {wrapped, 1},
		"wrapped, CRLF":               {strings.ReplaceAll(wrapped, "\n", "\r\n"), 1},
		"two lines, consecutive":      {long("A", 1400) + "\n" + long("B", 900) + "=", 2},
		"two padded lines":            {long("A", 50) + "=\n" + long("B", 50) + "==", 2},
		"two wrapped, consecutive":    {wrapped + "\n" + wrapped, 2},
		"two, empty line between":     {long("A", 76) + "\n\n" + long("B", 76), 2},
		"wrapped, short last, no pad": {long("A", 64) + "\n" + long("B", 64) + "\n" + long("C", 10) + "\n" + long("D", 64), 2},
		"PEM stays whole":             {"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", 1},
		"Secret stays whole":          {"data:\n  a: QQ==\n  b: Qg==\n", 1},
	} {
		if got := splitPaste([]byte(tt.in)); len(got) != tt.want {
			t.Errorf("%s: %d parts, want %d", name, len(got), tt.want)
		}
	}
}
