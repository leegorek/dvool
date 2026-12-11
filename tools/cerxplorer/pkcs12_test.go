package cerxplorer

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

// stores builds a keystore (leaf key + leaf + root) and a truststore (root)
// for c, both with password pw, using enc.
func stores(t *testing.T, c testChain, enc *pkcs12.Encoder, pw string) (keystore, truststore []byte) {
	t.Helper()
	b, _ := pem.Decode([]byte(c.leafKeyPEM))
	key, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(c.leafDER)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(c.rootDER)
	if err != nil {
		t.Fatal(err)
	}
	keystore, err = enc.Encode(key.(crypto.Signer), leaf, []*x509.Certificate{root}, pw)
	if err != nil {
		t.Fatal(err)
	}
	truststore, err = enc.EncodeTrustStore([]*x509.Certificate{root}, pw)
	if err != nil {
		t.Fatal(err)
	}
	return keystore, truststore
}

func TestOpenStore(t *testing.T) {
	c := validChain(t)
	modernKS, modernTS := stores(t, c, pkcs12.Modern, "demo")
	rc2KS, _ := stores(t, c, pkcs12.LegacyRC2, "demo")
	desKS, _ := stores(t, c, pkcs12.LegacyDES, "demo")
	_, openTS := stores(t, c, pkcs12.Passwordless, "")

	tests := []struct {
		name, password string
		data           []byte
		wantStatus     string
		wantResult     string
	}{
		{"keystore", "demo", modernKS, "ok", "keystore: 1 private key, 2 certificates"},
		{"keystore, legacy RC2", "demo", rc2KS, "ok", "keystore: 1 private key, 2 certificates"},
		{"keystore, legacy 3DES", "demo", desKS, "ok", "keystore: 1 private key, 2 certificates"},
		{"truststore", "demo", modernTS, "ok", "truststore: 1 trusted certificate"},
		{"no password given", "", modernKS, "warn", "Password needed"},
		{"wrong password", "nope", modernKS, "error", "Wrong password"},
		{"passwordless, password given", "demo", openTS, "ok", "truststore: 1 trusted certificate"},
		{"not PKCS#12", "demo", []byte("junk"), "error", "Could not read: not a PKCS#12 or JKS file, or it is damaged"},
		{"truncated", "demo", modernKS[:len(modernKS)/2], "error", "Could not read: not a PKCS#12 or JKS file, or it is damaged"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, info := openStore("x.p12", tt.data, tt.password)
			if info.Status != tt.wantStatus || !strings.HasPrefix(info.Result, tt.wantResult) {
				t.Errorf("got %+v, want %q, %q", info, tt.wantStatus, tt.wantResult)
			}
			wantPw := map[string]string{"Password needed": "needed", "Wrong password": "wrong"}[tt.wantResult]
			if info.Password != wantPw {
				t.Errorf("Password %q, want %q", info.Password, wantPw)
			}
		})
	}
}

// javaSecret is an Opaque Secret as a Java app uses it: keystore.p12 and
// truststore.p12 with the same password.
func javaSecret(t *testing.T, c testChain, pw string) string {
	ks, ts := stores(t, c, pkcs12.Modern, pw)
	b64 := base64.StdEncoding.EncodeToString
	return "apiVersion: v1\ndata:\n  keystore.p12: " + b64(ks) + "\n  truststore.p12: " + b64(ts) +
		"\nkind: Secret\nmetadata:\n  name: app-stores\ntype: Opaque\n"
}

func TestSecretStores(t *testing.T) {
	c := validChain(t)
	in := javaSecret(t, c, "s3cret-pw")

	res := Parse(Request{Input: in, Password: "s3cret-pw"})
	if res.Error != "" || len(res.Certs) != 3 {
		t.Fatalf("result = %+v", res)
	}
	want := []struct{ source, link, status string }{
		{"keystore.p12", "Signed by #2", "ok"},
		{"keystore.p12", "Self-signed — chain ends at a root", "ok"},
		{"truststore.p12", "Self-signed — chain ends at a root", "ok"}, // own chain, not linked to #2
	}
	for i, w := range want {
		got := res.Certs[i]
		if got.Source != w.source || got.Link != w.link || got.LinkStatus != w.status {
			t.Errorf("cert #%d = %q, %q, %q; want %+v", i+1, got.Source, got.Link, got.LinkStatus, w)
		}
	}
	if len(res.Keys) != 1 || res.Keys[0].Source != "keystore.p12" || res.Keys[0].Result != "Matches certificate #1 (leaf.test)" {
		t.Errorf("keys = %+v", res.Keys)
	}
	if p := res.Problems(); len(p) != 0 {
		t.Errorf("problems = %v", p)
	}
	if res.Format != "Kubernetes Secret → keystore.p12, truststore.p12" {
		t.Errorf("format = %q", res.Format)
	}
	out, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "s3cret-pw") {
		t.Error("the password is in the result")
	}

	// Without the password: nothing to show yet, but no error and no problem.
	res = Parse(Request{Input: in})
	if res.Error != "" || len(res.Certs) != 0 || len(res.Stores) != 2 || res.Stores[0].Status != "warn" {
		t.Errorf("no password: %+v", res)
	}
	if p := res.Problems(); len(p) != 0 {
		t.Errorf("no password: problems = %v", p)
	}

	// A wrong password is a problem for -check.
	if p := Parse(Request{Input: in, Password: "wrong"}).Problems(); len(p) != 2 {
		t.Errorf("wrong password: problems = %v", p)
	}
}

// tls.crt + ca.crt stay one chain; a truststore after them does not turn
// the root in ca.crt into "Self-signed, but #3 follows it".
func TestSecretStoresAfterPEM(t *testing.T) {
	c := validChain(t)
	_, ts := stores(t, c, pkcs12.Modern, "")
	b64 := base64.StdEncoding.EncodeToString
	in := "  tls.crt: " + b64([]byte(c.leafPEM)) + "\n  ca.crt: " + b64([]byte(c.rootPEM)) +
		"\n  truststore.p12: " + b64(ts) + "\n"

	res := Parse(Request{Input: in})
	if len(res.Certs) != 3 {
		t.Fatalf("result = %+v", res)
	}
	for _, ci := range res.Certs {
		if ci.LinkStatus != "ok" {
			t.Errorf("cert #%d (%s): %s", ci.Index, ci.Source, ci.Link)
		}
	}
}

func TestStandalonePKCS12(t *testing.T) {
	c := validChain(t)
	ks, ts := stores(t, c, pkcs12.Modern, "demo")

	res := ParseBytes(ks, "demo")
	if res.Error != "" || res.Format != "binary file → PKCS#12" || len(res.Certs) != 2 {
		t.Fatalf("keystore: %+v", res)
	}
	if res.Certs[0].Source != "" || res.Certs[0].Link != "Signed by #2" {
		t.Errorf("keystore cert #1: source %q, link %q", res.Certs[0].Source, res.Certs[0].Link)
	}
	if len(res.Keys) != 1 || res.Keys[0].Status != "ok" || res.Keys[0].Source != "" {
		t.Errorf("keystore keys: %+v", res.Keys)
	}
	if len(res.Stores) != 1 || res.Stores[0].Name != "PKCS#12" || res.Stores[0].Status != "ok" {
		t.Errorf("keystore stores: %+v", res.Stores)
	}

	// Pasted as base64, e.g. kubectl get secret -o jsonpath='{.data.truststore\.p12}'.
	res = Parse(Request{Input: base64.StdEncoding.EncodeToString(ts), Password: "demo"})
	if res.Error != "" || res.Format != "base64 → PKCS#12" || len(res.Certs) != 1 {
		t.Errorf("pasted truststore: %+v", res)
	}

	res = ParseBytes(ks, "")
	if res.Error != "" || len(res.Certs) != 0 || len(res.Stores) != 1 || res.Stores[0].Status != "warn" {
		t.Errorf("no password: %+v", res)
	}
	if p := ParseBytes(ks, "wrong").Problems(); len(p) != 1 {
		t.Errorf("wrong password: problems = %v", p)
	}

	// Cut off, the file is no longer recognised as a keystore: say so, and
	// do not call it "entry #1" (there is only one).
	want := "not a certificate (PEM, DER, PKCS#7) or keystore (PKCS#12, JKS), or the file is damaged"
	if res := ParseBytes(ks[:len(ks)/2], "demo"); res.Error != want || res.Format != "binary file" {
		t.Errorf("truncated file: %+v", res)
	}
	// Pasted text is "the input", not a file.
	want = "not a certificate (PEM, DER, PKCS#7) or keystore (PKCS#12, JKS), or the input is damaged"
	if res := Parse(Request{Input: base64.StdEncoding.EncodeToString(ks[:len(ks)/2])}); res.Error != want {
		t.Errorf("truncated, pasted: %+v", res)
	}
}

func TestIsPKCS12(t *testing.T) {
	c := validChain(t)
	ks, _ := stores(t, c, pkcs12.Modern, "demo")
	for name, tt := range map[string]struct {
		in   []byte
		want bool
	}{
		"PKCS#12":     {ks, true},
		"DER cert":    {c.leafDER, false},
		"PKCS#7":      {p7b(t, c.leafDER), false},
		"junk":        {[]byte("junk"), false},
		"with suffix": {append(append([]byte{}, ks...), 0), false},
	} {
		if got := isPKCS12(tt.in); got != tt.want {
			t.Errorf("%s: isPKCS12 = %v, want %v", name, got, tt.want)
		}
	}
}

func TestIterationCap(t *testing.T) {
	old := maxPBEIterations
	maxPBEIterations = 4000
	defer func() { maxPBEIterations = old }()
	c := validChain(t)

	for name, enc := range map[string]*pkcs12.Encoder{
		"PBES2 (Modern2023)":  pkcs12.Modern2023,
		"PBMAC1 (Modern2026)": pkcs12.Modern2026,
		"legacy 3DES":         pkcs12.LegacyDES,
		"legacy RC2":          pkcs12.LegacyRC2,
	} {
		t.Run(name, func(t *testing.T) {
			ok, _ := stores(t, c, enc, "demo") // 2048 iterations
			if _, info := openStore("ks.p12", ok, "demo"); info.Status != "ok" {
				t.Errorf("2048 iterations: %+v", info)
			}
			high, _ := stores(t, c, enc.WithIterations(5000), "demo")
			_, info := openStore("ks.p12", high, "demo")
			want := "Not opened: the file asks for 5000 key derivation iterations, more than the 4000 allowed"
			if info.Status != "error" || info.Result != want {
				t.Errorf("5000 iterations: %+v", info)
			}
		})
	}
}

// The cap is checked before any key derivation: a file whose counts were
// raised in place (so its MAC no longer verifies) is refused for the count,
// not for the password.
func TestIterationCapBeforeDecoding(t *testing.T) {
	old := maxPBEIterations
	maxPBEIterations = 30000
	defer func() { maxPBEIterations = old }()
	c := validChain(t)

	ks, _ := stores(t, c, pkcs12.Modern, "demo")
	patched := bytes.ReplaceAll(ks, []byte{0x02, 0x02, 0x08, 0x00}, []byte{0x02, 0x02, 0x7f, 0xff}) // 2048 → 32767
	if bytes.Equal(patched, ks) {
		t.Fatal("no iteration count found to patch")
	}
	_, info := openStore("ks.p12", patched, "demo")
	if info.Status != "error" || !strings.Contains(info.Result, "32767 key derivation iterations") {
		t.Errorf("patched: %+v", info)
	}
}

// A decoding past its deadline gives up with errBudget, and holds the one
// decoding slot until it is really done, so later ones wait for it and give
// up with errBusy, which does not blame their file.
func TestDecodeWithin(t *testing.T) {
	release := make(chan struct{})
	slow := func() (*store, error) { <-release; return &store{}, nil }

	if _, err := decodeWithin(time.Now().Add(50*time.Millisecond), slow); !errors.Is(err, errBudget) {
		t.Fatalf("slow decode: err %v, want errBudget", err)
	}
	quick := func() (*store, error) { return &store{}, nil }
	if _, err := decodeWithin(time.Now().Add(50*time.Millisecond), quick); !errors.Is(err, errBusy) {
		t.Errorf("slot still busy: err %v, want errBusy", err)
	}
	close(release) // the slow decode finishes and frees the slot
	if st, err := decodeWithin(time.Now().Add(time.Second), quick); err != nil || st == nil {
		t.Errorf("after the slow one: %v, %v", st, err)
	}
}

// Only the first maxSecretStores keystores of a Secret are opened.
func TestSecretStoreCap(t *testing.T) {
	var b strings.Builder
	b.WriteString("data:\n")
	for i := range maxSecretStores + 2 {
		fmt.Fprintf(&b, "  k%02d.p12: QUJDRA==\n", i)
	}
	res := Parse(Request{Input: b.String()})
	if len(res.Stores) != maxSecretStores+2 {
		t.Fatalf("%d stores", len(res.Stores))
	}
	if st := res.Stores[maxSecretStores-1]; st.Status != "error" { // junk, but opened
		t.Errorf("store %d: %+v", maxSecretStores, st)
	}
	if st := res.Stores[maxSecretStores]; st.Status != "warn" || !strings.HasPrefix(st.Result, "Not opened: only the first 16") {
		t.Errorf("store %d: %+v", maxSecretStores+1, st)
	}
}
