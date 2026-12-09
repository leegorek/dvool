package cerxplorer

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

// threeChain is root → intermediate → leaf, with the leaf's key.
type threeChain struct {
	root, inter, leaf *x509.Certificate
	leafKey           *ecdsa.PrivateKey
}

func newThreeChain(t *testing.T) threeChain {
	t.Helper()
	serial := int64(0)
	issue := func(cn string, ca bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		serial++
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
			IsCA: ca, BasicConstraintsValid: true}
		if ca {
			tmpl.KeyUsage = x509.KeyUsageCertSign
		}
		if parent == nil {
			parent, parentKey = tmpl, key
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c, key
	}
	root, rootKey := issue("Root", true, nil, nil)
	inter, interKey := issue("Inter", true, root, rootKey)
	leaf, leafKey := issue("leaf.test", false, inter, interKey)
	return threeChain{root, inter, leaf, leafKey}
}

func (c threeChain) keyPEM(t *testing.T) string {
	der, err := x509.MarshalPKCS8PrivateKey(c.leafKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// pemCNs lists the common names of the certificates in PEM text.
func pemCNs(t *testing.T, text string) []string {
	t.Helper()
	var cns []string
	rest := []byte(text)
	for {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			return cns
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		cns = append(cns, c.Subject.CommonName)
	}
}

func TestExport(t *testing.T) {
	c := newThreeChain(t)
	other := newThreeChain(t) // a second root, as in a CA bundle
	// Root first, as pasted in any order; the key at the end.
	in := encodePEM(c.root) + encodePEM(other.root) + encodePEM(c.leaf) + encodePEM(c.inter) + c.keyPEM(t)

	res := Parse(Request{Input: in})
	if res.Save == nil || *res.Save != (SaveInfo{TLSCrt: 2, CACrt: 2, Key: true}) {
		t.Fatalf("save = %+v", res.Save)
	}

	f := Export(Request{Input: in}, false)
	if f.Error != "" || f.TLSKey != "" {
		t.Fatalf("without key: %+v", f)
	}
	if got := strings.Join(pemCNs(t, f.TLSCrt), ","); got != "leaf.test,Inter" {
		t.Errorf("tls.crt = %s, want leaf.test,Inter", got)
	}
	if got := strings.Join(pemCNs(t, f.CACrt), ","); got != "Root,Root" {
		t.Errorf("ca.crt = %s, want both roots", got)
	}

	// base64-wrapped PEM (as in a tls.crt value): the key is found too.
	b64 := base64.StdEncoding.EncodeToString([]byte(in))
	if s := Parse(Request{Input: b64}).Save; s == nil || !s.Key {
		t.Errorf("base64-wrapped: save = %+v, want key", s)
	}

	f = Export(Request{Input: in}, true)
	b, _ := pem.Decode([]byte(f.TLSKey))
	if b == nil || b.Type != "PRIVATE KEY" {
		t.Fatalf("tls.key = %q", f.TLSKey)
	}
	key, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil || !c.leafKey.Equal(key) {
		t.Errorf("tls.key is not the leaf's key: %v", err)
	}
}

// The decode reply never carries a private key; only Export with key does.
func TestParseNeverReturnsKey(t *testing.T) {
	c := newThreeChain(t)
	der, _ := x509.MarshalPKCS8PrivateKey(c.leafKey)
	keyB64 := base64.StdEncoding.EncodeToString(der)[:40]
	out, err := json.Marshal(Parse(Request{Input: encodePEM(c.leaf) + c.keyPEM(t)}))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out, []byte(keyB64)) {
		t.Error("Parse JSON holds the private key")
	}
	out, _ = json.Marshal(Export(Request{Input: encodePEM(c.leaf) + c.keyPEM(t)}, false))
	if bytes.Contains(out, []byte(keyB64)) {
		t.Error("Export without key holds the private key")
	}
}

func TestExportCases(t *testing.T) {
	c := newThreeChain(t)
	tests := []struct {
		name, in   string
		key        bool
		wantErr    string
		tls, ca    string
		wantKeyPEM bool
	}{
		{"no key for the leaf", encodePEM(c.leaf) + encodePEM(c.inter), true, "no private key matching the leaf", "", "", false},
		{"CA certificates only", encodePEM(c.inter) + encodePEM(c.root), false, "", "", "Root", false},
		{"leaf without its issuers", encodePEM(c.leaf), false, "", "leaf.test", "", false},
		{"parse error", "junk", false, "not a certificate", "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := Export(Request{Input: tt.in}, tt.key)
			checkErr(t, errorOf(f.Error), tt.wantErr)
			if got := strings.Join(pemCNs(t, f.TLSCrt), ","); got != tt.tls {
				t.Errorf("tls.crt = %q, want %q", got, tt.tls)
			}
			if got := strings.Join(pemCNs(t, f.CACrt), ","); got != tt.ca {
				t.Errorf("ca.crt = %q, want %q", got, tt.ca)
			}
		})
	}
}

// A keystore's key is exported too (opened with the password).
func TestExportKeystore(t *testing.T) {
	c := newThreeChain(t)
	data, err := pkcs12.Modern.Encode(c.leafKey, c.leaf, []*x509.Certificate{c.inter}, "demo")
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Input: base64.StdEncoding.EncodeToString(data), Binary: true, Password: "demo"}
	f := Export(req, true)
	if f.Error != "" || f.TLSKey == "" || strings.Join(pemCNs(t, f.TLSCrt), ",") != "leaf.test,Inter" {
		t.Errorf("keystore export: %+v", f)
	}
	req.Password = ""
	if f := Export(req, true); f.Error != "no certificates to save: a keystore needs its password" {
		t.Errorf("without password: %+v", f)
	}
	req.Password = "wrong"
	if f := Export(req, true); f.Error != "no certificates to save: a keystore did not open (PKCS#12: Wrong password)" {
		t.Errorf("wrong password: %+v", f)
	}
}

func TestSaveFiles(t *testing.T) {
	dir := t.TempDir()
	f := Files{TLSCrt: "crt\n", TLSKey: "key\n"}
	saved, err := saveFiles(dir, f)
	if err != nil || len(saved) != 2 {
		t.Fatalf("saved %v, %v", saved, err)
	}
	for name, mode := range map[string]os.FileMode{"tls.crt": 0o644, "tls.key": 0o600} {
		st, err := os.Stat(filepath.Join(dir, name))
		if err != nil || st.Mode().Perm() != mode&^umask(t) {
			t.Errorf("%s: %v, mode %v", name, err, st.Mode())
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "ca.crt")); err == nil {
		t.Error("empty ca.crt written")
	}
	// Nothing is overwritten, and nothing is written when one file exists.
	os.Remove(filepath.Join(dir, "tls.key"))
	if _, err := saveFiles(dir, f); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("second save: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "tls.key")); err == nil {
		t.Error("tls.key written although tls.crt existed")
	}
}

// umask is the process umask, which lowers the modes of new files.
func umask(t *testing.T) os.FileMode {
	t.Helper()
	p := filepath.Join(t.TempDir(), "probe")
	if err := os.WriteFile(p, nil, 0o777); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(p)
	return 0o777 &^ st.Mode().Perm()
}

func TestRunOut(t *testing.T) {
	c := newThreeChain(t)
	in := filepath.Join(t.TempDir(), "in.pem")
	os.WriteFile(in, []byte(encodePEM(c.leaf)+encodePEM(c.inter)+encodePEM(c.root)+c.keyPEM(t)), 0o600)
	dir := filepath.Join(t.TempDir(), "new") // created by -out
	var stdout, stderr bytes.Buffer
	if code := Run([]string{"-out", dir, "-key", in}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	for _, name := range []string{"tls.crt", "ca.crt", "tls.key"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Error(err)
		}
	}
	if !strings.Contains(stderr.String(), "warning: tls.key holds the private key unencrypted") {
		t.Errorf("no key warning: %s", stderr.String())
	}
	if code := Run([]string{"-key", in}, nil, &stdout, &stderr); code != 2 {
		t.Errorf("-key without -out: exit %d, want 2", code)
	}
}

// errorOf turns an error string back into an error (nil when empty).
func errorOf(s string) error {
	if s == "" {
		return nil
	}
	return errString(s)
}

type errString string

func (e errString) Error() string { return string(e) }

func TestSave(t *testing.T) {
	c := newThreeChain(t)
	req := Request{Input: encodePEM(c.leaf) + encodePEM(c.inter) + encodePEM(c.root) + c.keyPEM(t)}
	home := t.TempDir()
	t.Setenv("HOME", home)

	s := Save(req, true, "~/.secrets")
	if s.Error != "" || strings.Join(s.Files, ",") != "tls.crt,ca.crt,tls.key" || s.Dir != filepath.Join(home, ".secrets") {
		t.Fatalf("save: %+v", s)
	}
	if st, err := os.Stat(s.Dir); err != nil || st.Mode().Perm() != 0o700&^umask(t) {
		t.Errorf("folder mode: %v, %v", st.Mode(), err)
	}
	if s := Save(req, true, "~/.secrets"); !strings.Contains(s.Error, "already exists") || len(s.Files) != 0 {
		t.Errorf("second save: %+v", s)
	}
	if s := Save(req, false, filepath.Join(home, "certs")); s.Error != "" || strings.Join(s.Files, ",") != "tls.crt,ca.crt" {
		t.Errorf("without key: %+v", s)
	}
	for _, dir := range []string{"relative/dir", "", "~other/x"} {
		if s := Save(req, false, dir); !strings.Contains(s.Error, "absolute path") {
			t.Errorf("dir %q: %+v", dir, s)
		}
	}
}

// A self-signed certificate that is not marked as a CA (as old roots are)
// before the real leaf is not taken as the leaf.
func TestExportLeafChoice(t *testing.T) {
	c := newThreeChain(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(99), Subject: pkix.Name{CommonName: "OldRoot"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	old := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	chain := encodePEM(c.leaf) + encodePEM(c.inter) + encodePEM(c.root)

	for name, in := range map[string]string{
		"without key": old + chain,
		"with key":    old + chain + c.keyPEM(t),
	} {
		f := Export(Request{Input: in}, false)
		if got := strings.Join(pemCNs(t, f.TLSCrt), ","); got != "leaf.test,Inter" {
			t.Errorf("%s: tls.crt = %s, want leaf.test,Inter", name, got)
		}
	}
	if f := Export(Request{Input: old + chain + c.keyPEM(t)}, true); f.TLSKey == "" {
		t.Errorf("with key: %+v", f)
	}
	// Alone, a self-signed leaf is the leaf.
	if got := strings.Join(pemCNs(t, Export(Request{Input: old}, false).TLSCrt), ","); got != "OldRoot" {
		t.Errorf("alone: tls.crt = %s", got)
	}
}
