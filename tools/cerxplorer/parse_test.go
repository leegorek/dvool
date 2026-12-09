package cerxplorer

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
	"strings"
	"testing"
)

func TestParsePEMChain(t *testing.T) {
	c := validChain(t)
	csr := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: []byte{1}}))
	broken := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")}))
	p7 := string(pem.EncodeToMemory(&pem.Block{Type: "PKCS7", Bytes: p7b(t, c.leafDER, c.rootDER)}))

	tests := []struct {
		name    string
		in      string
		wantCNs []string
		wantErr string
	}{
		{"order kept", c.rootPEM + c.leafPEM, []string{"Test Root CA", "leaf.test"}, ""},
		{"other blocks skipped", csr + c.leafPEM + c.leafKeyPEM, []string{"leaf.test"}, ""},
		{"PKCS#7 block expanded", p7, []string{"leaf.test", "Test Root CA"}, ""},
		{"only other blocks", csr + c.leafKeyPEM, nil, "no certificates found (input contained CERTIFICATE REQUEST, PRIVATE KEY)"},
		{"no complete block", "-----BEGIN CERTIFICATE-----\nAAAA", nil, "PEM block #1 is damaged or cut off"},
		{"cut off after a good block", c.leafPEM + c.rootPEM[:len(c.rootPEM)/2], nil, "PEM block #2 is damaged or cut off"},
		{"bad base64 before a good block", strings.Replace(c.leafPEM, "\n", "\n!!!!\n", 2) + c.rootPEM, nil, "PEM block #1 is damaged or cut off"},
		{"broken certificate", c.leafPEM + broken, nil, "PEM block #2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			certs, err := ParsePEMChain(tt.in)
			checkErr(t, err, tt.wantErr)
			if got := commonNames(certs); strings.Join(got, ",") != strings.Join(tt.wantCNs, ",") {
				t.Errorf("CNs = %v, want %v", got, tt.wantCNs)
			}
		})
	}
}

func TestParseBase64Chain(t *testing.T) {
	c := validChain(t)
	std := base64.StdEncoding.EncodeToString
	chainPEM := c.leafPEM + c.rootPEM

	tests := []struct {
		name    string
		in      string
		wantCNs []string
		wantErr string
	}{
		{"base64-wrapped PEM (k8s tls.crt)", std([]byte(chainPEM)), []string{"leaf.test", "Test Root CA"}, ""},
		{"DER", std(c.leafDER), []string{"leaf.test"}, ""},
		{"DER, unpadded", base64.RawStdEncoding.EncodeToString(c.leafDER), []string{"leaf.test"}, ""},
		{"DER, URL-safe", base64.URLEncoding.EncodeToString(c.leafDER), []string{"leaf.test"}, ""},
		{"DER, URL-safe unpadded", base64.RawURLEncoding.EncodeToString(c.leafDER), []string{"leaf.test"}, ""},
		{"wrapped at 64 columns", wrap(std(c.leafDER), 64), []string{"leaf.test"}, ""},
		{"PKCS#7", std(p7b(t, c.leafDER, c.rootDER)), []string{"leaf.test", "Test Root CA"}, ""},
		{"quoted, comma-separated list", `"` + std(c.leafDER) + `", "` + std(c.rootDER) + `"`, []string{"leaf.test", "Test Root CA"}, ""},
		{"plain PEM passes through", chainPEM, []string{"leaf.test", "Test Root CA"}, ""},
		{"empty", "  \n", nil, "input is empty"},
		{"not base64", "not*base64", nil, "not valid base64"},
		{"second entry bad", std(c.leafDER) + ",%%%", nil, "entry #2: not valid base64"},
		{"base64 of junk", std([]byte("hello world")), nil, "decoded data is not PEM, DER certificates, or a PKCS#7 bundle"},
		{"second entry junk", std(c.leafDER) + "," + std([]byte("hello world")), nil, "entry #2: decoded data is not PEM"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			certs, err := ParseBase64Chain(tt.in)
			checkErr(t, err, tt.wantErr)
			if got := commonNames(certs); strings.Join(got, ",") != strings.Join(tt.wantCNs, ",") {
				t.Errorf("CNs = %v, want %v", got, tt.wantCNs)
			}
		})
	}
}

func TestDetectFormat(t *testing.T) {
	c := validChain(t)
	std := base64.StdEncoding.EncodeToString
	csr := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: []byte{1}}))
	p7 := p7b(t, c.leafDER)

	tests := []struct {
		name, in, want string
	}{
		{"PEM", c.leafPEM + c.rootPEM + c.leafKeyPEM + csr, "PEM · 2× CERTIFICATE, 1× PRIVATE KEY, CERTIFICATE REQUEST (ignored)"},
		{"PEM PKCS#7", string(pem.EncodeToMemory(&pem.Block{Type: "PKCS7", Bytes: p7})), "PEM · PKCS#7 bundle"},
		{"incomplete PEM", "-----BEGIN CERTIFICATE-----", "PEM · no complete blocks"},
		{"base64 PEM", std([]byte(c.leafPEM)), "base64 → PEM · 1× CERTIFICATE"},
		{"base64 DER", std(c.leafDER), "base64 → DER"},
		{"base64 PKCS#7", std(p7), "base64 → PKCS#7 bundle"},
		{"base64 list", std(c.leafDER) + "," + std(c.rootDER), "base64 list (2 entries) → DER"},
		{"unrecognised", "zzzz", "base64"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := DetectFormat(tt.in); got != tt.want {
				t.Errorf("DetectFormat = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseFormats(t *testing.T) {
	c := validChain(t)
	b64 := base64.StdEncoding.EncodeToString([]byte(c.leafPEM))

	if res := Parse(Request{Input: b64, Format: "pem"}); res.Error == "" {
		t.Error(`format "pem" should not accept base64 input`)
	}
	if res := Parse(Request{Input: b64, Format: "base64"}); res.Error != "" || len(res.Certs) != 1 {
		t.Errorf(`format "base64": %+v`, res)
	}

	// Nothing recognised: no "Detected" label, just the error. A binary file
	// or a list of entries keeps its label, which still says something.
	for _, tt := range []struct {
		name, input string
		binary      bool
		wantFormat  string
	}{
		{"empty", "", false, ""},
		{"a word", "junk", false, ""},
		{"base64 of junk", base64.StdEncoding.EncodeToString([]byte("hello world")), false, ""},
		{"binary junk", base64.StdEncoding.EncodeToString([]byte{0, 1, 2, 3}), true, "binary file"},
		{"list", "junk,more", false, "base64 list (2 entries)"},
	} {
		if res := Parse(Request{Input: tt.input, Binary: tt.binary}); res.Error == "" || res.Format != tt.wantFormat {
			t.Errorf("%s: format %q, error %q; want format %q and an error", tt.name, res.Format, res.Error, tt.wantFormat)
		}
	}
	res := Parse(Request{Input: base64.StdEncoding.EncodeToString(c.leafDER), Binary: true})
	if res.Format != "binary file → DER" {
		t.Errorf("binary label = %q", res.Format)
	}
}

func TestIsText(t *testing.T) {
	c := validChain(t)
	for _, tt := range []struct {
		name string
		in   []byte
		want bool
	}{
		{"PEM", []byte(c.leafPEM), true},
		{"base64 with newlines", []byte("QUJD\r\nREVG\n"), true},
		{"DER", c.leafDER, false},
		{"invalid UTF-8", []byte{0xff, 0xfe}, false},
		{"UTF-8 text", []byte("# owner: José\ndata:\n"), true},
		{"byte order mark", []byte("\ufeffdata:\n"), true},
		{"control byte", []byte("abc\x00def"), false},
	} {
		if got := isText(tt.in); got != tt.want {
			t.Errorf("%s: isText = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// checkErr fails t unless err contains want, or is nil when want is empty.
func checkErr(t *testing.T, err error, want string) {
	t.Helper()
	switch {
	case want == "" && err != nil:
		t.Fatalf("unexpected error: %v", err)
	case want != "" && err == nil:
		t.Fatalf("want error containing %q, got none", want)
	case want != "" && !strings.Contains(err.Error(), want):
		t.Fatalf("error = %q, want it to contain %q", err, want)
	}
}

func wrap(s string, n int) string {
	var b bytes.Buffer
	for len(s) > n {
		b.WriteString(s[:n] + "\n")
		s = s[n:]
	}
	b.WriteString(s)
	return b.String()
}

// PEM copied out of YAML is indented: a Secret's stringData, a ConfigMap's
// "|" block, Helm values. Tabs and spaces both.
func TestParseIndentedPEM(t *testing.T) {
	c := validChain(t)
	indent := func(s, by string) string {
		return by + strings.ReplaceAll(strings.TrimSuffix(s, "\n"), "\n", "\n"+by) + "\n"
	}
	stringData := "apiVersion: v1\nkind: Secret\nstringData:\n  tls.crt: |\n" +
		indent(c.leafPEM+c.rootPEM, "    ") + "  tls.key: |\n" + indent(c.leafKeyPEM, "\t\t")
	res := Parse(Request{Input: stringData})
	if res.Error != "" || len(res.Certs) != 2 || res.Certs[0].CommonName != "leaf.test" {
		t.Fatalf("stringData: %+v", res)
	}
	if len(res.Keys) != 1 || res.Keys[0].Status != "ok" {
		t.Errorf("stringData key: %+v", res.Keys)
	}
}

// JSON output carries PEM on one line with "\n" escapes, after a key and
// inside quotes: vault read -format=json, kubectl -o json, Terraform state.
func TestParseEscapedPEM(t *testing.T) {
	c := validChain(t)
	esc := func(s string) string { return strings.ReplaceAll(s, "\n", `\n`) }
	vault := `{"data": {"certificate": "` + esc(c.leafPEM) + `", "issuing_ca": "` + esc(c.rootPEM) +
		`", "private_key": "` + esc(c.leafKeyPEM) + `"}}`
	res := Parse(Request{Input: vault})
	if res.Error != "" || len(res.Certs) != 2 || res.Certs[0].CommonName != "leaf.test" || res.Certs[0].LinkStatus != "ok" {
		t.Fatalf("vault JSON: %+v", res)
	}
	if len(res.Keys) != 1 || res.Keys[0].Status != "ok" {
		t.Errorf("vault JSON key: %+v", res.Keys)
	}

	// Some writers (PHP) escape "/" too, and Windows ones write "\r\n".
	php := `{"cert":"` + strings.ReplaceAll(strings.ReplaceAll(c.leafPEM, "/", `\/`), "\n", `\r\n`) + `"}`
	if res := Parse(Request{Input: php}); res.Error != "" || len(res.Certs) != 1 {
		t.Errorf(`"\/" and "\r\n": %+v`, res)
	}
}

// OpenSSL's TRUSTED CERTIFICATE (openssl x509 -trustout, Fedora / RHEL
// ca-bundle.trust.crt) is the certificate followed by trust settings.
func TestParseTrustedCertificate(t *testing.T) {
	c := validChain(t)
	// Trust settings as openssl writes them: SEQUENCE { SEQUENCE { OID serverAuth } }.
	trust := []byte{0x30, 0x0c, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01}
	block := pem.EncodeToMemory(&pem.Block{Type: "TRUSTED CERTIFICATE", Bytes: append(append([]byte{}, c.rootDER...), trust...)})
	certs, err := ParsePEMChain(c.leafPEM + string(block))
	if err != nil || len(certs) != 2 || certs[1].Subject.CommonName != "Test Root CA" {
		t.Fatalf("certs %v, err %v", commonNames(certs), err)
	}
}

// A Secret with non-ASCII text (a comment, an annotation) and a byte order
// mark is still read as a Secret, not as a binary file.
func TestParseBytesUTF8Secret(t *testing.T) {
	c := validChain(t)
	yaml := "\ufeff# owner: José Müller\napiVersion: v1\ndata:\n  tls.crt: " +
		base64.StdEncoding.EncodeToString([]byte(c.leafPEM)) + "\nkind: Secret\n"
	res := ParseBytes([]byte(yaml), "")
	if res.Secret == nil || res.Error != "" || len(res.Certs) != 1 {
		t.Errorf("format %q, error %q, %d certs", res.Format, res.Error, len(res.Certs))
	}
}
