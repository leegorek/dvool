package cerxplorer

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/leegorek/dvool/internal/help"
)

// testChain is a throwaway root + leaf, with the leaf's private key.
type testChain struct {
	rootDER, leafDER []byte
	rootPEM, leafPEM string
	leafKeyPEM       string
}

// newTestChain issues a root and a leaf; the leaf is valid until notAfter.
func newTestChain(t *testing.T, notAfter time.Time) testChain {
	t.Helper()
	newKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	rootKey, leafKey := newKey(), newKey()
	notBefore := time.Now().Add(-48 * time.Hour)

	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             notBefore,
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "leaf.test"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		DNSNames:     []string{"leaf.test"},
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, rootTmpl, &leafKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := func(der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	return testChain{
		rootDER: rootDER, leafDER: leafDER,
		rootPEM: certPEM(rootDER), leafPEM: certPEM(leafDER),
		leafKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
	}
}

func validChain(t *testing.T) testChain {
	return newTestChain(t, time.Now().Add(90*24*time.Hour))
}

func TestParseChainAndKey(t *testing.T) {
	c := validChain(t)
	res := Parse(Request{Input: c.leafPEM + c.rootPEM + c.leafKeyPEM})
	if res.Error != "" {
		t.Fatalf("unexpected error: %s", res.Error)
	}
	if len(res.Certs) != 2 || res.Certs[0].CommonName != "leaf.test" {
		t.Fatalf("certs = %+v", res.Certs)
	}
	if !res.Certs[0].LinkOK || !res.Certs[1].LinkOK {
		t.Errorf("chain links should be ok: %q, %q", res.Certs[0].Link, res.Certs[1].Link)
	}
	if len(res.Keys) != 1 || res.Keys[0].Status != "ok" {
		t.Errorf("keys = %+v", res.Keys)
	}
	if p := res.Problems(); len(p) != 0 {
		t.Errorf("problems = %v", p)
	}
}

func TestParseBytesBinary(t *testing.T) {
	c := validChain(t)
	res := ParseBytes(c.leafDER, "")
	if res.Error != "" || len(res.Certs) != 1 {
		t.Fatalf("result = %+v", res)
	}
	if !strings.HasPrefix(res.Format, "binary file") {
		t.Errorf("format = %q, want a binary file label", res.Format)
	}
}

func TestProblems(t *testing.T) {
	expired := newTestChain(t, time.Now().Add(-24*time.Hour))
	other := validChain(t)
	// expired leaf, root first (wrong order), and a key that matches nothing
	res := Parse(Request{Input: expired.rootPEM + expired.leafPEM + other.leafKeyPEM})
	got := strings.Join(res.Problems(), "\n")
	for _, want := range []string{"EXPIRED", "out of order", "Does not match"} {
		if !strings.Contains(got, want) {
			t.Errorf("problems lack %q:\n%s", want, got)
		}
	}
}

func TestProblemsChainWithoutRoot(t *testing.T) {
	c := validChain(t)
	res := Parse(Request{Input: c.leafPEM})
	if res.Certs[0].LinkOK {
		t.Fatal("a leaf without its issuer should report an incomplete chain")
	}
	if p := res.Problems(); len(p) != 0 {
		t.Errorf("a chain that stops before the root is not a problem: %v", p)
	}
}

func TestRun(t *testing.T) {
	c := validChain(t)
	expired := newTestChain(t, time.Now().Add(-24*time.Hour))
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := write("good.pem", []byte(c.leafPEM+c.rootPEM))
	der := write("leaf.der", c.leafDER)
	bad := write("expired.pem", []byte(expired.leafPEM+expired.rootPEM))
	junk := write("junk.txt", []byte("not a certificate"))

	tests := []struct {
		name  string
		args  []string
		stdin string
		code  int
		out   string // substring expected on stdout
	}{
		{"file", []string{good}, "", 0, "leaf.test"},
		{"stdin", nil, c.leafPEM + c.rootPEM, 0, "Signed by #2"},
		{"stdin dash", []string{"-"}, c.rootPEM, 0, "Test Root CA"},
		{"binary file", []string{der}, "", 0, "binary file"},
		{"check ok", []string{"-check", good}, "", 0, "leaf.test"},
		{"check fails", []string{"-check", bad}, "", 1, "EXPIRED"},
		{"flag after file", []string{bad, "-check"}, "", 1, "EXPIRED"},
		{"two files", []string{good, "-v", good}, "", 2, ""},
		{"no check", []string{bad}, "", 0, "EXPIRED"},
		{"parse error", []string{junk}, "", 1, ""},
		{"missing file", []string{filepath.Join(dir, "nope")}, "", 2, ""},
		{"bad flag", []string{"-nope"}, "", 2, ""},
		{"bad flag after file", []string{good, "-nope"}, "", 2, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Run(tt.args, strings.NewReader(tt.stdin), &stdout, &stderr)
			if code != tt.code {
				t.Errorf("exit code = %d, want %d (stderr: %s)", code, tt.code, stderr.String())
			}
			if !strings.Contains(stdout.String(), tt.out) {
				t.Errorf("stdout lacks %q:\n%s", tt.out, stdout.String())
			}
		})
	}
}

func TestRunJSON(t *testing.T) {
	c := validChain(t)
	var stdout, stderr bytes.Buffer
	if code := Run([]string{"-json"}, strings.NewReader(c.leafPEM+c.rootPEM+c.leafKeyPEM), &stdout, &stderr); code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, stderr.String())
	}
	var res Result
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	if len(res.Certs) != 2 || len(res.Keys) != 1 {
		t.Errorf("result = %d certs, %d keys", len(res.Certs), len(res.Keys))
	}
	keyBody := strings.Split(c.leafKeyPEM, "\n")[1] // first base64 line of the key
	if strings.Contains(stdout.String(), keyBody) {
		t.Error("output must never contain the private key")
	}
}

func TestClean(t *testing.T) {
	if got := clean("evil\x1b[31m\nname"); got != "evil?[31m?name" {
		t.Errorf("clean = %q", got)
	}
	// A right-to-left override would show "evil\u202Eexe.doc" as "evilcod.exe".
	if got := clean("evil\u202Eexe.doc\u2066x\u200by"); got != "evil?exe.doc?x?y" {
		t.Errorf("clean bidi = %q", got)
	}
	if got := clean("Zürich Root CA — 東京"); got != "Zürich Root CA — 東京" {
		t.Errorf("clean must keep ordinary text: %q", got)
	}
}

func TestPrintTextColor(t *testing.T) {
	expired := newTestChain(t, time.Now().Add(-24*time.Hour))
	other := validChain(t)
	// expired leaf with no issuer in the input, and a key that matches nothing
	res := Parse(Request{Input: expired.leafPEM + other.leafKeyPEM})

	var plain, colored bytes.Buffer
	printText(&plain, res, false)
	printText(&colored, res, true)

	if strings.Contains(plain.String(), "\x1b") {
		t.Errorf("plain output has escape codes:\n%q", plain.String())
	}
	for _, want := range []string{
		ansiBold + "STATUS" + ansiReset,
		ansiRed + "EXPIRED",                  // expired certificate
		ansiYellow + "Issuer is not present", // chain stops before the root
		ansiRed + "Does not match",           // key mismatch
	} {
		if !strings.Contains(colored.String(), want) {
			t.Errorf("coloured output lacks %q:\n%q", want, colored.String())
		}
	}
	// Colour must not change the layout.
	stripped := strings.NewReplacer(ansiReset, "", ansiBold, "", ansiRed, "", ansiGreen, "", ansiYellow, "").Replace(colored.String())
	if stripped != plain.String() {
		t.Errorf("coloured output differs from plain beyond colour codes:\n%s\n%s", stripped, plain.String())
	}
}

func TestUseColorNotATerminal(t *testing.T) {
	if useColor(&bytes.Buffer{}) {
		t.Error("a buffer is not a terminal")
	}
}

func TestRunVerbose(t *testing.T) {
	c := validChain(t)
	run := func(args ...string) string {
		var stdout, stderr bytes.Buffer
		if code := Run(args, strings.NewReader(c.leafPEM+c.rootPEM), &stdout, &stderr); code != 0 {
			t.Fatalf("exit code = %d, stderr: %s", code, stderr.String())
		}
		return stdout.String()
	}

	out := run("-v")
	for _, want := range []string{
		"#1 leaf.test", "#2 Test Root CA",
		"Subject:       CN=leaf.test",
		"Issuer:        CN=Test Root CA",
		"Valid:", " → ",
		"SANs:          leaf.test",
		"Serial:        02",
		"SHA-256:",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("-v output lacks %q:\n%s", want, out)
		}
	}
	for _, unwanted := range []string{"SHA-1", "decimal", "BEGIN CERTIFICATE"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("-v output should not have %q:\n%s", unwanted, out)
		}
	}
	// -v only adds to the default output.
	if plain := run(); !strings.HasPrefix(out, plain) || strings.Contains(plain, "SHA-256") {
		t.Errorf("default output should be a prefix of -v output without details:\n%s", plain)
	}
}

func TestReadmeSections(t *testing.T) {
	if !strings.HasPrefix(help.Intro(Readme), "# cerxplorer") {
		t.Error("README must start with the \"# cerxplorer\" title and an intro")
	}
	for _, name := range help.Required {
		if help.Section(Readme, name) == "" {
			t.Errorf("README lacks the %q section, which the built-in help needs", name)
		}
	}
}

func TestRunHelp(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Run([]string{"-h"}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{
		"cerxplorer — certificate explorer", "\nUSAGE\n", usageLine,
		"\nINPUT\n", "\nOUTPUT\n", "\nCOMMAND LINE\n", "Exit codes:",
		"-v ", "-json ", "-check ",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("help lacks %q:\n%s", want, out)
		}
	}
	for _, unwanted := range []string{"`", "<!--", "##", "WEB UI", "Limits"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("help should not have %q:\n%s", unwanted, out)
		}
	}
}

// Every flag must be explained in the README's "Command line" section.
func TestReadmeMentionsFlags(t *testing.T) {
	section := help.Section(Readme, help.CommandLine)
	for _, name := range []string{"v", "json", "check", "out", "key"} {
		if !strings.Contains(section, "`-"+name+"`") {
			t.Errorf("README \"Command line\" section does not mention `-%s`", name)
		}
	}
	// ... and the list above must cover every flag the usage line shows.
	if n := strings.Count(usageLine, "[-"); n != 5 {
		t.Errorf("usage line has %d flags; update this test and the README", n)
	}
}
