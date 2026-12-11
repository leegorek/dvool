package cerxplorer

import (
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"strings"
	"testing"
)

// jksTestEntry is an entry for writeJKS: key is a PKCS#8 key (nil for a
// trusted certificate), protected with keyPassword.
type jksTestEntry struct {
	alias       string
	key         []byte
	keyPassword string
	certs       [][]byte
}

// writeJKS writes a JKS keystore the way Java's JavaKeyStore.engineStore does.
func writeJKS(t *testing.T, version uint32, password string, entries ...jksTestEntry) []byte {
	t.Helper()
	var b bytes.Buffer
	u16 := func(n int) { binary.Write(&b, binary.BigEndian, uint16(n)) }
	u32 := func(n int) { binary.Write(&b, binary.BigEndian, uint32(n)) }
	utf := func(s string) { u16(len(s)); b.WriteString(s) }
	cert := func(der []byte) {
		if version == 2 {
			utf("X.509")
		}
		u32(len(der))
		b.Write(der)
	}

	b.Write(jksMagic)
	u32(int(version))
	u32(len(entries))
	for _, e := range entries {
		if e.key == nil {
			u32(2)
		} else {
			u32(1)
		}
		utf(e.alias)
		b.Write(make([]byte, 8)) // timestamp
		if e.key == nil {
			cert(e.certs[0])
			continue
		}
		protected := protectJKSKey(t, e.key, e.keyPassword)
		u32(len(protected))
		b.Write(protected)
		u32(len(e.certs))
		for _, c := range e.certs {
			cert(c)
		}
	}
	h := sha1.New()
	h.Write(jksPassword(password))
	h.Write([]byte("Mighty Aphrodite"))
	h.Write(b.Bytes())
	b.Write(h.Sum(nil))
	return b.Bytes()
}

// protectJKSKey is Sun's KeyProtector.protect.
func protectJKSKey(t *testing.T, key []byte, password string) []byte {
	t.Helper()
	pw := jksPassword(password)
	salt := make([]byte, sha1.Size)
	rand.Read(salt)
	enc := make([]byte, len(key))
	digest := salt
	for i := 0; i < len(key); i += sha1.Size {
		h := sha1.New()
		h.Write(pw)
		h.Write(digest)
		digest = h.Sum(nil)
		for j := 0; j < sha1.Size && i+j < len(key); j++ {
			enc[i+j] = key[i+j] ^ digest[j]
		}
	}
	h := sha1.New()
	h.Write(pw)
	h.Write(key)
	data := append(append(append([]byte{}, salt...), enc...), h.Sum(nil)...)

	out, err := asn1.Marshal(struct {
		Algorithm struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.RawValue
		}
		Data []byte
	}{struct {
		Algorithm  asn1.ObjectIdentifier
		Parameters asn1.RawValue
	}{oidJKSKeyProtector, asn1.NullRawValue}, data})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// testJKS is a keystore with the leaf's key + chain (leaf, root) and the
// root as a trusted certificate.
func testJKS(t *testing.T, c testChain, version uint32, password, keyPassword string) []byte {
	b, _ := pem.Decode([]byte(c.leafKeyPEM))
	return writeJKS(t, version, password,
		jksTestEntry{alias: "www", key: b.Bytes, keyPassword: keyPassword, certs: [][]byte{c.leafDER, c.rootDER}},
		jksTestEntry{alias: "root", certs: [][]byte{c.rootDER}},
	)
}

func TestOpenJKS(t *testing.T) {
	c := validChain(t)
	full := "JKS keystore: 1 private key, 2 certificates, 1 trusted certificate"
	tests := []struct {
		name       string
		data       []byte
		password   string
		wantStatus string
		wantResult string
		wantKeys   int
	}{
		{"v2", testJKS(t, c, 2, "demo", "demo"), "demo", "ok", full, 1},
		{"v1", testJKS(t, c, 1, "demo", "demo"), "demo", "ok", full, 1},
		{"unicode password", testJKS(t, c, 2, "pässwörd", "pässwörd"), "pässwörd", "ok", full, 1},
		{"no password", testJKS(t, c, 2, "demo", "demo"), "", "warn",
			"JKS keystore: 2 certificates, 1 trusted certificate — password needed to read 1 private key and check its integrity", 0},
		{"wrong password: certificates still listed", testJKS(t, c, 2, "demo", "demo"), "nope", "error",
			"Wrong password — JKS keystore: 2 certificates, 1 trusted certificate; private keys and integrity not checked", 0},
		{"other key password", testJKS(t, c, 2, "demo", "other"), "demo", "error", `Key "www": wrong password for the private key`, 0},
		{"truncated", testJKS(t, c, 2, "demo", "demo")[:60], "demo", "error", "Could not read: JKS file is truncated", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st, info := openStore("keystore.jks", tt.data, tt.password)
			if info.Status != tt.wantStatus || info.Result != tt.wantResult {
				t.Errorf("got %+v, want %q, %q", info, tt.wantStatus, tt.wantResult)
			}
			if tt.wantStatus == "error" && strings.HasPrefix(tt.wantResult, "Wrong password") && (st == nil || len(st.chains) != 1) {
				t.Errorf("wrong password: store %+v, want its certificates", st)
			}
			if st != nil && len(st.keys) != tt.wantKeys {
				t.Errorf("got %d keys, want %d", len(st.keys), tt.wantKeys)
			}
			wantPw := ""
			switch {
			case strings.HasPrefix(tt.wantResult, "Wrong password"):
				wantPw = "wrong"
			case tt.wantStatus == "warn":
				wantPw = "needed"
			}
			if info.Password != wantPw {
				t.Errorf("Password %q, want %q", info.Password, wantPw)
			}
		})
	}

	_, info := openStore("x.jceks", append(append([]byte{}, jceksMagic...), 0, 0, 0, 2, 0, 0, 0, 0), "demo")
	if info.Status != "error" || !strings.HasPrefix(info.Result, "JCEKS keystores are not supported") {
		t.Errorf("JCEKS: %+v", info)
	}
}

func TestJKSInSecretAndAlone(t *testing.T) {
	c := validChain(t)
	ks := testJKS(t, c, 2, "changeit", "changeit")
	ts := writeJKS(t, 2, "changeit", jksTestEntry{alias: "root", certs: [][]byte{c.rootDER}})
	b64 := base64.StdEncoding.EncodeToString
	in := "data:\n  keystore.jks: " + b64(ks) + "\n  truststore.jks: " + b64(ts) + "\nkind: Secret\n"

	res := Parse(Request{Input: in, Password: "changeit"})
	if res.Error != "" || len(res.Certs) != 4 || len(res.Stores) != 2 {
		t.Fatalf("Secret: %+v", res)
	}
	if res.Certs[0].Source != "keystore.jks" || res.Certs[3].Source != "truststore.jks" {
		t.Errorf("sources = %q, %q", res.Certs[0].Source, res.Certs[3].Source)
	}
	if len(res.Keys) != 1 || res.Keys[0].Result != "Matches certificate #1 (leaf.test)" {
		t.Errorf("keys = %+v", res.Keys)
	}
	if p := res.Problems(); len(p) != 0 {
		t.Errorf("problems = %v", p)
	}

	// Without the password the certificates still show; nothing is a problem.
	res = Parse(Request{Input: in})
	if len(res.Certs) != 4 || len(res.Keys) != 0 || res.Stores[0].Status != "warn" || len(res.Problems()) != 0 {
		t.Errorf("Secret, no password: %+v", res)
	}

	res = ParseBytes(ks, "changeit")
	if res.Format != "binary file → JKS" || len(res.Stores) != 1 || res.Stores[0].Name != "JKS" || len(res.Certs) != 3 {
		t.Errorf("alone: %+v", res)
	}
}

func TestIsJKS(t *testing.T) {
	c := validChain(t)
	for name, tt := range map[string]struct {
		in   []byte
		want bool
	}{
		"JKS":       {testJKS(t, c, 2, "demo", "demo"), true},
		"DER cert":  {c.leafDER, false},
		"short":     {jksMagic, false},
		"version 3": {append(append([]byte{}, jksMagic...), 0, 0, 0, 3, 0, 0, 0, 0), false},
	} {
		if got := isJKS(tt.in); got != tt.want {
			t.Errorf("%s: isJKS = %v, want %v", name, got, tt.want)
		}
	}
}

// A key entry without certificates is refused, not a crash.
func TestJKSKeyEntryWithoutCertificate(t *testing.T) {
	c := validChain(t)
	b, _ := pem.Decode([]byte(c.leafKeyPEM))
	ks := writeJKS(t, 2, "pw",
		jksTestEntry{alias: "k", key: b.Bytes, keyPassword: "pw"},
		jksTestEntry{alias: "root", certs: [][]byte{c.rootDER}})

	res := ParseBytes(ks, "pw")
	if len(res.Stores) != 1 || res.Stores[0].Status != "error" ||
		res.Stores[0].Result != `Could not read: private key entry "k" has no certificate` {
		t.Errorf("alone: %+v", res.Stores)
	}
	in := "  tls.crt: " + base64.StdEncoding.EncodeToString([]byte(c.leafPEM)) +
		"\n  keystore.jks: " + base64.StdEncoding.EncodeToString(ks) + "\n"
	if res := Parse(Request{Input: in, Password: "pw"}); len(res.Problems()) != 1 {
		t.Errorf("in a Secret: problems = %v", res.Problems())
	}
}

// Empty chains, from any store, are skipped when chains are described.
func TestDescribeChainsEmptyChain(t *testing.T) {
	c := validChain(t)
	leaf, err := x509.ParseCertificate(c.leafDER)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(c.rootDER)
	if err != nil {
		t.Fatal(err)
	}
	got := DescribeChains([][]*x509.Certificate{nil, {leaf}, {}, {root}})
	if len(got) != 2 || got[0].Link != "Signed by #2" {
		t.Errorf("got %+v", got)
	}
}
