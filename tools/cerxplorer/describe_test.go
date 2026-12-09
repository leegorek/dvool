package cerxplorer

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"strings"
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

// signedBy issues a certificate from tmpl, signed by parent (and its key).
func signedBy(t *testing.T, tmpl, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl.SerialNumber = big.NewInt(2)
	tmpl.NotBefore = time.Now().Add(-time.Hour)
	tmpl.NotAfter = time.Now().Add(90 * 24 * time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestChainLinkIssuerNotCA(t *testing.T) {
	tests := []struct {
		name   string
		issuer *x509.Certificate
		want   string
	}{
		{"not a CA", &x509.Certificate{
			Subject: pkix.Name{CommonName: "issuer"}, BasicConstraintsValid: true,
		}, "Signed by #2, but #2 is not a CA"},
		{"no cert signing usage", &x509.Certificate{
			Subject: pkix.Name{CommonName: "issuer"}, BasicConstraintsValid: true, IsCA: true,
			KeyUsage: x509.KeyUsageDigitalSignature,
		}, "Signed by #2, but #2 lacks the certificate signing key usage"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			tt.issuer.SerialNumber = big.NewInt(1)
			tt.issuer.NotBefore = time.Now().Add(-time.Hour)
			tt.issuer.NotAfter = time.Now().Add(90 * 24 * time.Hour)
			der, err := x509.CreateCertificate(rand.Reader, tt.issuer, tt.issuer, &key.PublicKey, key)
			if err != nil {
				t.Fatal(err)
			}
			issuer, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			leaf := signedBy(t, &x509.Certificate{Subject: pkix.Name{CommonName: "leaf"}}, issuer, key)
			info := Describe([]*x509.Certificate{leaf, issuer})[0]
			if info.LinkOK || info.Link != tt.want {
				t.Errorf("link = %q (ok %v), want %q", info.Link, info.LinkOK, tt.want)
			}
		})
	}
}

func TestChainLink(t *testing.T) {
	a, b := validChain(t), validChain(t) // same names, different keys
	parse := func(der []byte) *x509.Certificate {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	leafA, rootA, leafB, rootB := parse(a.leafDER), parse(a.rootDER), parse(b.leafDER), parse(b.rootDER)

	tests := []struct {
		name   string
		certs  []*x509.Certificate
		want   string
		wantOK bool
	}{
		{"signed by next", []*x509.Certificate{leafA, rootA}, "Signed by #2", true},
		{"root ends the chain", []*x509.Certificate{rootA}, "Self-signed — chain ends at a root", true},
		{"issuer missing", []*x509.Certificate{leafA}, "Issuer is not present in this input — chain is incomplete", false},
		{"next is someone else", []*x509.Certificate{leafA, leafB}, "Issuer does not match subject of #2 — chain is out of order or incomplete", false},
		{"same name, other key (rotated CA)", []*x509.Certificate{leafA, rootB}, "Signature does not verify against #2", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			self := make([]bool, len(tt.certs))
			for k, c := range tt.certs {
				self[k] = isSelfSigned(c)
			}
			got, ok := chainLink(tt.certs, self, 0, 0)
			if got != tt.want || ok != tt.wantOK {
				t.Errorf("chainLink = %q, %v; want %q, %v", got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestValidity(t *testing.T) {
	c := selfSigned(t, &x509.Certificate{Subject: pkix.Name{CommonName: "v.test"}}) // valid for 90 days
	tests := []struct {
		name       string
		now        time.Time
		wantPrefix string
		wantStatus string
	}{
		{"valid", c.NotBefore.Add(time.Hour), "Valid — expires in", "ok"},
		{"expiring soon", c.NotAfter.Add(-10 * 24 * time.Hour), "Valid — expires in 10 days", "warn"},
		{"expired", c.NotAfter.Add(3 * time.Hour), "EXPIRED 3 hours ago", "error"},
		{"not yet valid", c.NotBefore.Add(-2 * time.Hour), "Not yet valid — becomes valid in 2 hours", "error"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			text, status := validity(c, tt.now)
			if !strings.HasPrefix(text, tt.wantPrefix) || status != tt.wantStatus {
				t.Errorf("validity = %q, %q; want prefix %q, %q", text, status, tt.wantPrefix, tt.wantStatus)
			}
		})
	}
}

// A chain that stops short links to its issuer in another chain, e.g. a
// keystore's leaf and the truststore's root.
func TestDescribeChainsAcrossChains(t *testing.T) {
	a, b := validChain(t), validChain(t)
	parse := func(der []byte) *x509.Certificate {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	leafA, rootA, rootB := parse(a.leafDER), parse(a.rootDER), parse(b.rootDER)

	got := DescribeChains([][]*x509.Certificate{{leafA}, {rootA}})
	if got[0].Link != "Signed by #2" || got[0].LinkStatus != "ok" || got[1].LinkStatus != "ok" {
		t.Errorf("issuer in another chain: %q (%s), %q (%s)", got[0].Link, got[0].LinkStatus, got[1].Link, got[1].LinkStatus)
	}
	got = DescribeChains([][]*x509.Certificate{{leafA}, {rootB}})
	if got[0].LinkStatus != "warn" {
		t.Errorf("no issuer anywhere: %q (%s)", got[0].Link, got[0].LinkStatus)
	}
}

// An issuer in another chain must carry the certificate's issuer name; a
// matching key alone is not enough (as in Go's own Verify).
func TestDescribeChainsIssuerName(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(subject, issuer string, serial int64) *x509.Certificate {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: subject},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		}
		parent := &x509.Certificate{Subject: pkix.Name{CommonName: issuer}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	child := issue("child", "Real CA", 1)
	other := issue("Other CA", "Other CA", 2) // same key, other name
	real := issue("Real CA", "Real CA", 3)

	if got := DescribeChains([][]*x509.Certificate{{child}, {other}}); got[0].LinkStatus != "warn" {
		t.Errorf("issuer with another name: %q (%s)", got[0].Link, got[0].LinkStatus)
	}
	if got := DescribeChains([][]*x509.Certificate{{child}, {other}, {real}}); got[0].Link != "Signed by #3" {
		t.Errorf("issuer with the right name: %q (%s)", got[0].Link, got[0].LinkStatus)
	}
}

// Many stores whose certificates have no issuer in the input (e.g. a
// truststore of intermediates) must not try every pair: that took 20 s for
// 400 certificates before names were compared first.
func TestDescribeChainsManyChainsFast(t *testing.T) {
	var chains [][]*x509.Certificate
	for i := range 400 {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 1)), Subject: pkix.Name{CommonName: fmt.Sprintf("intermediate %d", i)},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		}
		parent := &x509.Certificate{Subject: pkix.Name{CommonName: fmt.Sprintf("absent root %d", i)}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		chains = append(chains, []*x509.Certificate{c})
	}
	start := time.Now()
	DescribeChains(chains)
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("400 chains took %v", d)
	}
}

// The same certificate twice in a row, as in Vault's issuing_ca + ca_chain:
// yellow "listed twice", not a broken chain; the second copy links on.
func TestDescribeDuplicate(t *testing.T) {
	c := validChain(t)
	parse := func(der []byte) *x509.Certificate {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	leaf, root := parse(c.leafDER), parse(c.rootDER)
	got := Describe([]*x509.Certificate{leaf, root, root})
	if got[0].LinkStatus != "ok" || got[2].LinkStatus != "ok" {
		t.Errorf("links: %q (%s), %q (%s)", got[0].Link, got[0].LinkStatus, got[2].Link, got[2].LinkStatus)
	}
	if got[1].Link != "Same certificate as #3 — listed twice" || got[1].LinkStatus != "warn" {
		t.Errorf("duplicate: %q (%s)", got[1].Link, got[1].LinkStatus)
	}
	if p := (Result{Certs: got}).Problems(); len(p) != 0 {
		t.Errorf("problems = %v, want none", p)
	}
}

// Roots one after another are a bundle, not a broken chain, and the cert
// before them may be signed by any of them (ca.crt with the old and new
// root during a CA rotation, in either order).
func TestDescribeRootBundle(t *testing.T) {
	a, b := validChain(t), validChain(t)
	parse := func(der []byte) *x509.Certificate {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	leaf, root, other := parse(a.leafDER), parse(a.rootDER), parse(b.rootDER) // other: same name, other key

	for _, tt := range []struct {
		name  string
		certs []*x509.Certificate
		want  []string
	}{
		{"issuer root first", []*x509.Certificate{leaf, root, other},
			[]string{"Signed by #2", "Self-signed — chain ends at a root", "Self-signed — chain ends at a root"}},
		{"issuer root second", []*x509.Certificate{leaf, other, root},
			[]string{"Signed by #3", "Self-signed — chain ends at a root", "Self-signed — chain ends at a root"}},
	} {
		got := Describe(tt.certs)
		for i, w := range tt.want {
			if got[i].Link != w || got[i].LinkStatus != "ok" {
				t.Errorf("%s: #%d = %q (%s), want %q", tt.name, i+1, got[i].Link, got[i].LinkStatus, w)
			}
		}
	}

	// A root followed by a cert that is not a root is still out of order.
	if got := Describe([]*x509.Certificate{root, leaf}); got[0].LinkStatus != "error" {
		t.Errorf("root before leaf: %q (%s)", got[0].Link, got[0].LinkStatus)
	}
}

// Many chains whose certificates all share one name but do not sign each
// other (a crafted store) must stay fast: at most maxIssuerCandidates
// signature checks per certificate.
func TestDescribeChainsSameNameFast(t *testing.T) {
	var chains [][]*x509.Certificate
	for i := range 600 {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		outside, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 1)), Subject: pkix.Name{CommonName: "X"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, outside)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		chains = append(chains, []*x509.Certificate{c})
	}
	start := time.Now()
	DescribeChains(chains)
	// about 1.5 s on 2 cores (as GitHub runners have); 40 s without the cap
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("600 same-name chains took %v", d)
	}
}

// Many chains whose issuer name matches many others (a crafted truststore):
// the issuer search stops after maxCrossChecks signature checks in all.
func TestDescribeChainsCrossBudget(t *testing.T) {
	_, signer, _ := ed25519.GenerateKey(rand.Reader)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	name := pkix.Name{CommonName: "X"}
	n := maxCrossChecks/maxIssuerCandidates + 2
	var chains [][]*x509.Certificate
	for i := 0; i < n; i++ {
		tpl := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)), Subject: name,
			NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, signer) // not self-signed: other key
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		chains = append(chains, []*x509.Certificate{c})
	}
	out := DescribeChains(chains)
	if got := out[0].Link; got != "Issuer is not present in this input — chain is incomplete" {
		t.Errorf("first chain: %q", got)
	}
	if got := out[n-1].Link; got != issuerNotSearched {
		t.Errorf("last chain: %q, want %q", got, issuerNotSearched)
	}
}

// The whole chain twice (cat fullchain.pem chain.pem): the root before the
// second copy says the chain repeats, yellow, not "out of order".
func TestDescribeRepeatedChain(t *testing.T) {
	c := validChain(t)
	var certs []*x509.Certificate
	for _, der := range [][]byte{c.leafDER, c.rootDER, c.leafDER, c.rootDER} {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		certs = append(certs, cert)
	}
	got := Describe(certs)
	if got[1].Link != "#3 repeats #1 — chain listed again" || got[1].LinkStatus != "warn" {
		t.Errorf("repeat: %q (%s)", got[1].Link, got[1].LinkStatus)
	}
	if p := (Result{Certs: got}).Problems(); len(p) != 0 {
		t.Errorf("problems = %v, want none", p)
	}
}
