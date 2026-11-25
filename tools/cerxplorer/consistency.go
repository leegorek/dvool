package cerxplorer

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
)

// Check is one consistency check between a Secret's entries, e.g. whether
// keystore.p12 holds the same certificate as tls.crt.
type Check struct {
	Name   string `json:"name"`   // e.g. "keystore.p12 ↔ tls.crt"
	Status string `json:"status"` // "ok", "warn" or "error"
	Result string `json:"result"` // human-readable outcome
}

// secretPEM is what a Secret's PEM entries hold, to compare the keystores
// against.
type secretPEM struct {
	tls  []*x509.Certificate // tls.crt: leaf first (if in order), then intermediates
	ca   []*x509.Certificate // ca.crt
	keys []crypto.PublicKey  // public keys of tls.key
}

// checkStore compares an opened keystore with the Secret's PEM entries: a
// keystore (it has a private key entry) against tls.crt and tls.key, a
// truststore against ca.crt. It returns nil when there is nothing to
// compare with.
func checkStore(name string, st *store, p secretPEM) *Check {
	if len(st.chains) > 0 {
		return checkKeystore(name, st, p)
	}
	return checkTruststore(name, st, p)
}

func checkKeystore(name string, st *store, p secretPEM) *Check {
	if len(p.tls) == 0 {
		return nil
	}
	ch := &Check{}
	want := tlsLeaf(p.tls)

	// The key entry whose certificate is the tls.crt leaf, else the first
	// one with a certificate.
	var chain []*x509.Certificate
	keyIndex := -1
	for i, c := range st.chains {
		if len(c) == 0 {
			continue
		}
		if keyIndex < 0 || bytes.Equal(c[0].Raw, want.Raw) {
			chain, keyIndex = c, i
		}
		if bytes.Equal(c[0].Raw, want.Raw) {
			break
		}
	}
	if chain == nil {
		return nil
	}

	var errs, warns []string
	if leaf := chain[0]; !bytes.Equal(leaf.Raw, want.Raw) {
		if leaf.NotAfter.Before(want.NotAfter) {
			errs = append(errs, fmt.Sprintf("holds an older certificate than tls.crt: %s, not after %s (tls.crt: %s)",
				certName(leaf), formatDate(leaf), formatDate(want)))
		} else {
			errs = append(errs, fmt.Sprintf("holds a different certificate than tls.crt: %s, not after %s (tls.crt: %s, not after %s)",
				certName(leaf), formatDate(leaf), certName(want), formatDate(want)))
		}
	}
	for _, c := range chain[1:] {
		if !contains(p.tls, c) && !contains(p.ca, c) {
			errs = append(errs, fmt.Sprintf("holds %s, which is not in tls.crt or ca.crt", certName(c)))
		}
	}
	for _, c := range p.tls {
		if c != want && !contains(chain, c) {
			warns = append(warns, fmt.Sprintf("lacks %s from tls.crt, so clients may get an incomplete chain", certName(c)))
		}
	}

	keyNote := ""
	switch {
	case len(p.keys) == 0:
		keyNote = "no tls.key to compare"
	case keyIndex >= len(st.keys):
		keyNote = "key not compared (locked without the password)"
	case !sameKey(st.keys[keyIndex].Public(), p.keys):
		errs = append(errs, "its private key differs from tls.key")
	}

	ch.Name = name + " ↔ tls.crt"
	if keyNote == "" {
		ch.Name += " + tls.key"
	}
	ok := "same certificate chain"
	if keyNote == "" {
		ok += " and private key"
	} else {
		ok += "; " + keyNote
	}
	ch.set(errs, warns, ok)
	return ch
}

// tlsLeaf returns the server certificate of tls.crt: the first one that is
// not a CA, so a misordered tls.crt (reported by the chain check) is still
// compared by its leaf. Without one, the first certificate.
func tlsLeaf(certs []*x509.Certificate) *x509.Certificate {
	for _, c := range certs {
		if !c.IsCA {
			return c
		}
	}
	return certs[0]
}

func checkTruststore(name string, st *store, p secretPEM) *Check {
	if len(p.ca) == 0 || len(st.trusted) == 0 {
		return nil
	}
	ch := &Check{Name: name + " ↔ ca.crt"}
	var errs, warns []string
	for _, c := range p.ca {
		if !contains(st.trusted, c) {
			errs = append(errs, fmt.Sprintf("lacks %s from ca.crt", certName(c)))
		}
	}
	for _, c := range st.trusted {
		if !contains(p.ca, c) {
			warns = append(warns, fmt.Sprintf("also trusts %s, which is not in ca.crt", certName(c)))
		}
	}
	ch.set(errs, warns, "same CA certificates as ca.crt")
	return ch
}

// set fills in the status and result: errors win over warnings.
func (c *Check) set(errs, warns []string, ok string) {
	switch {
	case len(errs) > 0:
		c.Status, c.Result = "error", strings.Join(append(errs, warns...), "; ")
	case len(warns) > 0:
		c.Status, c.Result = "warn", strings.Join(warns, "; ")
	default:
		c.Status, c.Result = "ok", ok
	}
}

func contains(certs []*x509.Certificate, c *x509.Certificate) bool {
	for _, d := range certs {
		if bytes.Equal(d.Raw, c.Raw) {
			return true
		}
	}
	return false
}

func sameKey(pub crypto.PublicKey, keys []crypto.PublicKey) bool {
	type equaler interface{ Equal(crypto.PublicKey) bool }
	e, ok := pub.(equaler)
	if !ok {
		return false
	}
	for _, k := range keys {
		if e.Equal(k) {
			return true
		}
	}
	return false
}

func certName(c *x509.Certificate) string {
	return firstNonEmpty(c.Subject.CommonName, shortName(c.Subject.String()))
}

func formatDate(c *x509.Certificate) string {
	return c.NotAfter.UTC().Format("2006-01-02")
}

// publicKeys returns the public keys of the unencrypted private keys in a
// PEM text (a Secret's tls.key).
func publicKeys(text string) []crypto.PublicKey {
	var out []crypto.PublicKey
	rest := []byte(text)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return out
		}
		if !strings.Contains(b.Type, "PRIVATE KEY") {
			continue
		}
		if s, err := parsePrivateKey(b); err == nil {
			out = append(out, s.Public())
		}
	}
}
