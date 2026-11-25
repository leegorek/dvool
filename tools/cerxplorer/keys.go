package cerxplorer

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
)

// KeyMatch is the result of checking one private key found in the input
// against the certificates found next to it.
type KeyMatch struct {
	Index  int    `json:"index"`            // 1-based, in input order
	Key    string `json:"key"`              // "EC P-256", "RSA 2048 bits", ...
	Result string `json:"result"`           // human-readable outcome
	Status string `json:"status"`           // "ok", "error" or "warn"
	Source string `json:"source,omitempty"` // Secret data key it came from, e.g. "tls.key"
}

// CheckKeys finds private keys in the input (plain PEM, or base64-wrapped
// PEM) and reports, for each, which certificate's public key it matches.
// The key itself is never returned or logged.
func CheckKeys(in string, certs []*x509.Certificate) []KeyMatch {
	var out []KeyMatch
	for _, text := range pemTexts(in) {
		rest := []byte(text)
		for {
			var b *pem.Block
			b, rest = pem.Decode(rest)
			if b == nil {
				break
			}
			if !strings.Contains(b.Type, "PRIVATE KEY") {
				continue
			}
			m := KeyMatch{Index: len(out) + 1}
			checkKey(&m, b, certs)
			out = append(out, m)
		}
	}
	return out
}

func checkKey(m *KeyMatch, b *pem.Block, certs []*x509.Certificate) {
	if b.Type == "ENCRYPTED PRIVATE KEY" || b.Headers["Proc-Type"] != "" {
		m.Key, m.Status = "encrypted", "warn"
		m.Result = "Key is encrypted — cannot check it without the passphrase"
		return
	}

	signer, err := parsePrivateKey(b)
	if err != nil {
		m.Key, m.Status = b.Type, "error"
		m.Result = "Could not read key: " + err.Error()
		return
	}
	matchKey(m, signer, certs)
}

// matchKey reports which certificate's public key belongs to signer.
func matchKey(m *KeyMatch, signer crypto.Signer, certs []*x509.Certificate) {
	m.Key = keyName(signer.Public())

	type equaler interface{ Equal(crypto.PublicKey) bool }
	pub, ok := signer.Public().(equaler)
	if !ok {
		m.Status, m.Result = "warn", "Key type cannot be compared"
		return
	}
	for i, c := range certs {
		if pub.Equal(c.PublicKey) {
			m.Status = "ok"
			m.Result = fmt.Sprintf("Matches certificate #%d (%s)", i+1, firstNonEmpty(c.Subject.CommonName, c.Subject.String()))
			return
		}
	}
	m.Status = "error"
	m.Result = "Does not match any certificate in this input"
}

// parsePrivateKey reads PKCS#8, PKCS#1 (RSA) and SEC 1 (EC) keys.
func parsePrivateKey(b *pem.Block) (crypto.Signer, error) {
	if k, err := x509.ParsePKCS8PrivateKey(b.Bytes); err == nil {
		if s, ok := k.(crypto.Signer); ok {
			return s, nil
		}
		return nil, fmt.Errorf("unsupported key type %T", k)
	}
	if k, err := x509.ParsePKCS1PrivateKey(b.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParseECPrivateKey(b.Bytes); err == nil {
		return k, nil
	}
	return nil, fmt.Errorf("not a PKCS#8, PKCS#1 or EC private key")
}

func keyName(pub crypto.PublicKey) string {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d bits", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "EC " + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	default:
		return fmt.Sprintf("%T", pub)
	}
}

// pemTexts returns the PEM text(s) in the input: the input itself if it is
// PEM, otherwise every base64 entry that decodes to PEM.
func pemTexts(in string) []string {
	if looksPEM(in) {
		return []string{in}
	}
	tokens, _ := base64Tokens(in)
	var out []string
	for _, tok := range tokens {
		if b, err := decodeBase64(tok); err == nil && looksPEM(string(b)) {
			out = append(out, string(b))
		}
	}
	return out
}
