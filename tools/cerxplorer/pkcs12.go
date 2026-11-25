package cerxplorer

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	"software.sslmate.com/src/go-pkcs12"
)

// StoreInfo describes one PKCS#12 entry of a Secret (e.g. keystore.p12) and
// whether it could be opened. It never holds the password or the key.
type StoreInfo struct {
	Name   string `json:"name"`   // Secret data key, e.g. "truststore.p12"
	Status string `json:"status"` // "ok", "warn" (password needed) or "error"
	Result string `json:"result"` // human-readable outcome
}

// store is the opened content of a PKCS#12 file.
type store struct {
	chain   []*x509.Certificate // a keystore's certificate and its chain
	trusted []*x509.Certificate // a truststore's trust anchors, each on its own
	keys    []crypto.Signer
}

// openStore decodes a PKCS#12 file as a keystore (one key + chain), a Java
// truststore (trusted certificates only) or, failing both, any mix of
// certificate and key bags. The password is tried as given, then empty. It
// is only used here and never ends up in the result or an error.
func openStore(name string, data []byte, password string) (*store, StoreInfo) {
	info := StoreInfo{Name: name}
	passwords := []string{password}
	if password != "" {
		passwords = append(passwords, "")
	}

	var firstErr error
	for _, pw := range passwords {
		st, err := decodeStore(data, pw)
		if err == nil {
			info.Status, info.Result = "ok", st.summary()
			return st, info
		}
		if !isPasswordErr(err) && firstErr == nil {
			firstErr = err // e.g. "no MAC": the file has no password at all
		}
	}

	switch {
	case firstErr != nil:
		info.Status, info.Result = "error", "Could not read: "+firstErr.Error()
	case password == "":
		info.Status, info.Result = "warn", "Password needed — enter it to open this store"
	default:
		info.Status, info.Result = "error", "Wrong password"
	}
	return nil, info
}

func decodeStore(data []byte, pw string) (*store, error) {
	key, leaf, cas, err := pkcs12.DecodeChain(data, pw)
	if err == nil {
		st := &store{chain: append([]*x509.Certificate{leaf}, cas...)}
		if s, ok := key.(crypto.Signer); ok {
			st.keys = append(st.keys, s)
		}
		return st, nil
	}
	if isPasswordErr(err) {
		return nil, err
	}
	firstErr := err

	if certs, err := pkcs12.DecodeTrustStore(data, pw); err == nil {
		return &store{trusted: certs}, nil
	}

	// Several keys, or certificates without Java's trust marker. ToPEM
	// labels RSA and EC keys "PRIVATE KEY" but encodes them as PKCS#1 /
	// SEC 1, which parsePrivateKey reads either way.
	blocks, err := pkcs12.ToPEM(data, pw) // deprecated, but the only reader for these
	if err != nil {
		return nil, firstErr
	}
	st := &store{}
	for _, b := range blocks {
		switch b.Type {
		case "CERTIFICATE":
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return nil, err
			}
			st.trusted = append(st.trusted, c)
		case "PRIVATE KEY":
			k, err := parsePrivateKey(&pem.Block{Bytes: b.Bytes})
			if err != nil {
				return nil, err
			}
			st.keys = append(st.keys, k)
		}
	}
	return st, nil
}

func isPasswordErr(err error) bool {
	return errors.Is(err, pkcs12.ErrIncorrectPassword) || errors.Is(err, pkcs12.ErrDecryption)
}

// summary is the store's result line, e.g. "keystore: 1 private key, 2 certificates".
func (s *store) summary() string {
	switch {
	case len(s.chain) > 0:
		return fmt.Sprintf("keystore: %s, %s", plural(len(s.keys), "private key"), plural(len(s.chain), "certificate"))
	case len(s.keys) > 0:
		return fmt.Sprintf("PKCS#12: %s, %s", plural(len(s.keys), "private key"), plural(len(s.trusted), "certificate"))
	default:
		return "truststore: " + plural(len(s.trusted), "trusted certificate")
	}
}
