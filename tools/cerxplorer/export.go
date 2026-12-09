package cerxplorer

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// SaveInfo says what one input can be saved as, in the names of a
// Kubernetes TLS Secret. It carries counts only: the PEM text comes from
// Export, and the private key only when asked for.
type SaveInfo struct {
	TLSCrt int  `json:"tlsCrt"` // certificates for tls.crt: the leaf and its intermediates
	CACrt  int  `json:"caCrt"`  // root CAs for ca.crt
	Key    bool `json:"key"`    // a private key matching the leaf, for tls.key
}

// Files is the PEM text of tls.crt, ca.crt and (only when asked for)
// tls.key, or an error.
type Files struct {
	TLSCrt string `json:"tls.crt,omitempty"`
	CACrt  string `json:"ca.crt,omitempty"`
	TLSKey string `json:"tls.key,omitempty"`
	Error  string `json:"error,omitempty"`
}

// material is what an input held, kept in Result (unexported, so never in
// its JSON) for Export.
type material struct {
	certs []*x509.Certificate
	keys  []crypto.Signer
}

// Export parses the input like Parse and returns its files (see Files).
func Export(r Request, withKey bool) Files {
	return Parse(r).Files(withKey)
}

// Files returns the certificates of a parsed input as PEM files (and, with
// withKey, the leaf's private key, unencrypted PKCS#8).
func (res Result) Files(withKey bool) Files {
	if res.Error != "" {
		return Files{Error: res.Error}
	}
	if res.mat == nil {
		return Files{Error: "no certificates to save" + storeReason(res.Stores)}
	}
	tls, ca, key := res.mat.split()
	if len(tls)+len(ca) == 0 {
		return Files{Error: "no certificates to save"}
	}
	f := Files{TLSCrt: pemCerts(tls), CACrt: pemCerts(ca)}
	if withKey {
		if key == nil {
			return Files{Error: "no private key matching the leaf certificate"}
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return Files{Error: "cannot write the private key: " + err.Error()}
		}
		f.TLSKey = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	}
	return f
}

// storeReason says why a keystore gave no certificates, for "no
// certificates to save": it did not open, or it needs its password.
func storeReason(stores []StoreInfo) string {
	reason := ""
	for _, st := range stores {
		switch st.Status {
		case "error":
			return ": a keystore did not open (" + st.Name + ": " + st.Result + ")"
		case "warn":
			reason = ": a keystore needs its password"
		}
	}
	return reason
}

// newMaterial keeps certs and the private keys found in keyText (PEM or
// base64-wrapped PEM, as CheckKeys reads it; keys that cannot be read, e.g.
// encrypted, are left out) plus more keys.
func newMaterial(certs []*x509.Certificate, keyText string, more ...crypto.Signer) *material {
	m := &material{certs: certs}
	for _, text := range pemTexts(keyText) {
		rest := []byte(text)
		for {
			var b *pem.Block
			b, rest = pem.Decode(rest)
			if b == nil {
				break
			}
			if strings.HasSuffix(b.Type, "PRIVATE KEY") {
				if k, err := parsePrivateKey(b); err == nil {
					m.keys = append(m.keys, k)
				}
			}
		}
	}
	m.keys = append(m.keys, more...)
	return m
}

// saveInfo counts what Export would write; nil when there is nothing.
func (m *material) saveInfo() *SaveInfo {
	tls, ca, key := m.split()
	if len(tls)+len(ca) == 0 {
		return nil
	}
	return &SaveInfo{TLSCrt: len(tls), CACrt: len(ca), Key: key != nil}
}

// split sorts the certificates into tls.crt (the leaf, then each issuer
// found in the input up to, not including, the root) and ca.crt (every root,
// once, in input order), and finds the key of the leaf. Roots are told by
// name (subject = issuer) and being a CA or an old version 1 certificate
// (no CA marking), which costs no signature check; the issuer walk checks
// signatures. The leaf is the end-entity certificate a private key matches,
// else the first one with an issuer of its own, else the first self-signed
// one.
func (m *material) split() (tls, ca []*x509.Certificate, key crypto.Signer) {
	selfNamed := func(c *x509.Certificate) bool { return bytes.Equal(c.RawSubject, c.RawIssuer) }
	isRootName := func(c *x509.Certificate) bool { return selfNamed(c) && (c.IsCA || c.Version < 3) }
	for _, c := range m.certs {
		if isRootName(c) && !contains(ca, c) {
			ca = append(ca, c)
		}
	}
	keyOf := func(c *x509.Certificate) crypto.Signer {
		for _, k := range m.keys {
			if sameKey(c.PublicKey, []crypto.PublicKey{k.Public()}) {
				return k
			}
		}
		return nil
	}
	var leaf, issued, selfSigned *x509.Certificate
	for _, c := range m.certs {
		if c.IsCA || isRootName(c) {
			continue
		}
		if key = keyOf(c); key != nil {
			leaf = c
			break
		}
		if !selfNamed(c) && issued == nil {
			issued = c
		}
		if selfNamed(c) && selfSigned == nil {
			selfSigned = c
		}
	}
	if leaf == nil {
		leaf = issued
	}
	if leaf == nil {
		leaf = selfSigned
	}
	if leaf == nil {
		return nil, ca, nil
	}
	tls = []*x509.Certificate{leaf}
	for cur := leaf; !bytes.Equal(cur.RawSubject, cur.RawIssuer); {
		next := m.issuer(cur, tls)
		if next == nil || isRootName(next) {
			break
		}
		tls = append(tls, next)
		cur = next
	}
	return tls, ca, key
}

// issuer finds the certificate that signed c, not one already in seen;
// at most maxIssuerCandidates signature checks.
func (m *material) issuer(c *x509.Certificate, seen []*x509.Certificate) *x509.Certificate {
	tried := 0
	for _, cand := range m.certs {
		if !bytes.Equal(c.RawIssuer, cand.RawSubject) || contains(seen, cand) {
			continue
		}
		if tried++; tried > maxIssuerCandidates {
			return nil
		}
		if c.CheckSignatureFrom(cand) == nil {
			return cand
		}
	}
	return nil
}

func pemCerts(certs []*x509.Certificate) string {
	var b strings.Builder
	for _, c := range certs {
		b.WriteString(encodePEM(c))
	}
	return b.String()
}

// Saved is the reply of POST /api/cerxplorer/save: the folder and the
// files written into it, or an error.
type Saved struct {
	Dir   string   `json:"dir,omitempty"`
	Files []string `json:"files,omitempty"`
	Error string   `json:"error,omitempty"`
}

// Save writes the files of an input (the key only with withKey) into dir,
// as the command line's -out does. dir must be absolute or start with "~"
// (the user's home folder).
func Save(r Request, withKey bool, dir string) Saved {
	dir, err := expandDir(dir)
	if err != nil {
		return Saved{Error: err.Error()}
	}
	f := Export(r, withKey)
	if f.Error != "" {
		return Saved{Error: f.Error}
	}
	paths, err := saveFiles(dir, f)
	s := Saved{Dir: dir}
	for _, p := range paths {
		s.Files = append(s.Files, filepath.Base(p))
	}
	if err != nil {
		s.Error = err.Error()
	}
	return s
}

// expandDir turns "~" or "~/x" into a path in the home folder and refuses a
// relative path, which would depend on where dvool was started.
func expandDir(dir string) (string, error) {
	dir = strings.TrimSpace(dir)
	if dir == "~" || strings.HasPrefix(dir, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(home, dir[1:])
	}
	if !filepath.IsAbs(dir) {
		return "", fmt.Errorf("folder %q: give an absolute path or one starting with ~", dir)
	}
	return filepath.Clean(dir), nil
}

// saveFiles writes the non-empty files into dir, created if missing (mode
// 0700: it may hold a key): certificates mode 0644, the key 0600. No file
// is overwritten: if one exists, nothing is written. It returns the paths
// written.
func saveFiles(dir string, f Files) ([]string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	type file struct {
		name, text string
		mode       os.FileMode
	}
	var todo []file
	for _, x := range []file{{"tls.crt", f.TLSCrt, 0o644}, {"ca.crt", f.CACrt, 0o644}, {"tls.key", f.TLSKey, 0o600}} {
		if x.text == "" {
			continue
		}
		p := filepath.Join(dir, x.name)
		if _, err := os.Lstat(p); err == nil {
			return nil, fmt.Errorf("%s already exists; nothing saved", p)
		}
		todo = append(todo, file{p, x.text, x.mode})
	}
	var done []string
	for _, x := range todo {
		w, err := os.OpenFile(x.name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, x.mode)
		if err == nil {
			_, err = w.WriteString(x.text)
			if cerr := w.Close(); err == nil {
				err = cerr
			}
		}
		if err != nil {
			return done, err
		}
		done = append(done, x.name)
	}
	return done, nil
}
