package cerxplorer

import (
	"bytes"
	"crypto"
	"crypto/sha1"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf16"
)

// JKS is Java's own keystore format (before PKCS#12 became the default):
//
//	magic 0xFEEDFEED, version (1 or 2), entry count, then per entry:
//	  tag (1 = private key, 2 = trusted certificate), alias, timestamp,
//	  key:     protected key, certificate chain
//	  trusted: one certificate
//	then a SHA-1 digest over password + "Mighty Aphrodite" + all of the above.
//
// Certificates are stored in the clear; only the private keys and the
// file's integrity need the password.

var (
	jksMagic   = []byte{0xfe, 0xed, 0xfe, 0xed}
	jceksMagic = []byte{0xce, 0xce, 0xce, 0xce}

	// oidJKSKeyProtector is Sun's proprietary key protection algorithm.
	oidJKSKeyProtector = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 42, 2, 17, 1, 1}
)

// jksEntry is one keystore entry. key is the protected private key, nil for
// a trusted certificate.
type jksEntry struct {
	alias string
	key   []byte
	certs []*x509.Certificate
}

// isJKS reports whether b starts like a JKS keystore.
func isJKS(b []byte) bool {
	if len(b) < 12 || !bytes.Equal(b[:4], jksMagic) {
		return false
	}
	v := binary.BigEndian.Uint32(b[4:8])
	return v == 1 || v == 2
}

// jksReader reads big-endian fields and remembers the first error, so the
// parser can read field after field and check once.
type jksReader struct {
	b   []byte
	err error
}

func (r *jksReader) next(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || n > len(r.b) {
		r.err = errors.New("JKS file is truncated")
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *jksReader) u16() int {
	if b := r.next(2); b != nil {
		return int(binary.BigEndian.Uint16(b))
	}
	return 0
}

func (r *jksReader) u32() int {
	if b := r.next(4); b != nil {
		return int(binary.BigEndian.Uint32(b))
	}
	return 0
}

func (r *jksReader) utf() string { return string(r.next(r.u16())) }

func (r *jksReader) cert(version int) *x509.Certificate {
	if version == 2 {
		if t := r.utf(); r.err == nil && t != "X.509" {
			r.err = fmt.Errorf("JKS certificate of type %q is not supported", t)
		}
	}
	der := r.next(r.u32())
	if r.err != nil {
		return nil
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		r.err = err
	}
	return c
}

// parseJKS reads the entries of a JKS file. It does not check the digest.
func parseJKS(b []byte) ([]jksEntry, error) {
	if len(b) < 32 {
		return nil, errors.New("JKS file is truncated")
	}
	r := &jksReader{b: b[4 : len(b)-sha1.Size]}
	version := r.u32()
	count := r.u32()

	var entries []jksEntry
	for i := 0; i < count && r.err == nil; i++ {
		tag := r.u32()
		e := jksEntry{alias: r.utf()}
		r.next(8) // timestamp
		switch tag {
		case 1:
			e.key = r.next(r.u32())
			n := r.u32()
			for j := 0; j < n && r.err == nil; j++ {
				e.certs = append(e.certs, r.cert(version))
			}
			if n == 0 && r.err == nil {
				r.err = fmt.Errorf("private key entry %q has no certificate", e.alias)
			}
		case 2:
			e.certs = []*x509.Certificate{r.cert(version)}
		default:
			if r.err == nil {
				r.err = fmt.Errorf("unknown JKS entry type %d", tag)
			}
		}
		entries = append(entries, e)
	}
	if r.err == nil && len(r.b) != 0 {
		r.err = errors.New("JKS file has trailing data")
	}
	if r.err != nil {
		return nil, r.err
	}
	return entries, nil
}

// jksPassword is the password as Java hashes it: UTF-16, big-endian.
func jksPassword(password string) []byte {
	var out []byte
	for _, c := range utf16.Encode([]rune(password)) {
		out = append(out, byte(c>>8), byte(c))
	}
	return out
}

// jksDigestOK checks the file's integrity digest with password.
func jksDigestOK(b []byte, password string) bool {
	h := sha1.New()
	h.Write(jksPassword(password))
	h.Write([]byte("Mighty Aphrodite"))
	h.Write(b[:len(b)-sha1.Size])
	return subtle.ConstantTimeCompare(h.Sum(nil), b[len(b)-sha1.Size:]) == 1
}

// jksKey unprotects a private key entry (Sun's KeyProtector): the key is
// XORed with a stream of SHA-1(password + previous digest), started from a
// random salt, and followed by SHA-1(password + key) as a check.
func jksKey(protected []byte, password string) (crypto.Signer, error) {
	var info struct {
		Algorithm struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.RawValue `asn1:"optional"`
		}
		Data []byte
	}
	if _, err := asn1.Unmarshal(protected, &info); err != nil {
		return nil, fmt.Errorf("reading protected key: %w", err)
	}
	if !info.Algorithm.Algorithm.Equal(oidJKSKeyProtector) {
		return nil, fmt.Errorf("key protection %s is not supported", info.Algorithm.Algorithm)
	}
	d := info.Data
	if len(d) < 2*sha1.Size {
		return nil, errors.New("protected key is too short")
	}
	salt, enc, check := d[:sha1.Size], d[sha1.Size:len(d)-sha1.Size], d[len(d)-sha1.Size:]

	pw := jksPassword(password)
	key := make([]byte, len(enc))
	digest := salt
	for i := 0; i < len(enc); i += sha1.Size {
		h := sha1.New()
		h.Write(pw)
		h.Write(digest)
		digest = h.Sum(nil)
		for j := 0; j < sha1.Size && i+j < len(enc); j++ {
			key[i+j] = enc[i+j] ^ digest[j]
		}
	}

	h := sha1.New()
	h.Write(pw)
	h.Write(key)
	if subtle.ConstantTimeCompare(h.Sum(nil), check) != 1 {
		return nil, errWrongKeyPassword
	}
	k, err := x509.ParsePKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("unsupported key type %T", k)
	}
	return s, nil
}

var errWrongKeyPassword = errors.New("wrong password for the private key")

// openJKS opens a JKS keystore. Its certificates can be read without the
// password; the password checks the file's integrity and unlocks the keys.
func openJKS(name string, data []byte, password string) (*store, StoreInfo) {
	info := StoreInfo{Name: name}
	entries, err := parseJKS(data)
	if err != nil {
		info.Status, info.Result = "error", "Could not read: "+err.Error()
		return nil, info
	}
	// A wrong password still shows the certificates, which JKS keeps
	// readable without one: only the keys and the integrity need it.
	wrong := password != "" && !jksDigestOK(data, password)
	if wrong {
		password = ""
	}

	st := &store{}
	locked := 0
	for _, e := range entries {
		if e.key == nil {
			st.trusted = append(st.trusted, e.certs...)
			continue
		}
		st.chains = append(st.chains, e.certs)
		if password == "" {
			locked++
			continue
		}
		k, err := jksKey(e.key, password)
		if err != nil {
			info.Status, info.Result = "error", fmt.Sprintf("Key %q: %v", e.alias, err)
			return nil, info
		}
		st.keys = append(st.keys, k)
	}

	info.Status, info.Result = "ok", "JKS "+st.summary()
	if wrong {
		unchecked := "integrity"
		if len(st.chains) > 0 {
			unchecked = "private keys and integrity"
		}
		info.Status, info.Result, info.Password = "error", "Wrong password — "+info.Result+"; "+unchecked+" not checked", "wrong"
		return st, info
	}
	if password == "" {
		need := "check its integrity"
		if locked > 0 {
			need = fmt.Sprintf("read %s and check its integrity", plural(locked, "private key"))
		}
		info.Status, info.Result, info.Password = "warn", info.Result+" — password needed to "+need, "needed"
	}
	return st, info
}
