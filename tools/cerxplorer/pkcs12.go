package cerxplorer

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

// StoreInfo describes one keystore file, PKCS#12 or JKS (alone, or a Secret
// entry such as keystore.p12) and whether it could be opened. It never holds the password
// or the key.
type StoreInfo struct {
	Name   string `json:"name"`   // Secret data key, e.g. "truststore.p12", or "PKCS#12" / "JKS" for a file on its own
	Status string `json:"status"` // "ok", "warn" (password needed) or "error"
	Result string `json:"result"` // human-readable outcome
	// Password: "needed" (none given) or "wrong" when the password kept
	// the store (or its keys) closed; empty otherwise.
	Password string `json:"password,omitempty"`
}

// store is the opened content of a keystore file (PKCS#12 or JKS).
type store struct {
	chains  [][]*x509.Certificate // per private key: its certificate and chain
	trusted []*x509.Certificate   // a truststore's trust anchors, each on its own
	keys    []crypto.Signer
}

// openStore opens a keystore file: JKS (see openJKS), or PKCS#12 as a
// keystore (one key + chain), a Java truststore (trusted certificates only)
// or, failing both, any mix of certificate and key bags. A PKCS#12 password
// is tried as given, then empty. It is only used here and never ends up in
// the result or an error.
func openStore(name string, data []byte, password string) (*store, StoreInfo) {
	return openStoreUntil(name, data, password, time.Now().Add(storeBudget))
}

// openStoreUntil is openStore with a deadline for the PKCS#12 decoding,
// shared by all keystores of one input (see decodeWithin).
func openStoreUntil(name string, data []byte, password string, deadline time.Time) (*store, StoreInfo) {
	if isJKS(data) {
		return openJKS(name, data, password)
	}
	info := StoreInfo{Name: name}
	if bytes.HasPrefix(data, jceksMagic) {
		info.Status, info.Result = "error", "JCEKS keystores are not supported — convert to PKCS#12 with keytool -importkeystore"
		return nil, info
	}
	if err := checkIterations(data); err != nil {
		info.Status, info.Result = "error", "Not opened: "+err.Error()
		return nil, info
	}
	passwords := []string{password}
	if password != "" {
		passwords = append(passwords, "")
	}

	var firstErr error
	for _, pw := range passwords {
		st, err := decodeWithin(deadline, func() (*store, error) { return decodeStore(data, pw) })
		if errors.Is(err, errBudget) {
			info.Status, info.Result = "error", "Not opened: "+err.Error()
			return nil, info
		}
		if errors.Is(err, errBusy) {
			info.Status, info.Result = "warn", "Not opened: "+err.Error()
			return nil, info
		}
		if err == nil {
			info.Status, info.Result = "ok", st.summary()
			return st, info
		}
		if !isPasswordErr(err) && firstErr == nil {
			firstErr = err // e.g. "no MAC": the file has no password at all
		}
	}

	switch {
	case firstErr != nil && !isPKCS12(data):
		// Go's asn1 error ("tags don't match …") says nothing to a user.
		info.Status, info.Result = "error", "Could not read: not a PKCS#12 or JKS file, or it is damaged"
	case firstErr != nil:
		info.Status, info.Result = "error", "Could not read: "+firstErr.Error()
	case password == "":
		info.Status, info.Result, info.Password = "warn", "Password needed — enter it to open this store", "needed"
	default:
		info.Status, info.Result, info.Password = "error", "Wrong password", "wrong"
	}
	return nil, info
}

func decodeStore(data []byte, pw string) (*store, error) {
	key, leaf, cas, err := pkcs12.DecodeChain(data, pw)
	if err == nil {
		st := &store{chains: [][]*x509.Certificate{append([]*x509.Certificate{leaf}, cas...)}}
		if s, ok := key.(crypto.Signer); ok {
			st.keys = append(st.keys, s)
		}
		return st, nil
	}
	if isPasswordErr(err) {
		return nil, err
	}
	firstErr := err

	certs, trustErr := pkcs12.DecodeTrustStore(data, pw)
	if trustErr == nil {
		return &store{trusted: certs}, nil
	}

	// Several keys, or certificates without Java's trust marker. ToPEM
	// labels RSA and EC keys "PRIVATE KEY" but encodes them as PKCS#1 /
	// SEC 1, which parsePrivateKey reads either way.
	blocks, err := pkcs12.ToPEM(data, pw) // deprecated, but the only reader for these
	if err != nil {
		if strings.Contains(trustErr.Error(), "not marked as trusted") {
			return nil, errNoTrustMarker
		}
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

// errNoTrustMarker: certificates only, none marked as trusted, in one bag
// list, which neither go-pkcs12 reader takes (openssl pkcs12 -nokeys
// without -jdktrust makes these).
var errNoTrustMarker = errors.New("a truststore whose certificates lack Java's trust marker (made by openssl pkcs12 -nokeys without -jdktrust); Java does not trust them either, and dvool cannot read it")

func isPasswordErr(err error) bool {
	return errors.Is(err, pkcs12.ErrIncorrectPassword) || errors.Is(err, pkcs12.ErrDecryption)
}

// summary is the store's result line, e.g. "keystore: 1 private key, 2 certificates".
func (s *store) summary() string {
	n := 0
	for _, ch := range s.chains {
		n += len(ch)
	}
	switch {
	case n > 0:
		var parts []string
		if len(s.keys) > 0 {
			parts = append(parts, plural(len(s.keys), "private key"))
		}
		parts = append(parts, plural(n, "certificate"))
		if len(s.trusted) > 0 {
			parts = append(parts, plural(len(s.trusted), "trusted certificate"))
		}
		return "keystore: " + strings.Join(parts, ", ")
	case len(s.keys) > 0:
		return fmt.Sprintf("PKCS#12: %s, %s", plural(len(s.keys), "private key"), plural(len(s.trusted), "certificate"))
	default:
		return "truststore: " + plural(len(s.trusted), "trusted certificate")
	}
}

// oidPKCS7Data is PKCS#7 data, the content type of a PFX's authSafe.
var oidPKCS7Data = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}

// isPKCS12 reports whether b is a DER PKCS#12 (PFX) file: a SEQUENCE of
// version 3 and an authSafe of type data, optionally followed by MAC data.
func isPKCS12(b []byte) bool {
	var pfx struct {
		Version  int
		AuthSafe struct {
			ContentType asn1.ObjectIdentifier
			Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
		}
		MacData asn1.RawValue `asn1:"optional"`
	}
	rest, err := asn1.Unmarshal(b, &pfx)
	return err == nil && len(rest) == 0 && pfx.Version == 3 && pfx.AuthSafe.ContentType.Equal(oidPKCS7Data)
}

// storeInput returns the keystore file in input and its kind ("PKCS#12" or
// "JKS"): one base64 blob (a binary file the caller encoded, or a pasted
// Secret value) that decodes to one.
func storeInput(input string) ([]byte, string, bool) {
	if looksPEM(input) {
		return nil, "", false
	}
	tokens, _ := base64Tokens(input)
	if len(tokens) != 1 {
		return nil, "", false
	}
	b, err := decodeBase64(tokens[0])
	if err != nil {
		return nil, "", false
	}
	if kind := storeKind(b); kind != "" {
		return b, kind, true
	}
	return nil, "", false
}

// storeKind names the keystore format of b, or "" if it is none.
func storeKind(b []byte) string {
	switch {
	case isPKCS12(b):
		return "PKCS#12"
	case isJKS(b):
		return "JKS"
	case bytes.HasPrefix(b, jceksMagic):
		return "JCEKS"
	}
	return ""
}

// storeBudget is how long the keystores of one input may take to open. A
// PKCS#12 file can ask for any number of key derivation iterations inside
// its encrypted parts, which checkIterations cannot see and go-pkcs12 does
// not cap; normal files open in milliseconds.
var storeBudget = 5 * time.Second

// decodeSlot lets one PKCS#12 decoding run at a time in the whole process.
// Go cannot stop key derivation that is under way, so a decoding past its
// deadline keeps running in the background until it is done; with one slot,
// that costs at most one CPU core however many such files come in.
var decodeSlot = make(chan struct{}, 1)

var errBudget = errors.New("gave up after a few seconds — the file asks for too much key derivation work")

// errBusy: the slot stayed taken by an earlier decoding past its deadline,
// so this file was never tried and is not to blame.
var errBusy = errors.New("another keystore is still being decoded — try again in a moment")

// decodeWithin runs decode in the decoding slot. It returns errBusy if the
// slot is not free before deadline, errBudget if decode does not finish
// before it.
func decodeWithin(deadline time.Time, decode func() (*store, error)) (*store, error) {
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case decodeSlot <- struct{}{}:
	case <-timer.C:
		return nil, errBusy
	}
	type result struct {
		st  *store
		err error
	}
	done := make(chan result, 1)
	go func() {
		defer func() { <-decodeSlot }()
		st, err := decode()
		done <- result{st, err}
	}()
	select {
	case r := <-done:
		return r.st, r.err
	case <-timer.C:
		return nil, errBudget
	}
}

// maxPBEIterations caps the key derivation work a PKCS#12 file may ask for.
// go-pkcs12 takes the iteration counts from the file, so a crafted file
// could keep it busy for hours. Real files use 2048 (OpenSSL), 10000 (Java)
// or a few hundred thousand; each store may be decoded several times. A
// variable, so tests can lower it.
var maxPBEIterations = 1_000_000

var (
	oidPKCS12PBE = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1} // prefix of the PKCS#12 PBE algorithms
	oidPBKDF2    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12} // also inside PBES2 and PBMAC1
)

// checkIterations refuses a PKCS#12 file that asks for more than
// maxPBEIterations key derivation rounds anywhere in its readable parts:
// the MAC, and PBE / PBKDF2 parameters of encrypted data and keys. Bags
// inside encrypted data are only checked by go-pkcs12 itself.
func checkIterations(der []byte) error {
	limit := big.NewInt(int64(maxPBEIterations))
	highest := new(big.Int)
	note := func(n *big.Int) {
		if n != nil && n.Cmp(highest) > 0 {
			highest.Set(n)
		}
	}

	var pfx struct {
		Version  int
		AuthSafe asn1.RawValue
		MacData  struct {
			Mac        asn1.RawValue
			Salt       []byte
			Iterations *big.Int `asn1:"optional"`
		} `asn1:"optional"`
	}
	if _, err := asn1.Unmarshal(der, &pfx); err == nil {
		note(pfx.MacData.Iterations)
	}
	scanIterations(der, 0, note)

	if highest.Cmp(limit) > 0 {
		return fmt.Errorf("the file asks for %s key derivation iterations, more than the %d allowed", highest, maxPBEIterations)
	}
	return nil
}

// scanIterations walks DER elements, descending into constructed ones and
// into OCTET STRINGs (PKCS#12 wraps its contents in them), and reports the
// iteration count of every PKCS#12 PBE or PBKDF2 algorithm identifier.
func scanIterations(b []byte, depth int, note func(*big.Int)) {
	if depth > 32 {
		return
	}
	for len(b) > 0 {
		var v asn1.RawValue
		rest, err := asn1.Unmarshal(b, &v)
		if err != nil {
			return
		}
		b = rest
		switch {
		case v.IsCompound:
			if v.Class == asn1.ClassUniversal && v.Tag == asn1.TagSequence {
				note(algorithmIterations(v.Bytes))
			}
			scanIterations(v.Bytes, depth+1, note)
		case v.Class == asn1.ClassUniversal && v.Tag == asn1.TagOctetString:
			scanIterations(v.Bytes, depth+1, note)
		}
	}
}

// algorithmIterations returns the iteration count if body is an
// AlgorithmIdentifier of a PKCS#12 PBE algorithm (params: salt, iterations)
// or PBKDF2 (params: salt, iterationCount, ...), else nil.
func algorithmIterations(body []byte) *big.Int {
	var oid asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(body, &oid)
	if err != nil {
		return nil
	}
	isPBE := len(oid) == len(oidPKCS12PBE)+1 && oid[:len(oidPKCS12PBE)].Equal(oidPKCS12PBE)
	if !isPBE && !oid.Equal(oidPBKDF2) {
		return nil
	}
	var params asn1.RawValue
	if _, err := asn1.Unmarshal(rest, &params); err != nil || params.Tag != asn1.TagSequence {
		return nil
	}
	var salt asn1.RawValue
	rest, err = asn1.Unmarshal(params.Bytes, &salt)
	if err != nil {
		return nil
	}
	n := new(big.Int)
	if _, err := asn1.Unmarshal(rest, &n); err != nil {
		return nil
	}
	return n
}
