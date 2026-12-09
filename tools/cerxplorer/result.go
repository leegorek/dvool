package cerxplorer

import (
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Result is the outcome of parsing one input. The HTTP API returns it as JSON
// and the command line prints it, so both always agree.
type Result struct {
	Certs  []CertInfo  `json:"certs,omitempty"`
	Format string      `json:"format,omitempty"` // what was detected/used
	Keys   []KeyMatch  `json:"keys,omitempty"`   // private keys found and what they match
	Stores []StoreInfo `json:"stores,omitempty"` // keystores (PKCS#12, JKS; alone or in a Secret) and whether they opened
	Secret *SecretInfo `json:"secret,omitempty"` // set when the input is a Kubernetes Secret
	Save   *SaveInfo   `json:"save,omitempty"`   // what Export can write (counts only)
	Error  string      `json:"error,omitempty"`

	mat *material // certificates and private keys for Export; never in the JSON
}

// Request is one input to parse. The API takes it as its JSON body; the
// command line builds it from a file or stdin.
type Request struct {
	Input  string `json:"input"`
	Format string `json:"format,omitempty"` // "pem", "base64", or empty to autodetect
	// Binary says Input is a binary file the caller base64-encoded, which
	// only changes the label.
	Binary bool `json:"binary,omitempty"`
	// Password opens keystores (.p12, .pfx, .jks), on their own or in a
	// Secret. It is never returned, stored or logged.
	Password string `json:"password,omitempty"`
}

// Parse decodes text input: a certificate chain, a keystore (PKCS#12 or
// JKS) or a Kubernetes Secret.
func Parse(r Request) Result {
	input, format, binary := r.Input, r.Format, r.Binary
	if looksPEM(input) && !binary {
		input = cleanPEM(input)
	}
	if format == "" && !binary {
		if s, ok := ParseSecret(input); ok {
			return secretResult(s, r.Password)
		}
	}

	label := DetectFormat(input)
	// Say what a binary file really was, not how it was transported.
	if binary {
		label = "binary file" + strings.TrimPrefix(label, "base64")
	}
	if format != "pem" {
		if data, kind, ok := storeInput(input); ok {
			var c collected
			c.addStore(kind, "", data, r.Password)
			return c.result(Result{Format: label})
		}
	}

	var (
		certs []*x509.Certificate
		err   error
	)
	switch format {
	case "pem":
		certs, err = ParsePEMChain(input)
	case "base64":
		certs, err = ParseBase64Chain(input)
	default:
		certs, _, err = ParseChain(input)
	}
	if err == errNotCerts {
		// One file or blob that is nothing we know: perhaps a damaged
		// keystore (a cut-off .p12 is no longer recognised as one).
		what := "input" // pasted text
		if binary {
			what = "file"
		}
		err = fmt.Errorf("not a certificate (PEM, DER, PKCS#7) or keystore (PKCS#12, JKS), or the %s is damaged", what)
	}
	if err != nil {
		if label == "base64" {
			// Nothing inside was recognised (empty input, a word like
			// "junk"): "Detected: base64" would only mislead.
			label = ""
		}
		return Result{Format: label, Error: err.Error()}
	}
	res := Result{Certs: Describe(certs), Format: label, Keys: CheckKeys(input, certs), mat: newMaterial(certs, input)}
	res.Save = res.mat.saveInfo()
	return res
}

// ParseBytes decodes the raw contents of a file, text or binary (DER, .p7b,
// .p12, .jks), with the format autodetected. password opens keystores.
func ParseBytes(data []byte, password string) Result {
	if isText(data) {
		// Editors on Windows may start a UTF-8 file with a byte order mark.
		text := strings.TrimPrefix(string(data), "\ufeff")
		return Parse(Request{Input: text, Password: password})
	}
	return Parse(Request{Input: base64.StdEncoding.EncodeToString(data), Binary: true, Password: password})
}

// Problems lists what is wrong with the result: expired or not yet valid
// certificates, broken chain links, private keys that match nothing,
// keystores that could not be opened and Secret entries that disagree. A chain that simply stops before
// the root (e.g. leaf + intermediate, the usual server chain) is not a
// problem: the last certificate's issuer may be missing from the input.
func (r Result) Problems() []string {
	var out []string
	for _, c := range r.Certs {
		if c.Status == "error" {
			out = append(out, fmt.Sprintf("certificate #%d (%s): %s", c.Index, c.CommonName, c.Validity))
		}
		if c.LinkStatus == "error" {
			out = append(out, fmt.Sprintf("certificate #%d (%s): %s", c.Index, c.CommonName, c.Link))
		}
	}
	for _, k := range r.Keys {
		if k.Status == "error" {
			out = append(out, fmt.Sprintf("key #%d: %s", k.Index, k.Result))
		}
	}
	for _, st := range r.Stores {
		if st.Status == "error" {
			out = append(out, fmt.Sprintf("%s: %s", st.Name, st.Result))
		}
	}
	if r.Secret != nil {
		for _, ch := range r.Secret.Checks {
			if ch.Status == "error" {
				out = append(out, fmt.Sprintf("%s: %s", ch.Name, ch.Result))
			}
		}
	}
	return out
}

// secretResult decodes a Kubernetes Secret and runs the usual chain and key
// checks. Each source is its own chain: tls.crt + ca.crt, each keystore, and
// each truststore certificate. Keys (tls.key and those in keystores) are
// matched against all certificates.
func secretResult(s *Secret, password string) Result {
	res := Result{Format: s.Label(), Secret: &s.Info}
	certs, sources, keyPEM, err := s.Decode()
	if err != nil {
		res.Error = err.Error()
		return res
	}

	c := collected{keyPEM: keyPEM}
	if len(certs) > 0 {
		c.chains = append(c.chains, certs)
		c.sources = sources
	}
	pemParts := secretPEM{keys: publicKeys(keyPEM)}
	for i, cert := range certs {
		if sources[i] == "tls.crt" {
			pemParts.tls = append(pemParts.tls, cert)
		} else {
			pemParts.ca = append(pemParts.ca, cert)
		}
	}
	for i, name := range s.stores {
		if i >= maxSecretStores {
			c.stores = append(c.stores, StoreInfo{Name: name, Status: "warn",
				Result: fmt.Sprintf("Not opened: only the first %d keystores of a Secret are opened", maxSecretStores)})
			continue
		}
		data, err := decodeBase64(s.values[name])
		if err != nil {
			c.stores = append(c.stores, StoreInfo{Name: name, Status: "error", Result: err.Error()})
			continue
		}
		if st := c.addStore(name, name, data, password); st != nil {
			if ch := checkStore(name, st, pemParts); ch != nil {
				s.Info.Checks = append(s.Info.Checks, *ch)
			}
		}
	}
	if len(c.chains) == 0 && len(s.stores) == 0 {
		res.Error = "the Secret has no tls.crt, ca.crt or keystore (.p12 / .pfx / .jks) entry"
		return res
	}
	return c.result(res)
}

// maxSecretStores caps the keystores opened from one Secret: real ones
// hold a keystore and a truststore, and each one can cost key derivation.
const maxSecretStores = 16

// collected gathers certificates, as separate chains, and keys from several
// sources, so they are described and checked together.
type collected struct {
	chains  [][]*x509.Certificate
	sources []string // per certificate, in chain order
	keyPEM  string   // PEM text with private keys (a Secret's tls.key)
	keys    []sourcedKey
	stores  []StoreInfo
	// deadline for opening keystores, set by the first addStore
	deadline time.Time
}

type sourcedKey struct {
	source string
	key    crypto.Signer
}

// addStore opens a keystore file named name; its certificates and keys get
// source (empty for a file on its own). It returns the store, nil if it did
// not open.
func (c *collected) addStore(name, source string, data []byte, password string) *store {
	if c.deadline.IsZero() { // one budget for all keystores of the input
		c.deadline = time.Now().Add(storeBudget)
	}
	st, info := openStoreUntil(name, data, password, c.deadline)
	c.stores = append(c.stores, info)
	if st == nil {
		return nil
	}
	for _, ch := range st.chains {
		c.chains = append(c.chains, ch)
		for range ch {
			c.sources = append(c.sources, source)
		}
	}
	for _, cert := range st.trusted {
		c.chains = append(c.chains, []*x509.Certificate{cert})
		c.sources = append(c.sources, source)
	}
	for _, k := range st.keys {
		c.keys = append(c.keys, sourcedKey{source, k})
	}
	return st
}

// result fills res with the described certificates, the key checks and the
// stores. With no certificates (stores that did not open) it is not an
// error: the stores say why.
func (c *collected) result(res Result) Result {
	res.Stores = c.stores
	if len(c.chains) == 0 {
		return res
	}
	var all []*x509.Certificate
	for _, ch := range c.chains {
		all = append(all, ch...)
	}
	res.Certs = DescribeChains(c.chains)
	for i := range res.Certs {
		res.Certs[i].Source = c.sources[i]
	}
	res.Keys = CheckKeys(c.keyPEM, all)
	for i := range res.Keys {
		res.Keys[i].Source = "tls.key"
	}
	var storeKeys []crypto.Signer
	for _, k := range c.keys {
		m := KeyMatch{Index: len(res.Keys) + 1, Source: k.source}
		matchKey(&m, k.key, all)
		res.Keys = append(res.Keys, m)
		storeKeys = append(storeKeys, k.key)
	}
	res.mat = newMaterial(all, c.keyPEM, storeKeys...)
	res.Save = res.mat.saveInfo()
	return res
}

// isText reports whether file contents can be parsed as they are: valid
// UTF-8 without control characters other than tab and line breaks. Text may
// hold any language (a Secret's comment "# owner: José"); anything else is
// treated as a binary file.
func isText(data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}
	for _, r := range string(data) {
		if unicode.IsControl(r) && r != '\t' && r != '\n' && r != '\r' {
			return false
		}
	}
	return true
}
