package cerxplorer

import (
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Result is the outcome of parsing one input. The HTTP API returns it as JSON
// and the command line prints it, so both always agree.
type Result struct {
	Certs  []CertInfo  `json:"certs,omitempty"`
	Format string      `json:"format,omitempty"` // what was detected/used
	Keys   []KeyMatch  `json:"keys,omitempty"`   // private keys found and what they match
	Secret *SecretInfo `json:"secret,omitempty"` // set when the input is a Kubernetes Secret
	Error  string      `json:"error,omitempty"`
}

// Request is one input to parse. The API takes it as its JSON body; the
// command line builds it from a file or stdin.
type Request struct {
	Input  string `json:"input"`
	Format string `json:"format,omitempty"` // "pem", "base64", or empty to autodetect
	// Binary says Input is a binary file the caller base64-encoded, which
	// only changes the label.
	Binary bool `json:"binary,omitempty"`
	// Password opens a Secret's .p12 / .pfx entries. It is never returned,
	// stored or logged.
	Password string `json:"password,omitempty"`
}

// Parse decodes text input: a certificate chain or a Kubernetes Secret.
func Parse(r Request) Result {
	input, format, binary := r.Input, r.Format, r.Binary
	if format == "" && !binary {
		if s, ok := ParseSecret(input); ok {
			return secretResult(s, r.Password)
		}
	}

	var (
		certs []*x509.Certificate
		label string
		err   error
	)
	switch format {
	case "pem":
		certs, err = ParsePEMChain(input)
		label = DetectFormat(input)
	case "base64":
		certs, err = ParseBase64Chain(input)
		label = DetectFormat(input)
	default:
		certs, label, err = ParseChain(input)
	}
	// Say what a binary file really was, not how it was transported.
	if binary {
		label = "binary file" + strings.TrimPrefix(label, "base64")
	}
	if err != nil {
		return Result{Format: label, Error: err.Error()}
	}
	return Result{Certs: Describe(certs), Format: label, Keys: CheckKeys(input, certs)}
}

// ParseBytes decodes the raw contents of a file, text or binary (DER, .p7b),
// with the format autodetected. password opens a Secret's .p12 / .pfx entries.
func ParseBytes(data []byte, password string) Result {
	if isText(data) {
		return Parse(Request{Input: string(data), Password: password})
	}
	return Parse(Request{Input: base64.StdEncoding.EncodeToString(data), Binary: true})
}

// Problems lists what is wrong with the result: expired or not yet valid
// certificates, broken chain links, private keys that match nothing and
// PKCS#12 stores that could not be opened. A chain that simply stops before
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
	if r.Secret != nil {
		for _, st := range r.Secret.Stores {
			if st.Status == "error" {
				out = append(out, fmt.Sprintf("%s: %s", st.Name, st.Result))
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

	var chains [][]*x509.Certificate
	if len(certs) > 0 {
		chains = append(chains, certs)
	}
	type storeKey struct {
		source string
		key    crypto.Signer
	}
	var keys []storeKey
	for _, name := range s.stores {
		data, err := decodeBase64(s.values[name])
		if err != nil {
			s.Info.Stores = append(s.Info.Stores, StoreInfo{Name: name, Status: "error", Result: err.Error()})
			continue
		}
		st, info := openStore(name, data, password)
		s.Info.Stores = append(s.Info.Stores, info)
		if st == nil {
			continue
		}
		if len(st.chain) > 0 {
			chains = append(chains, st.chain)
		}
		for _, c := range st.trusted {
			chains = append(chains, []*x509.Certificate{c})
		}
		for range len(st.chain) + len(st.trusted) {
			sources = append(sources, name)
		}
		for _, k := range st.keys {
			keys = append(keys, storeKey{name, k})
		}
	}

	if len(chains) == 0 {
		if len(s.stores) == 0 {
			res.Error = "the Secret has no tls.crt, ca.crt or .p12 / .pfx entry with certificates"
		}
		return res // stores that did not open say why in Secret.Stores
	}

	var all []*x509.Certificate
	for _, ch := range chains {
		all = append(all, ch...)
	}
	res.Certs = DescribeChains(chains)
	for i := range res.Certs {
		res.Certs[i].Source = sources[i]
	}
	res.Keys = CheckKeys(keyPEM, all)
	for i := range res.Keys {
		res.Keys[i].Source = "tls.key"
	}
	for _, k := range keys {
		m := KeyMatch{Index: len(res.Keys) + 1, Source: k.source}
		matchKey(&m, k.key, all)
		res.Keys = append(res.Keys, m)
	}
	return res
}

// isText reports whether file contents can be parsed as they are: PEM, or
// plain printable text. Anything else is treated as a binary file.
func isText(data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}
	if looksPEM(string(data)) {
		return true
	}
	for _, b := range data {
		if b != '\t' && b != '\n' && b != '\r' && (b < 0x20 || b > 0x7e) {
			return false
		}
	}
	return true
}
