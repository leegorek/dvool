package cerxplorer

import (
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

// Parse decodes text input: a certificate chain or a Kubernetes Secret.
// format is "pem", "base64", or empty to autodetect. binary says the input is
// a binary file that the caller base64-encoded, which only changes the label.
func Parse(input, format string, binary bool) Result {
	if format == "" && !binary {
		if s, ok := ParseSecret(input); ok {
			return secretResult(s)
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
// with the format autodetected.
func ParseBytes(data []byte) Result {
	if isText(data) {
		return Parse(string(data), "", false)
	}
	return Parse(base64.StdEncoding.EncodeToString(data), "", true)
}

// Problems lists what is wrong with the result: expired or not yet valid
// certificates, broken chain links and private keys that match nothing.
// A chain that simply stops before the root (e.g. leaf + intermediate, the
// usual server chain) is not a problem: the last certificate's issuer may be
// missing from the input.
func (r Result) Problems() []string {
	var out []string
	for i, c := range r.Certs {
		if c.Status == "error" {
			out = append(out, fmt.Sprintf("certificate #%d (%s): %s", c.Index, c.CommonName, c.Validity))
		}
		// The last certificate's link is only ever broken by a missing issuer.
		if !c.LinkOK && i < len(r.Certs)-1 {
			out = append(out, fmt.Sprintf("certificate #%d (%s): %s", c.Index, c.CommonName, c.Link))
		}
	}
	for _, k := range r.Keys {
		if k.Status == "error" {
			out = append(out, fmt.Sprintf("key #%d: %s", k.Index, k.Result))
		}
	}
	return out
}

// secretResult decodes a Kubernetes Secret and runs the usual chain and key
// checks on its tls.crt, ca.crt and tls.key.
func secretResult(s *Secret) Result {
	res := Result{Format: s.Label(), Secret: &s.Info}
	certs, sources, keyPEM, err := s.Decode()
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.Certs = Describe(certs)
	for i := range res.Certs {
		res.Certs[i].Source = sources[i]
	}
	res.Keys = CheckKeys(keyPEM, certs)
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
