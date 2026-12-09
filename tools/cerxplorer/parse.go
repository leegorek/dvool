package cerxplorer

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// pemCertTypes are the PEM block labels we treat as certificates. Anything
// else in the input (keys, CSRs, DH params) is skipped rather than rejected,
// so a combined "cert + key" dump can be pasted in unedited.
var pemCertTypes = map[string]bool{
	"CERTIFICATE":         true,
	"X509 CERTIFICATE":    true,
	"TRUSTED CERTIFICATE": true,
}

// pemPKCS7Types are the labels OpenSSL uses when it writes a .p7b bundle in
// PEM form. Such a block holds a whole chain, which is expanded in place.
var pemPKCS7Types = map[string]bool{
	"PKCS7":             true,
	"PKCS #7":           true,
	"PKCS7 SIGNED DATA": true,
}

// ParsePEMChain reads every certificate-bearing block from a PEM bundle,
// preserving the order they appear in the input.
func ParsePEMChain(in string) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	var skipped []string
	block := 0

	rest := []byte(in)
	for {
		b, next, err := nextPEM(rest, block+1)
		if err != nil {
			return nil, err
		}
		if b == nil {
			break
		}
		rest = next
		block++

		switch {
		case pemCertTypes[b.Type]:
			der := b.Bytes
			if b.Type == "TRUSTED CERTIFICATE" {
				der = withoutTrust(der)
			}
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				return nil, fmt.Errorf("PEM block #%d: %w", block, err)
			}
			certs = append(certs, cert)

		case pemPKCS7Types[b.Type]:
			inner, err := ParsePKCS7(b.Bytes)
			if err != nil {
				return nil, fmt.Errorf("PEM block #%d (%s): %w", block, b.Type, err)
			}
			certs = append(certs, inner...)

		default:
			skipped = append(skipped, b.Type)
		}
	}

	if len(certs) == 0 {
		if len(skipped) > 0 {
			return nil, fmt.Errorf("no certificates found (input contained %s)", strings.Join(uniq(skipped), ", "))
		}
		return nil, errors.New("no valid PEM blocks found — expected at least one complete " +
			"-----BEGIN CERTIFICATE----- … -----END CERTIFICATE----- section")
	}
	return certs, nil
}

// pemBegin starts every PEM block.
var pemBegin = []byte("-----BEGIN")

// nextPEM decodes the PEM block at the next BEGIN line of rest and returns it
// with the text after it; nil when rest has no BEGIN line. pem.Decode skips a
// block it cannot read (bad base64, END missing), so a damaged or cut-off
// block would vanish without a word: nextPEM reports it as block #n instead.
func nextPEM(rest []byte, n int) (*pem.Block, []byte, error) {
	i := bytes.Index(rest, pemBegin)
	if i < 0 {
		return nil, nil, nil
	}
	rest = rest[i:]
	b, after := pem.Decode(rest)
	if b == nil || bytes.Contains(rest[len(pemBegin):len(rest)-len(after)], pemBegin) {
		return nil, nil, fmt.Errorf("PEM block #%d is damaged or cut off", n)
	}
	return b, after, nil
}

// ParseBase64Chain reads certificates from base64-encoded input. The usual
// case is a whole PEM chain encoded as one line, which is how a certificate is
// stored in a Kubernetes TLS secret, so the decoded bytes are checked for PEM
// first. Raw DER and PKCS#7 bundles are accepted too — they arrive from the
// same places and cost nothing to support.
//
// The outer shape is equally forgiving, accepting a bare blob, a comma- or
// quote-separated list of base64 strings, or plain PEM.
func ParseBase64Chain(in string) ([]*x509.Certificate, error) {
	if looksPEM(in) {
		return ParsePEMChain(in)
	}

	tokens, err := base64Tokens(in)
	if err != nil {
		return nil, err
	}
	if len(tokens) == 0 {
		return nil, errors.New("no base64 data found")
	}

	// Errors name the entry only when there are several.
	entry := func(i int, err error) error {
		if len(tokens) == 1 {
			return err
		}
		return fmt.Errorf("entry #%d: %w", i+1, err)
	}
	var certs []*x509.Certificate
	for i, tok := range tokens {
		decoded, err := decodeBase64(tok)
		if err != nil {
			return nil, entry(i, err)
		}
		got, err := certsFromBytes(decoded)
		if err != nil {
			return nil, entry(i, err)
		}
		certs = append(certs, got...)
	}

	if len(certs) == 0 {
		return nil, errors.New("no certificates found in the base64 input")
	}
	return certs, nil
}

// ParseChain detects the input format and parses it. It returns the
// certificates and a short label of what was detected, including what was
// inside (e.g. "base64 → PKCS#7 bundle"), so the user does not have to pick
// the format.
func ParseChain(in string) ([]*x509.Certificate, string, error) {
	var (
		certs []*x509.Certificate
		err   error
	)
	if looksPEM(in) {
		certs, err = ParsePEMChain(in)
	} else {
		certs, err = ParseBase64Chain(in)
	}
	return certs, DetectFormat(in), err
}

// DetectFormat describes the input's outer format and what it contains, for
// display only: "PEM · 3× CERTIFICATE", "base64 → PEM · 3× CERTIFICATE",
// "base64 → PKCS#7 bundle", "base64 list (2 entries) → DER". It never
// fails; parts it cannot recognise are left out.
func DetectFormat(in string) string {
	if looksPEM(in) {
		return "PEM · " + pemContents(in)
	}

	tokens, _ := base64Tokens(in)
	outer := "base64"
	if len(tokens) > 1 {
		outer = fmt.Sprintf("base64 list (%d entries)", len(tokens))
	}

	var kinds []string
	for _, tok := range tokens {
		b, err := decodeBase64(tok)
		if err != nil {
			continue
		}
		switch {
		case looksPEM(string(b)):
			kinds = append(kinds, "PEM · "+pemContents(string(b)))
		case isDER(b):
			kinds = append(kinds, "DER")
		case isPKCS7(b):
			kinds = append(kinds, "PKCS#7 bundle")
		case storeKind(b) != "":
			kinds = append(kinds, storeKind(b))
		}
	}
	if len(kinds) == 0 {
		return outer
	}
	return outer + " → " + strings.Join(uniq(kinds), ", ")
}

// pemContents summarises the PEM block types in s, in order of first
// appearance: "3× CERTIFICATE, PRIVATE KEY (ignored)".
func pemContents(s string) string {
	counts := map[string]int{}
	var order []string
	rest := []byte(s)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if counts[b.Type] == 0 {
			order = append(order, b.Type)
		}
		counts[b.Type]++
	}
	if len(order) == 0 {
		return "no complete blocks"
	}
	parts := make([]string, 0, len(order))
	for _, t := range order {
		switch {
		case pemCertTypes[t]:
			parts = append(parts, fmt.Sprintf("%d× %s", counts[t], t))
		case pemPKCS7Types[t]:
			parts = append(parts, "PKCS#7 bundle")
		case strings.Contains(t, "PRIVATE KEY"):
			parts = append(parts, fmt.Sprintf("%d× %s", counts[t], t))
		default:
			parts = append(parts, t+" (ignored)")
		}
	}
	return strings.Join(parts, ", ")
}

func isDER(b []byte) bool {
	certs, err := x509.ParseCertificates(b)
	return err == nil && len(certs) > 0
}

func isPKCS7(b []byte) bool {
	_, err := ParsePKCS7(b)
	return err == nil
}

// certsFromBytes works out what a decoded blob actually is. PEM is tried first
// because base64-wrapped PEM is by far the most common paste; a malformed
// PKCS#7 bundle reports its own error rather than the generic one, so a broken
// .p7b says what is wrong with it.
func certsFromBytes(b []byte) ([]*x509.Certificate, error) {
	if looksPEM(string(b)) {
		return ParsePEMChain(string(b))
	}
	if certs, err := x509.ParseCertificates(b); err == nil && len(certs) > 0 {
		return certs, nil
	}
	certs, err := ParsePKCS7(b)
	if err == nil {
		return certs, nil
	}
	if !errors.Is(err, errNotPKCS7) {
		return nil, err
	}
	return nil, errNotCerts
}

// errNotCerts is certsFromBytes's error for bytes it does not recognise.
var errNotCerts = errors.New("decoded data is not PEM, DER certificates, or a PKCS#7 bundle")

// withoutTrust returns the certificate of an OpenSSL "TRUSTED CERTIFICATE"
// (openssl x509 -trustout; Fedora / RHEL ca-bundle.trust.crt): the DER
// certificate followed by OpenSSL's trust settings, which are ignored.
func withoutTrust(der []byte) []byte {
	var cert asn1.RawValue
	if _, err := asn1.Unmarshal(der, &cert); err != nil {
		return der // let x509 report what is wrong
	}
	return cert.FullBytes
}

func looksPEM(s string) bool {
	return strings.Contains(s, "-----BEGIN")
}

// cleanPEM makes PEM text from other tools readable by pem.Decode, which
// wants every "-----BEGIN" / "-----END …-----" line on its own:
//   - JSON output (vault read -format=json, kubectl -o json, Terraform
//     state) writes line breaks as "\n", and some writers "/" as "\/":
//     unescaped when a "-----\n" (or "-----\r\n") shows the PEM is
//     written that way
//   - markers inside a line (`"cert": "-----BEGIN …`, `…-----",`) get a
//     line of their own
//   - blanks around every line are stripped, so PEM copied out of YAML (a
//     Secret's stringData, a ConfigMap's "|" block, Helm values) decodes
func cleanPEM(s string) string {
	if strings.Contains(s, `-----\n`) || strings.Contains(s, `-----\r\n`) {
		s = strings.NewReplacer(`\r\n`, "\n", `\n`, "\n", `\/`, "/").Replace(s)
	}
	s = strings.ReplaceAll(s, "-----BEGIN", "\n-----BEGIN")
	s = rePEMEnd.ReplaceAllString(s, "$1\n")
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimSpace(l)
	}
	return strings.Join(lines, "\n")
}

// rePEMEnd matches a PEM end marker, e.g. "-----END CERTIFICATE-----".
var rePEMEnd = regexp.MustCompile(`(-----END [A-Z0-9 ]+-----)`)

// base64Tokens splits the input into individual base64 strings. A bare blob
// keeps its internal newlines (they are stripped at decode time) so that a
// wrapped 64-column base64 body still decodes as one unit.
func base64Tokens(in string) ([]string, error) {
	trimmed := strings.TrimSpace(in)
	if trimmed == "" {
		return nil, errors.New("input is empty")
	}

	if strings.ContainsAny(trimmed, ",\"'") {
		fields := strings.FieldsFunc(trimmed, func(r rune) bool {
			return r == ',' || r == '"' || r == '\''
		})
		return nonEmpty(fields), nil
	}

	return []string{trimmed}, nil
}

// decodeBase64 accepts padded and unpadded, standard and URL-safe alphabets,
// and ignores all whitespace. Certificates arrive from too many sources to be
// strict about which variant was used.
func decodeBase64(s string) ([]byte, error) {
	s = strings.Join(strings.Fields(s), "")
	if s == "" {
		return nil, errors.New("empty base64 string")
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("not valid base64")
}

func nonEmpty(in []string) []string {
	var out []string
	for _, s := range in {
		if strings.TrimSpace(s) != "" {
			out = append(out, s)
		}
	}
	return out
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
