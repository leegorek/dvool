package cerxplorer

import (
	"bytes"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// Field is one labelled row in a certificate's detail table. Values is a list
// so that multi-valued extensions (SANs, CRL URLs) render as separate lines
// instead of one unreadable comma soup.
type Field struct {
	Label  string   `json:"label"`
	Values []string `json:"values"`
	Mono   bool     `json:"mono"`
	Status string   `json:"status,omitempty"` // "", "ok", "warn", "error"
}

// CertInfo is everything the UI shows for a single certificate.
type CertInfo struct {
	Index      int     `json:"index"`
	Position   string  `json:"position"` // "End-entity (leaf)", "Intermediate CA", ...
	Subject    string  `json:"subject"`
	CommonName string  `json:"commonName"`
	Issuer     string  `json:"issuer"`
	NotAfter   string  `json:"notAfter"`
	Validity   string  `json:"validity"`
	Status     string  `json:"status"`
	KeyInfo    string  `json:"keyInfo"`
	Link       string  `json:"link"`
	LinkOK     bool    `json:"linkOk"`
	LinkStatus string  `json:"linkStatus"` // "ok"; "warn": last of its chain with issuer missing, listed twice in a row, or followed by a repeat; "error"
	Fields     []Field `json:"fields"`
	PEM        string  `json:"pem"`
	Source     string  `json:"source,omitempty"` // Secret data key it came from, e.g. "tls.crt"
}

// Describe converts a parsed chain into display records, preserving input
// order and annotating how each certificate relates to the one after it.
func Describe(certs []*x509.Certificate) []CertInfo {
	return DescribeChains([][]*x509.Certificate{certs})
}

// maxIssuerCandidates caps the signature checks when looking for a
// chain's issuer in the other chains; maxCrossChecks caps them for all
// chains of one input together (a crafted truststore holds thousands).
const (
	maxIssuerCandidates = 8
	maxCrossChecks      = 64
)

// issuerNotSearched is the link text of a chain whose issuer was not looked
// for in the other chains because maxCrossChecks ran out.
const issuerNotSearched = "Issuer not looked for in the other chains — too many certificates to compare"

// DescribeChains is Describe for several independent chains, e.g. a Secret's
// tls.crt + ca.crt and its keystore: certificates are numbered across all of
// them, but each is linked only to the next one in its own chain.
// A chain whose last issuer is missing from it, but present in another
// chain (a keystore's intermediate and the truststore's root), links there.
func DescribeChains(chains [][]*x509.Certificate) []CertInfo {
	var out []CertInfo
	var all []*x509.Certificate
	for _, chain := range chains {
		out = append(out, describeChain(chain, len(out))...)
		all = append(all, chain...)
	}
	if len(chains) < 2 {
		return out
	}
	last, checks := -1, 0
	for _, chain := range chains {
		if len(chain) == 0 {
			continue
		}
		last += len(chain)
		info := &out[last]
		if info.LinkOK {
			continue
		}
		tried := 0
		for j, issuer := range all {
			// Names first: a signature check is slow, and an issuer must
			// carry the certificate's issuer name (as Go's own Verify does).
			if j == last || !bytes.Equal(all[last].RawIssuer, issuer.RawSubject) {
				continue
			}
			// Real inputs have one or two certificates of a name; many
			// (a crafted store) would make this quadratic.
			if tried++; tried > maxIssuerCandidates {
				break
			}
			if checks++; checks > maxCrossChecks {
				info.Link = issuerNotSearched
				break
			}
			if all[last].CheckSignatureFrom(issuer) == nil {
				info.Link = fmt.Sprintf("Signed by #%d", j+1)
				info.LinkOK, info.LinkStatus = true, "ok"
				break
			}
		}
	}
	return out
}

// describeChain describes one chain whose first certificate is number
// first+1 overall.
func describeChain(certs []*x509.Certificate, first int) []CertInfo {
	out := make([]CertInfo, 0, len(certs))
	now := time.Now()

	self := make([]bool, len(certs)) // isSelfSigned once per certificate: a signature check is slow
	firstSeen := map[string]int{}    // DER → index of its first copy
	for i, c := range certs {
		self[i] = isSelfSigned(c)
		if _, ok := firstSeen[string(c.Raw)]; !ok {
			firstSeen[string(c.Raw)] = i
		}
	}
	for i, c := range certs {
		info := CertInfo{
			Index:      first + i + 1,
			Subject:    nameString(c.Subject.String()),
			CommonName: firstNonEmpty(c.Subject.CommonName, shortName(c.Subject.String())),
			Issuer:     nameString(c.Issuer.String()),
			NotAfter:   formatTime(c.NotAfter),
			KeyInfo:    keyDescription(c),
			PEM:        encodePEM(c),
		}
		info.Validity, info.Status = validity(c, now)
		info.Position = position(c, self[i])
		info.Link, info.LinkOK = chainLink(certs, self, i, first)
		switch {
		case i+1 < len(certs) && bytes.Equal(c.Raw, certs[i+1].Raw):
			// Listed twice (Vault sends the intermediate as issuing_ca and
			// again in ca_chain): odd, but no broken chain.
			info.Link, info.LinkOK = fmt.Sprintf("Same certificate as #%d — listed twice", first+i+2), false
			info.LinkStatus = "warn"
		case !info.LinkOK && i+1 < len(certs) && firstSeen[string(certs[i+1].Raw)] < i:
			// The chain again (cat fullchain.pem chain.pem): no wrong order.
			info.Link = fmt.Sprintf("#%d repeats #%d — chain listed again", first+i+2, first+firstSeen[string(certs[i+1].Raw)]+1)
			info.LinkStatus = "warn"
		case info.LinkOK:
			info.LinkStatus = "ok"
		case i == len(certs)-1: // only a missing issuer breaks the last link
			info.LinkStatus = "warn"
		default:
			info.LinkStatus = "error"
		}
		info.Fields = fields(c, now)
		out = append(out, info)
	}
	return out
}

func fields(c *x509.Certificate, now time.Time) []Field {
	var f []Field
	add := func(label string, mono bool, values ...string) {
		values = nonEmpty(values)
		if len(values) == 0 {
			return
		}
		f = append(f, Field{Label: label, Values: values, Mono: mono})
	}

	f = append(f, Field{Label: "Subject", Values: []string{nameString(c.Subject.String())}, Mono: true})
	f = append(f, Field{Label: "Issuer", Values: []string{nameString(c.Issuer.String())}, Mono: true})

	add("Serial number", true, serialHex(c.SerialNumber), "decimal: "+c.SerialNumber.String())
	add("Version", false, fmt.Sprintf("v%d", c.Version))

	validityText, status := validity(c, now)
	f = append(f, Field{
		Label:  "Validity",
		Values: []string{"Not before: " + formatTime(c.NotBefore), "Not after:  " + formatTime(c.NotAfter), validityText},
		Mono:   true,
		Status: status,
	})

	add("Public key", false, keyDescription(c))
	add("Signature algorithm", false, c.SignatureAlgorithm.String())

	add("DNS names", true, c.DNSNames...)
	add("IP addresses", true, ipStrings(c)...)
	add("Email addresses", true, c.EmailAddresses...)
	add("URIs", true, uriStrings(c)...)

	if c.BasicConstraintsValid {
		bc := "CA: false"
		if c.IsCA {
			bc = "CA: true"
			if c.MaxPathLenZero {
				bc += ", path length: 0"
			} else if c.MaxPathLen > 0 {
				bc += fmt.Sprintf(", path length: %d", c.MaxPathLen)
			}
		}
		add("Basic constraints", false, bc)
	}

	add("Key usage", false, keyUsages(c.KeyUsage)...)
	add("Extended key usage", false, extKeyUsages(c)...)
	add("Subject key identifier", true, hexColons(c.SubjectKeyId))
	add("Authority key identifier", true, hexColons(c.AuthorityKeyId))
	add("Certificate policies", true, policyOIDs(c)...)
	add("Permitted DNS domains", true, c.PermittedDNSDomains...)
	add("Excluded DNS domains", true, c.ExcludedDNSDomains...)
	add("OCSP responders", true, c.OCSPServer...)
	add("Issuing certificate URLs", true, c.IssuingCertificateURL...)
	add("CRL distribution points", true, c.CRLDistributionPoints...)

	sum256 := sha256.Sum256(c.Raw)
	sum1 := sha1.Sum(c.Raw)
	add("SHA-256 fingerprint", true, hexColons(sum256[:]))
	add("SHA-1 fingerprint", true, hexColons(sum1[:]))

	return f
}

// position classifies a certificate by what it is, not by where it sits, so a
// chain pasted in the wrong order still reports each certificate honestly.
// self is isSelfSigned(c).
func position(c *x509.Certificate, self bool) string {
	if self {
		if c.IsCA {
			return "Root CA (self-signed)"
		}
		return "End-entity (self-signed)"
	}
	if c.IsCA {
		return "Intermediate CA"
	}
	return "End-entity (leaf)"
}

// chainLink reports whether this certificate is actually signed by the next
// one in the input, which is what makes a pasted chain valid or broken.
// first is the overall index of certs[0], for the "#N" in the messages;
// self[k] is isSelfSigned(certs[k]).
func chainLink(certs []*x509.Certificate, self []bool, i, first int) (string, bool) {
	c := certs[i]
	if i+1 == len(certs) {
		if self[i] {
			return selfSignedLink(c), true
		}
		return "Issuer is not present in this input — chain is incomplete", false
	}
	n := first + i + 2 // number of the next certificate
	next := certs[i+1]
	nextRoot := next.IsCA && self[i+1]
	if self[i] {
		// Roots one after another are a bundle (a CA bundle, a ca.crt with
		// the old and the new root during a CA rotation): each stands alone.
		if c.IsCA && nextRoot {
			return selfSignedLink(c), true
		}
		return fmt.Sprintf("Self-signed, but #%d follows it — chain is out of order", n), false
	}
	// The signature first: on a broken link CheckSignatureFrom would only
	// repeat it.
	sigOK := next.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
	if sigOK && c.CheckSignatureFrom(next) == nil {
		return fmt.Sprintf("Signed by #%d", n), true
	}
	// Before a run of roots, any of them may be the issuer: a rotated
	// ca.crt lists the old and the new root in either order.
	for k := i + 2; nextRoot && k < len(certs) && certs[k].IsCA && self[k]; k++ {
		if bytes.Equal(c.RawIssuer, certs[k].RawSubject) && c.CheckSignatureFrom(certs[k]) == nil {
			return fmt.Sprintf("Signed by #%d", first+k+1), true
		}
	}
	// The signature can verify while CheckSignatureFrom still fails: then
	// the next cert holds the key but may not sign certificates.
	if sigOK {
		if !next.IsCA {
			return fmt.Sprintf("Signed by #%d, but #%d is not a CA", n, n), false
		}
		return fmt.Sprintf("Signed by #%d, but #%d lacks the certificate signing key usage", n, n), false
	}
	if !bytes.Equal(c.RawIssuer, next.RawSubject) {
		return fmt.Sprintf("Issuer does not match subject of #%d — chain is out of order or incomplete", n), false
	}
	return fmt.Sprintf("Signature does not verify against #%d", n), false
}

// selfSignedLink is the link text of a self-signed certificate: a root,
// or a self-signed leaf that needs no issuer.
func selfSignedLink(c *x509.Certificate) string {
	if c.IsCA {
		return "Self-signed — chain ends at a root"
	}
	return "Self-signed — no issuer needed"
}

// isSelfSigned reports whether c is signed by its own key. It checks the
// signature directly rather than with CheckSignatureFrom, which also demands
// that the signer is a CA and would miss self-signed leaf certificates.
func isSelfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawSubject, c.RawIssuer) &&
		c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}

func validity(c *x509.Certificate, now time.Time) (string, string) {
	switch {
	case now.Before(c.NotBefore):
		return "Not yet valid — becomes valid in " + humanize(c.NotBefore.Sub(now)), "error"
	case now.After(c.NotAfter):
		return "EXPIRED " + humanize(now.Sub(c.NotAfter)) + " ago", "error"
	default:
		left := c.NotAfter.Sub(now)
		text := "Valid — expires in " + humanize(left)
		if left < 30*24*time.Hour {
			return text, "warn"
		}
		return text, "ok"
	}
}

func keyDescription(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d bits (exponent %d)", k.N.BitLen(), k.E)
	case *ecdsa.PublicKey:
		return fmt.Sprintf("ECDSA %s (%d bits)", k.Curve.Params().Name, k.Curve.Params().BitSize)
	case ed25519.PublicKey:
		return "Ed25519 (256 bits)"
	case *dsa.PublicKey:
		return fmt.Sprintf("DSA %d bits", k.P.BitLen())
	default:
		return c.PublicKeyAlgorithm.String()
	}
}

var keyUsageNames = []struct {
	bit  x509.KeyUsage
	name string
}{
	{x509.KeyUsageDigitalSignature, "Digital signature"},
	{x509.KeyUsageContentCommitment, "Content commitment (non-repudiation)"},
	{x509.KeyUsageKeyEncipherment, "Key encipherment"},
	{x509.KeyUsageDataEncipherment, "Data encipherment"},
	{x509.KeyUsageKeyAgreement, "Key agreement"},
	{x509.KeyUsageCertSign, "Certificate signing"},
	{x509.KeyUsageCRLSign, "CRL signing"},
	{x509.KeyUsageEncipherOnly, "Encipher only"},
	{x509.KeyUsageDecipherOnly, "Decipher only"},
}

func keyUsages(u x509.KeyUsage) []string {
	var out []string
	for _, ku := range keyUsageNames {
		if u&ku.bit != 0 {
			out = append(out, ku.name)
		}
	}
	return out
}

var extKeyUsageNames = map[x509.ExtKeyUsage]string{
	x509.ExtKeyUsageAny:                            "Any",
	x509.ExtKeyUsageServerAuth:                     "TLS server authentication",
	x509.ExtKeyUsageClientAuth:                     "TLS client authentication",
	x509.ExtKeyUsageCodeSigning:                    "Code signing",
	x509.ExtKeyUsageEmailProtection:                "Email protection",
	x509.ExtKeyUsageIPSECEndSystem:                 "IPSec end system",
	x509.ExtKeyUsageIPSECTunnel:                    "IPSec tunnel",
	x509.ExtKeyUsageIPSECUser:                      "IPSec user",
	x509.ExtKeyUsageTimeStamping:                   "Time stamping",
	x509.ExtKeyUsageOCSPSigning:                    "OCSP signing",
	x509.ExtKeyUsageMicrosoftServerGatedCrypto:     "Microsoft server gated crypto",
	x509.ExtKeyUsageNetscapeServerGatedCrypto:      "Netscape server gated crypto",
	x509.ExtKeyUsageMicrosoftCommercialCodeSigning: "Microsoft commercial code signing",
	x509.ExtKeyUsageMicrosoftKernelCodeSigning:     "Microsoft kernel code signing",
}

func extKeyUsages(c *x509.Certificate) []string {
	var out []string
	for _, eku := range c.ExtKeyUsage {
		if name, ok := extKeyUsageNames[eku]; ok {
			out = append(out, name)
		} else {
			out = append(out, fmt.Sprintf("Unrecognised (%d)", eku))
		}
	}
	for _, oid := range c.UnknownExtKeyUsage {
		out = append(out, oid.String())
	}
	return out
}

func policyOIDs(c *x509.Certificate) []string {
	var out []string
	for _, p := range c.Policies {
		out = append(out, p.String())
	}
	return out
}

func ipStrings(c *x509.Certificate) []string {
	out := make([]string, 0, len(c.IPAddresses))
	for _, ip := range c.IPAddresses {
		out = append(out, ip.String())
	}
	return out
}

func uriStrings(c *x509.Certificate) []string {
	out := make([]string, 0, len(c.URIs))
	for _, u := range c.URIs {
		out = append(out, u.String())
	}
	return out
}

func serialHex(n *big.Int) string {
	b := n.Bytes()
	if len(b) == 0 {
		b = []byte{0}
	}
	return hexColons(b)
}

func hexColons(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	s := strings.ToUpper(hex.EncodeToString(b))
	var sb strings.Builder
	for i := 0; i < len(s); i += 2 {
		if i > 0 {
			sb.WriteByte(':')
		}
		sb.WriteString(s[i : i+2])
	}
	return sb.String()
}

func encodePEM(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

func formatTime(t time.Time) string {
	return t.UTC().Format("2006-01-02 15:04:05 MST")
}

func humanize(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d seconds", int(d.Seconds()))
	case d < time.Hour:
		return plural(int(d.Minutes()), "minute")
	case d < 48*time.Hour:
		return plural(int(d.Hours()), "hour")
	case d < 90*24*time.Hour:
		return plural(int(d.Hours()/24), "day")
	case d < 730*24*time.Hour:
		return fmt.Sprintf("%s (%s)", plural(int(d.Hours()/24), "day"), plural(int(d.Hours()/24/30), "month"))
	default:
		return fmt.Sprintf("%s (%s)", plural(int(d.Hours()/24), "day"), plural(int(d.Hours()/24/365), "year"))
	}
}

func plural(n int, unit string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", unit)
	}
	return fmt.Sprintf("%d %ss", n, unit)
}

// nameString is a distinguished name for display: as pkix.Name.String
// writes it, or "(empty)" when the name has no attributes.
func nameString(s string) string {
	if s == "" {
		return "(empty)"
	}
	return s
}

// shortName is the fallback label for a certificate with no CN, using the
// first RDN of its subject so the summary table never shows a blank cell.
func shortName(dn string) string {
	if dn == "" {
		return "(no subject)"
	}
	if i := strings.Index(dn, ","); i > 0 {
		return dn[:i]
	}
	return dn
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
