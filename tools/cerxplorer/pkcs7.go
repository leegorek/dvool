package cerxplorer

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
)

// oidSignedData is PKCS#7 signed-data, the only content type a .p7b
// certificate bundle uses.
var oidSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}

// errNotPKCS7 marks input that is not a PKCS#7 structure at all, as opposed to
// one that is malformed. Callers probing several encodings need to tell those
// apart so a genuinely broken bundle reports its own error rather than a
// generic "unrecognised input".
var errNotPKCS7 = errors.New("not a PKCS#7 structure")

// ParsePKCS7 extracts the certificate bag from a DER-encoded PKCS#7 (.p7b)
// bundle. Go has no standard PKCS#7 support, so this walks just enough of the
// structure to reach the certificates: signatures, digest algorithms and any
// signed content are ignored, because a certificate bundle carries none of the
// context needed to check them and its only purpose is to ship certificates.
func ParsePKCS7(der []byte) ([]*x509.Certificate, error) {
	var ci struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
	}
	if _, err := asn1.Unmarshal(der, &ci); err != nil {
		return nil, errNotPKCS7
	}
	if !ci.ContentType.Equal(oidSignedData) {
		return nil, fmt.Errorf("PKCS#7 content type is %s, not signed-data, so it carries no certificates", ci.ContentType)
	}
	if len(ci.Content.Bytes) == 0 {
		return nil, errors.New("PKCS#7 signed-data is empty")
	}
	return certsFromSignedData(ci.Content.Bytes)
}

// certsFromSignedData scans the fields of a SignedData SEQUENCE for the
// optional [0] certificates element:
//
//	SignedData ::= SEQUENCE {
//	  version, digestAlgorithms, contentInfo,
//	  certificates [0] IMPLICIT OPTIONAL,
//	  crls         [1] IMPLICIT OPTIONAL,
//	  signerInfos }
//
// Walking the fields rather than unmarshalling the whole structure keeps this
// working on bundles whose signer or content fields are shaped unusually,
// which is common for files produced only to carry certificates.
func certsFromSignedData(b []byte) ([]*x509.Certificate, error) {
	// Unwrapping the explicit [0] leaves either the SignedData SEQUENCE itself
	// or its body, depending on how the tag was stripped. SignedData opens with
	// an INTEGER version, so an outer SEQUENCE here is the wrapper and needs
	// descending into.
	rest := b
	var outer asn1.RawValue
	if _, err := asn1.Unmarshal(b, &outer); err == nil &&
		outer.Class == asn1.ClassUniversal && outer.Tag == asn1.TagSequence {
		rest = outer.Bytes
	}

	for len(rest) > 0 {
		var el asn1.RawValue
		var err error
		rest, err = asn1.Unmarshal(rest, &el)
		if err != nil {
			return nil, fmt.Errorf("malformed PKCS#7 signed-data: %w", err)
		}
		if el.Class == asn1.ClassContextSpecific && el.Tag == 0 {
			certs, err := x509.ParseCertificates(el.Bytes)
			if err != nil {
				return nil, fmt.Errorf("PKCS#7 certificate bag: %w", err)
			}
			if len(certs) == 0 {
				return nil, errors.New("PKCS#7 certificate bag is empty")
			}
			return certs, nil
		}
	}
	return nil, errors.New("PKCS#7 bundle contains no certificates")
}
