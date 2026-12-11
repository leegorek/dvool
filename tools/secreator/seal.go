package secreator

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/leegorek/dvool/tools/cerxplorer"
)

// Sealing scopes, as kubeseal names them.
const (
	ScopeStrict        = "strict"
	ScopeNamespaceWide = "namespace-wide"
	ScopeClusterWide   = "cluster-wide"
)

// Scopes lists the sealing scopes, strict (the default) first.
var Scopes = []string{ScopeStrict, ScopeNamespaceWide, ScopeClusterWide}

// sealer seals a Secret's values for one controller certificate and scope.
type sealer struct {
	pub   *rsa.PublicKey
	scope string
	rand  io.Reader // crypto/rand; tests may replace it
}

// minRSABits and maxRSABits bound the controller's key size: below is not
// safe (Go refuses it), above is no real controller and slow to seal with.
const (
	minRSABits = 2048
	maxRSABits = 8192
)

// newSealer reads the controller's certificate (PEM, base64 or DER, as
// cerxplorer detects them) and checks the scope. The Check describes the
// certificate; an expired one is a warning, as the controller keeps old
// keys for unsealing.
func newSealer(certText, scope string) (*sealer, Check, error) {
	switch scope {
	case "":
		scope = ScopeStrict
	case ScopeStrict, ScopeNamespaceWide, ScopeClusterWide:
	default:
		return nil, Check{}, fmt.Errorf("scope %q is not valid: strict, namespace-wide or cluster-wide", scope)
	}
	certs, _, err := cerxplorer.ParseChain(certText)
	if err != nil || len(certs) == 0 {
		return nil, Check{}, errors.New("sealing certificate: no certificate found; give it as PEM (kubeseal --fetch-cert prints it), base64 or DER")
	}
	cert := certs[0]
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, Check{}, errors.New("sealing certificate: not an RSA key; sealed-secrets controllers use RSA")
	}
	if bits := pub.N.BitLen(); bits < minRSABits || bits > maxRSABits {
		return nil, Check{}, fmt.Errorf("sealing certificate: RSA %d bits; sealed-secrets controllers use %d to %d (4096 by default)", bits, minRSABits, maxRSABits)
	}
	c := Check{Name: "Sealing certificate", Status: "ok", Result: certName(cert) + fmt.Sprintf(", RSA %d bits, valid until %s; scope %s", pub.N.BitLen(), cert.NotAfter.UTC().Format(time.DateOnly), scope)}
	if now := time.Now(); now.After(cert.NotAfter) {
		c.Status, c.Result = "warn", certName(cert)+" expired on "+cert.NotAfter.UTC().Format(time.DateOnly)+"; the controller still unseals with it while it keeps the key, but fetch its current certificate"
	} else if now.Before(cert.NotBefore) {
		c.Status, c.Result = "warn", certName(cert)+" is valid only from "+cert.NotBefore.UTC().Format(time.DateOnly)
	}
	return &sealer{pub: pub, scope: scope, rand: rand.Reader}, c, nil
}

func certName(c *x509.Certificate) string {
	if c.Subject.CommonName != "" {
		return "CN=" + c.Subject.CommonName
	}
	return c.Subject.String()
}

// label is what binds a sealed value to where it may be unsealed, as the
// sealed-secrets controller computes it: "namespace/name" for strict, the
// namespace for namespace-wide, nothing for cluster-wide.
func label(scope, namespace, name string) []byte {
	switch scope {
	case ScopeClusterWide:
		return nil
	case ScopeNamespaceWide:
		return []byte(namespace)
	default:
		return []byte(namespace + "/" + name)
	}
}

// seal returns the SealedSecret manifest: each value encrypted on its own.
func (z *sealer) seal(s *secret) (string, error) {
	lbl := label(z.scope, s.Namespace, s.Name)
	enc := map[string]string{}
	for k, v := range s.data {
		ct, err := hybridEncrypt(z.rand, z.pub, v, lbl)
		if err != nil {
			return "", err
		}
		enc[k] = base64.StdEncoding.EncodeToString(ct)
	}
	return sealedYAML(s, z.scope, enc), nil
}

// hybridEncrypt is sealed-secrets' value format: a fresh 32-byte AES key,
// encrypted with RSA-OAEP (SHA-256, the scope label), then the value
// encrypted with AES-256-GCM under that key and a zero nonce (each key is
// used once). Output: 2-byte big-endian length of the RSA part, the RSA
// part, the GCM ciphertext with its tag.
func hybridEncrypt(rnd io.Reader, pub *rsa.PublicKey, plaintext, label []byte) ([]byte, error) {
	key := make([]byte, 32)
	if _, err := io.ReadFull(rnd, key); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	rsaPart, err := rsa.EncryptOAEP(sha256.New(), rnd, pub, key, label)
	if err != nil {
		return nil, err
	}
	out := binary.BigEndian.AppendUint16(nil, uint16(len(rsaPart)))
	out = append(out, rsaPart...)
	return gcm.Seal(out, make([]byte, gcm.NonceSize()), plaintext, nil), nil
}
