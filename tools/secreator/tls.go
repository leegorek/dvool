package secreator

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/leegorek/dvool/tools/cerxplorer"
)

// tlsChecks checks a TLS Secret's data with cerxplorer: tls.crt holds PEM
// certificates, leaf first; tls.key is one private key, the leaf's; ca.crt,
// when given, holds PEM certificates. An expired leaf or a broken chain is
// a warning (the Secret is still made); anything else wrong is an error.
func tlsChecks(data map[string][]byte) []Check {
	var out []Check
	certs, err := cerxplorer.ParsePEMChain(string(data["tls.crt"]))
	if err != nil || len(certs) == 0 {
		return []Check{{Name: "tls.crt", Status: "error", Result: "no PEM certificate found (tls.crt must be PEM, leaf first)"}}
	}
	infos := cerxplorer.Describe(certs)
	leaf := infos[0]
	until, _, _ := strings.Cut(leaf.NotAfter, " ") // the date is enough
	c := Check{Name: "tls.crt", Status: "ok", Result: fmt.Sprintf("%s, %s until %s", plural(len(certs), "certificate"), name(leaf), until)}
	if leaf.Status != "ok" {
		c.Status, c.Result = "warn", fmt.Sprintf("%s: %s", name(leaf), leaf.Validity)
	}
	for _, in := range infos {
		if in.LinkStatus == "error" {
			c.Status, c.Result = "warn", fmt.Sprintf("certificate #%d (%s): %s", in.Index, name(in), in.Link)
			break
		}
	}
	out = append(out, c)

	keys := cerxplorer.CheckKeys(string(data["tls.key"]), certs[:1])
	k := Check{Name: "tls.key"}
	switch {
	case len(keys) == 0:
		k.Status, k.Result = "error", "no private key found (PEM: PRIVATE KEY, RSA PRIVATE KEY or EC PRIVATE KEY)"
	case len(keys) > 1:
		k.Status, k.Result = "error", fmt.Sprintf("%d private keys; tls.key holds one", len(keys))
	case keys[0].Status != "ok":
		k.Status, k.Result = "error", keys[0].Key+": "+strings.TrimSuffix(keys[0].Result, ".")
		if strings.HasPrefix(keys[0].Result, "Does not match") {
			k.Result = keys[0].Key + ": does not match the leaf certificate in tls.crt"
		}
	default:
		k.Status, k.Result = "ok", keys[0].Key+", matches "+name(leaf)
	}
	out = append(out, k)

	if ca, ok := data["ca.crt"]; ok {
		cas, err := cerxplorer.ParsePEMChain(string(ca))
		if err != nil || len(cas) == 0 {
			out = append(out, Check{Name: "ca.crt", Status: "error", Result: "no PEM certificate found"})
		} else {
			r := plural(len(cas), "certificate") + ": " + name(cerxplorer.Describe(cas)[0])
			if signs(cas, certs) {
				r += "; signs tls.crt"
			} else {
				r += "; does not sign tls.crt (fine when ca.crt verifies the other side, e.g. servers or client certificates)"
			}
			out = append(out, Check{Name: "ca.crt", Status: "ok", Result: r})
		}
	}
	return out
}

// signs tells whether a certificate of cas issued the top of the chain
// (its last certificate) or is that certificate itself. Not a warning
// either way: ca.crt is often the CA of the other side (a truststore).
func signs(cas, chain []*x509.Certificate) bool {
	top := chain[len(chain)-1]
	for _, ca := range cas {
		if bytes.Equal(ca.Raw, top.Raw) || (bytes.Equal(ca.RawSubject, top.RawIssuer) && top.CheckSignatureFrom(ca) == nil) {
			return true
		}
	}
	return false
}

// name is how a certificate is called in a check: its CN, else its subject.
func name(c cerxplorer.CertInfo) string {
	if c.CommonName != "" {
		return c.CommonName
	}
	return c.Subject
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// Input is one file or paste for Split, with its keystore password and an
// optional name (a file name) for messages.
type Input struct {
	Data     []byte
	Password string
	Name     string
}

// SplitResult is the PEM text for tls.crt, tls.key and ca.crt, or an error;
// NeedPassword lists the inputs (from 1) whose keystore did not open for
// want of its password or with a wrong one.
type SplitResult struct {
	cerxplorer.Files
	NeedPassword []int `json:"needPassword,omitempty"`
}

// maxPieces caps the inputs, and the parts of a paste, that one Split
// takes: a keystore, a truststore and some PEM files need a handful.
const maxPieces = 32

// splitBudget caps the time one Split spends opening keystores, on top of
// cerxplorer's budget per keystore: checked before each part.
var splitBudget = 10 * time.Second

// piece is one part of an input that Split parses on its own.
type piece struct {
	data     []byte
	password string
	input    int // 1-based input it came from
	label    string
	named    bool // the label is a file name: always worth saying
}

// Split takes the files or pastes that hold a TLS setup (PEM files or a
// bundle, PKCS#12 or JKS keystore opened with password, truststore, a
// Secret, base64 of any) and splits them with cerxplorer. All PEM inputs
// are read as one (tls.crt, tls.key and ca.crt as three files). The one
// part with the leaf's private key gives tls.crt (leaf and intermediates)
// and tls.key. ca.crt holds the certificates of the parts without a key
// (truststores, CA files), each once and none from tls.crt; with no such
// part, the roots found beside the key. A pasted text without PEM or YAML
// may hold several base64 blobs, separated by an empty line.
//
// Each input has its own keystore password; an input without one uses the
// first password given (one password for a keystore and truststore).
func Split(inputs []Input) SplitResult {
	if len(inputs) > maxPieces {
		return SplitResult{Files: cerxplorer.Files{Error: fmt.Sprintf("%d inputs; at most %d at once", len(inputs), maxPieces)}}
	}
	first := ""
	for _, in := range inputs {
		if in.Password != "" {
			first = in.Password
			break
		}
	}
	var pieces []piece
	pemAt := -1 // the piece all PEM text goes into
	var pemLabels []string
	for i, in := range inputs {
		if in.Password == "" {
			in.Password = first
		}
		label := in.Name
		if label == "" {
			label = fmt.Sprintf("input #%d", i+1)
		}
		if len(bytes.TrimSpace(in.Data)) == 0 {
			continue // an empty box or file: skipped, the others keep their numbers
		}
		parts := splitPaste(in.Data)
		if len(parts) > maxPieces {
			return SplitResult{Files: cerxplorer.Files{Error: fmt.Sprintf("%s: %d base64 parts; at most %d at once", label, len(parts), maxPieces)}}
		}
		for j, d := range parts {
			l := label
			if len(parts) > 1 {
				l = fmt.Sprintf("%s, part #%d", label, j+1)
			}
			if dec, ok := pemFromBase64(d); ok {
				d = dec // a Secret's tls.crt / tls.key field, copied as it is
			}
			if isPEM(d) {
				pemLabels = append(pemLabels, l)
				if pemAt >= 0 {
					p := &pieces[pemAt]
					p.data = append(append(p.data, '\n'), d...)
					continue
				}
				pemAt = len(pieces)
				d = append([]byte(nil), d...)
			}
			pieces = append(pieces, piece{data: d, password: in.Password, input: i + 1, label: l, named: in.Name != ""})
		}
	}

	if len(pieces) == 0 {
		return SplitResult{Files: cerxplorer.Files{Error: "nothing to split: paste or open a file"}}
	}
	if len(pieces) > maxPieces {
		return SplitResult{Files: cerxplorer.Files{Error: fmt.Sprintf("%d inputs and parts; at most %d at once", len(pieces), maxPieces)}}
	}
	if pemAt >= 0 && len(pemLabels) > 1 {
		pieces[pemAt].label = strings.Join(pemLabels, " + ")
	}

	start := time.Now()
	var out SplitResult
	var trust, keyCA []string
	trusted := false
	keyFrom := ""
	for i, p := range pieces {
		if i > 0 && time.Since(start) > splitBudget {
			return SplitResult{Files: cerxplorer.Files{Error: fmt.Sprintf("gave up after %s: the keystores take too long to open; give fewer at once", splitBudget)}}
		}
		where := ""
		if len(pieces) > 1 || p.named {
			where = p.label + ": "
		}
		in, binary := asText(p.data)
		res := cerxplorer.Parse(cerxplorer.Request{Input: in, Binary: binary, Password: p.password})
		f := res.Files(true)
		// A store its password keeps closed matters only when the key
		// does not come without it (a Secret's tls.key beside its
		// keystore.p12 does): else ask for the password, rather than read
		// a locked keystore's certificates as a truststore.
		locked := ""
		for _, st := range res.Stores {
			if st.Password != "" && f.Error != "" {
				locked = map[string]string{"needed": "password needed", "wrong": "wrong password"}[st.Password]
				break
			}
		}
		if locked != "" {
			if len(out.NeedPassword) == 0 || out.NeedPassword[len(out.NeedPassword)-1] != p.input {
				out.NeedPassword = append(out.NeedPassword, p.input)
			}
			if out.Error == "" {
				out.Error = where + locked
			}
			continue // collect every input that needs a password
		}
		if out.Error != "" {
			continue
		}
		if f.Error != "" && res.Save != nil && !res.Save.Key {
			f = res.Files(false) // no key for a leaf: CA certificates (a truststore)
		}
		switch {
		case f.Error != "":
			return SplitResult{Files: cerxplorer.Files{Error: where + f.Error}}
		case f.TLSKey == "": // a truststore, or CA certificates
			trusted = true
			trust = append(trust, pemBlocks(f.TLSCrt)...)
			trust = append(trust, pemBlocks(f.CACrt)...)
		case keyFrom != "":
			return SplitResult{Files: cerxplorer.Files{Error: fmt.Sprintf("%s and %s both hold a private key; give one keystore (or key and chain) and any truststores", keyFrom, p.label)}}
		default:
			keyFrom = p.label
			out.TLSCrt, out.TLSKey = f.TLSCrt, f.TLSKey
			keyCA = pemBlocks(f.CACrt)
		}
	}
	if out.Error != "" {
		return SplitResult{Files: cerxplorer.Files{Error: out.Error}, NeedPassword: out.NeedPassword}
	}
	if keyFrom == "" {
		return SplitResult{Files: cerxplorer.Files{Error: "no private key that matches a leaf certificate"}}
	}
	ca := keyCA
	if trusted {
		ca = trust
	}
	seen := map[string]bool{}
	for _, c := range pemBlocks(out.TLSCrt) {
		seen[c] = true
	}
	for _, c := range ca {
		if !seen[c] {
			seen[c] = true
			out.CACrt += c
		}
	}
	return out
}

// pemFromBase64 returns the PEM text a base64 blob holds (a Secret's data
// field), or false.
func pemFromBase64(data []byte) ([]byte, bool) {
	s := strings.Join(strings.Fields(string(data)), "")
	if len(s) == 0 || len(s) > base64.StdEncoding.EncodedLen(maxData) {
		return nil, false
	}
	dec, err := base64.StdEncoding.DecodeString(s)
	if err != nil || !isPEM(dec) {
		return nil, false
	}
	return dec, true
}

// isPEM tells text with a PEM block from a keystore, base64 or a Secret.
func isPEM(data []byte) bool {
	return utf8.Valid(data) && bytes.Contains(data, []byte("-----BEGIN"))
}

// pemBlocks returns each PEM block of text, re-encoded alike.
func pemBlocks(text string) []string {
	var out []string
	rest := []byte(text)
	for {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			return out
		}
		out = append(out, string(pem.EncodeToMemory(b)))
	}
}

// splitPaste splits a text of base64 blobs (what is copied from a server)
// into one part per blob; PEM, a Secret (YAML or JSON) or binary data stays
// whole. A blob ends at an empty line, or after a line that cannot be in
// the middle of a wrapped blob: one with = padding, one shorter than the
// blob's first line, or one over maxWrap characters (no tool wraps base64
// that wide), so blobs on consecutive lines split too. A wrapped blob whose
// last line is full, with no padding, runs on into the next: put an empty
// line between such blobs.
func splitPaste(data []byte) [][]byte {
	s := string(data)
	if !utf8.Valid(data) || strings.Contains(s, "-----BEGIN") || strings.ContainsAny(s, ":{") {
		return [][]byte{data}
	}
	var out [][]byte
	var cur []string
	closeBlob := func() {
		if len(cur) > 0 {
			out = append(out, []byte(strings.Join(cur, "\n")))
			cur = nil
		}
	}
	width := 0
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			closeBlob()
			continue
		}
		if len(cur) == 0 {
			width = len(line)
		}
		cur = append(cur, line)
		if len(line) > maxWrap || strings.HasSuffix(line, "=") || len(line) != width {
			closeBlob()
		}
	}
	closeBlob()
	if len(out) == 0 {
		return [][]byte{data}
	}
	return out
}

// maxWrap is wider than any base64 wrapping (64 for PEM, 76 for MIME and
// base64): a longer line is a blob on its own.
const maxWrap = 100

// asText returns a file's content as cerxplorer reads it: text as it is,
// binary (not UTF-8, or with a NUL byte) as base64, with binary = true.
func asText(data []byte) (string, bool) {
	if utf8.Valid(data) && bytes.IndexByte(data, 0) < 0 {
		return string(data), false
	}
	return base64.StdEncoding.EncodeToString(data), true
}
