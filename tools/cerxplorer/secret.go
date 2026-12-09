package cerxplorer

import (
	"crypto/x509"
	"fmt"
	"regexp"
	"strings"
)

// secretKeys are the PEM Secret data entries cerxplorer decodes, in the
// order their certificates are listed: tls.crt (leaf + intermediates) first,
// then ca.crt, so the chain link check runs leaf → … → CA. Keystore entries
// (*.p12, *.pfx, *.jks) follow, in input order.
var secretKeys = []string{"tls.crt", "ca.crt", "tls.key"}

// SecretInfo describes a Kubernetes Secret found in the input.
type SecretInfo struct {
	Name      string   `json:"name,omitempty"`
	Namespace string   `json:"namespace,omitempty"`
	Type      string   `json:"type,omitempty"`
	Entries   []string `json:"entries"`           // decoded data keys, e.g. tls.crt, keystore.p12
	Ignored   []string `json:"ignored,omitempty"` // other file-like keys, e.g. server.der
	Checks    []Check  `json:"checks,omitempty"`  // keystores compared with tls.crt / tls.key / ca.crt
}

// Secret is a parsed Kubernetes Secret: its info plus the raw base64 values
// of the entries cerxplorer understands.
type Secret struct {
	Info   SecretInfo
	values map[string]string
	stores []string // keystore data keys (.p12, .pfx, .jks), in input order; values in values
}

var (
	// "tls.crt: LS0…" (YAML) or "\"tls.crt\": \"LS0…\"" (JSON). The value must
	// follow directly, so managedFields ("f:tls.crt: {}") and the escaped JSON
	// in last-applied-configuration annotations of `-o json` do not match
	// (`-o yaml` writes that JSON unescaped: dropLastApplied removes it).
	reSecretEntry = regexp.MustCompile(`"?(tls\.crt|ca\.crt|tls\.key)"?[ \t]*:[ \t]*"?([A-Za-z0-9+/=]{4,})`)

	// Keystore entries, e.g. keystore.p12, truststore.pfx, keystore.jks;
	// same rules.
	reStoreEntry = regexp.MustCompile(`"?([A-Za-z0-9_.-]+\.(?:p12|pfx|jks))"?[ \t]*:[ \t]*"?([A-Za-z0-9+/=]{4,})`)

	// Other entries that look like files, e.g. keystore.p12, truststore.jks.
	reFileEntry = regexp.MustCompile(`"?([A-Za-z0-9_.-]+\.(?:p12|pfx|jks|pem|crt|key|der|cer))"?[ \t]*:[ \t]*"?[A-Za-z0-9+/=]{4,}`)

	reLabelsObj = regexp.MustCompile(`"(?:labels|annotations)"\s*:\s*\{[^{}]*\}`)

	reSecretType = regexp.MustCompile(`"?type"?[ \t]*:[ \t]*"?(kubernetes\.io/[a-z-]+|Opaque)`)
)

// ParseSecret reports whether the input looks like a Kubernetes Secret — a
// full `kubectl get secret -o yaml|json` or just a snippet of its data — and
// extracts it. Plain PEM input is never treated as a Secret.
func ParseSecret(in string) (*Secret, bool) {
	if looksPEM(in) {
		return nil, false
	}
	in = dropLastApplied(in)
	matches := reSecretEntry.FindAllStringSubmatch(in, -1)
	storeMatches := reStoreEntry.FindAllStringSubmatch(in, -1)
	if len(matches) == 0 && len(storeMatches) == 0 {
		return nil, false
	}

	s := &Secret{values: map[string]string{}}
	for _, m := range matches {
		if _, dup := s.values[m[1]]; !dup {
			s.values[m[1]] = m[2]
		}
	}
	for _, k := range secretKeys {
		if _, ok := s.values[k]; ok {
			s.Info.Entries = append(s.Info.Entries, k)
		}
	}
	for _, m := range storeMatches {
		if _, dup := s.values[m[1]]; !dup {
			s.values[m[1]] = m[2]
			s.stores = append(s.stores, m[1])
			s.Info.Entries = append(s.Info.Entries, m[1])
		}
	}
	for _, m := range reFileEntry.FindAllStringSubmatch(in, -1) {
		if _, ours := s.values[m[1]]; !ours {
			s.Info.Ignored = append(s.Info.Ignored, m[1])
		}
	}
	s.Info.Ignored = uniq(s.Info.Ignored)

	if i := strings.Index(in, "metadata"); i >= 0 {
		meta := in[i:]
		s.Info.Name = metadataField(meta, "name")
		s.Info.Namespace = metadataField(meta, "namespace")
	}
	if m := reSecretType.FindStringSubmatch(in); m != nil {
		s.Info.Type = m[1]
	}
	return s, true
}

// lastApplied is the annotation where kubectl apply keeps the Secret as it
// was applied, data included.
const lastApplied = "kubectl.kubernetes.io/last-applied-configuration:"

// dropLastApplied removes the last-applied-configuration annotation from YAML:
// its line and the more deeply indented lines of its value. `kubectl get -o
// yaml` writes that value as plain JSON, whose entries would otherwise be
// read as the Secret's data, including ones removed since.
func dropLastApplied(in string) string {
	if !strings.Contains(in, lastApplied) {
		return in
	}
	var out strings.Builder
	skip := -1 // indent of the annotation line while skipping its value
	for _, line := range strings.SplitAfter(in, "\n") {
		text := strings.TrimLeft(line, " \t")
		indent := len(line) - len(text)
		if skip >= 0 {
			if strings.TrimSpace(text) == "" || indent > skip {
				continue
			}
			skip = -1
		}
		if strings.HasPrefix(text, lastApplied) {
			skip = indent
			continue
		}
		out.WriteString(line)
	}
	return out.String()
}

// metadataField finds a field directly under metadata. Labels can contain the
// same key (e.g. "name: foo"), but sit deeper, so the least-indented match
// wins; compact one-line JSON has no indentation and takes the first match.
func metadataField(meta, field string) string {
	re := regexp.MustCompile(`(?m)^([ \t]*)"?` + field + `"?[ \t]*:[ \t]*"?([A-Za-z0-9][A-Za-z0-9._-]*)`)
	best, bestIndent := "", -1
	for _, m := range re.FindAllStringSubmatch(meta, -1) {
		if bestIndent < 0 || len(m[1]) < bestIndent {
			best, bestIndent = m[2], len(m[1])
		}
	}
	if best != "" {
		return best
	}
	// Compact JSON: drop labels/annotations objects first, as they can hold
	// the same key and come before name/namespace in kubectl output.
	flat := reLabelsObj.ReplaceAllString(meta, "")
	re = regexp.MustCompile(`[{,]\s*"` + field + `"\s*:\s*"([A-Za-z0-9][A-Za-z0-9._-]*)"`)
	if m := re.FindStringSubmatch(flat); m != nil {
		return m[1]
	}
	return ""
}

// Decode decodes the Secret's PEM entries. It returns the certificates
// (tls.crt first, then ca.crt), the data key each certificate came from, and
// the decoded tls.key text for the key check (empty if there is none).
// Keystore entries are opened by secretResult, which has the password.
func (s *Secret) Decode() ([]*x509.Certificate, []string, string, error) {
	var (
		certs   []*x509.Certificate
		sources []string
	)
	for _, k := range []string{"tls.crt", "ca.crt"} {
		v, ok := s.values[k]
		if !ok {
			continue
		}
		b, err := decodeBase64(v)
		if err != nil {
			return nil, nil, "", fmt.Errorf("%s: %w", k, err)
		}
		got, err := certsFromBytes(b)
		if err != nil {
			return nil, nil, "", fmt.Errorf("%s: %w", k, err)
		}
		for range got {
			sources = append(sources, k)
		}
		certs = append(certs, got...)
	}

	var keyPEM string
	if v, ok := s.values["tls.key"]; ok {
		b, err := decodeBase64(v)
		if err != nil {
			return nil, nil, "", fmt.Errorf("tls.key: %w", err)
		}
		keyPEM = string(b)
	}

	return certs, sources, keyPEM, nil
}

// Label is the "Detected" badge text, e.g.
// "Kubernetes Secret → tls.crt, ca.crt, tls.key".
func (s *Secret) Label() string {
	return "Kubernetes Secret → " + strings.Join(s.Info.Entries, ", ")
}
