package secreator

import (
	"encoding/base64"
	"slices"
	"strconv"
	"strings"
)

// secretYAML writes the Secret manifest, data keys sorted (as kubectl).
func secretYAML(s *secret) string {
	var b strings.Builder
	b.WriteString("apiVersion: v1\nkind: Secret\nmetadata:\n")
	meta(&b, "  ", s, nil)
	b.WriteString("type: " + scalar(s.Type) + "\ndata:\n")
	for _, k := range s.keys() {
		b.WriteString("  " + scalar(k) + ": " + base64.StdEncoding.EncodeToString(s.data[k]) + "\n")
	}
	return b.String()
}

// sealedYAML writes the SealedSecret manifest as kubeseal does: the scope
// annotation (namespace-wide, cluster-wide) on the SealedSecret and its
// template, so the Secret the controller makes carries it too.
func sealedYAML(s *secret, scope string, enc map[string]string) string {
	var ann []string
	if scope != ScopeStrict {
		ann = []string{"sealedsecrets.bitnami.com/" + scope}
	}
	var b strings.Builder
	b.WriteString("apiVersion: bitnami.com/v1alpha1\nkind: SealedSecret\nmetadata:\n")
	meta(&b, "  ", s, ann)
	b.WriteString("spec:\n  encryptedData:\n")
	keys := make([]string, 0, len(enc))
	for k := range enc {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		b.WriteString("    " + scalar(k) + ": " + enc[k] + "\n")
	}
	b.WriteString("  template:\n    metadata:\n")
	meta(&b, "      ", s, ann)
	b.WriteString("    type: " + scalar(s.Type) + "\n")
	return b.String()
}

// meta writes name, namespace and annotations (each set to "true").
func meta(b *strings.Builder, indent string, s *secret, ann []string) {
	b.WriteString(indent + "name: " + scalar(s.Name) + "\n")
	if s.Namespace != "" {
		b.WriteString(indent + "namespace: " + scalar(s.Namespace) + "\n")
	}
	if len(ann) > 0 {
		b.WriteString(indent + "annotations:\n")
		for _, a := range ann {
			b.WriteString(indent + "  " + scalar(a) + ": \"true\"\n")
		}
	}
}

// yamlWords would read as booleans or null in YAML 1.1 (still used by
// some tools), so they are quoted.
var yamlWords = map[string]bool{"y": true, "n": true, "yes": true, "no": true, "true": true, "false": true, "on": true, "off": true, "null": true}

// scalar writes a name, key or type as YAML: plain when it starts with a
// letter, holds only [-._/a-zA-Z0-9] and is not a YAML word; otherwise
// double-quoted (names like "123", "1e3" or ".env" would not stay strings).
func scalar(v string) string {
	plain := v != "" && isLetter(v[0]) && !yamlWords[strings.ToLower(v)]
	for i := 0; plain && i < len(v); i++ {
		c := v[i]
		plain = isLetter(c) || c >= '0' && c <= '9' || strings.IndexByte("-._/", c) >= 0
	}
	if plain {
		return v
	}
	return strconv.Quote(v)
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
