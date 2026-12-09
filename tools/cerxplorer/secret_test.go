package cerxplorer

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestParseSecret(t *testing.T) {
	c := validChain(t)
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	crt, ca, key := b64(c.leafPEM), b64(c.rootPEM), b64(c.leafKeyPEM)

	yaml := `apiVersion: v1
data:
  ca.crt: ` + ca + `
  server.der: AAAAAAAA
  tls.crt: ` + crt + `
  tls.key: ` + key + `
kind: Secret
metadata:
  labels:
    name: web-frontend
  managedFields:
  - fieldsV1:
      f:data:
        f:tls.crt: {}
  name: web-tls
  namespace: demo
type: kubernetes.io/tls
`
	// kubectl -o json, compacted: labels (with a "name") come before name.
	json := `{"apiVersion":"v1","data":{"ca.crt":"` + ca + `","tls.crt":"` + crt + `"},"kind":"Secret",` +
		`"metadata":{"labels":{"name":"web-frontend"},"name":"api-tls","namespace":"demo"},"type":"kubernetes.io/tls"}`
	// kubectl -o yaml after kubectl apply: the annotation holds the applied
	// Secret as plain JSON, here with a ca.crt no longer in data.
	applied := `apiVersion: v1
data:
  tls.crt: ` + crt + `
kind: Secret
metadata:
  annotations:
    kubectl.kubernetes.io/last-applied-configuration: |
      {"apiVersion":"v1","data":{"ca.crt":"` + ca + `","keystore.p12":"` + ca + `","tls.crt":"` + crt + `"},"kind":"Secret"}

  name: web-tls
  namespace: demo
type: kubernetes.io/tls
`
	snippet := "  tls.crt: " + crt + "\n  tls.key: " + key + "\n"

	tests := []struct {
		name, in              string
		wantName, wantNS      string
		wantType              string
		wantEntries, wantIgnr string
	}{
		{"YAML", yaml, "web-tls", "demo", "kubernetes.io/tls", "tls.crt,ca.crt,tls.key", "server.der"},
		{"compact JSON", json, "api-tls", "demo", "kubernetes.io/tls", "tls.crt,ca.crt", ""},
		{"last-applied annotation ignored", applied, "web-tls", "demo", "kubernetes.io/tls", "tls.crt", ""},
		{"data snippet", snippet, "", "", "", "tls.crt,tls.key", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, ok := ParseSecret(tt.in)
			if !ok {
				t.Fatal("not detected as a Secret")
			}
			got := s.Info
			if got.Name != tt.wantName || got.Namespace != tt.wantNS || got.Type != tt.wantType {
				t.Errorf("name/namespace/type = %q/%q/%q, want %q/%q/%q",
					got.Name, got.Namespace, got.Type, tt.wantName, tt.wantNS, tt.wantType)
			}
			if e := strings.Join(got.Entries, ","); e != tt.wantEntries {
				t.Errorf("entries = %q, want %q", e, tt.wantEntries)
			}
			if i := strings.Join(got.Ignored, ","); i != tt.wantIgnr {
				t.Errorf("ignored = %q, want %q", i, tt.wantIgnr)
			}
		})
	}

	// The whole flow: tls.crt first, then ca.crt; the key is checked.
	res := Parse(Request{Input: yaml})
	if res.Error != "" || len(res.Certs) != 2 {
		t.Fatalf("Parse: %+v", res)
	}
	if res.Certs[0].Source != "tls.crt" || res.Certs[1].Source != "ca.crt" || !res.Certs[0].LinkOK {
		t.Errorf("sources/link = %q, %q, %v", res.Certs[0].Source, res.Certs[1].Source, res.Certs[0].LinkOK)
	}
	if len(res.Keys) != 1 || res.Keys[0].Status != "ok" {
		t.Errorf("keys = %+v", res.Keys)
	}
	if res.Format != "Kubernetes Secret → tls.crt, ca.crt, tls.key" {
		t.Errorf("format = %q", res.Format)
	}
}

func TestParseSecretNotASecret(t *testing.T) {
	c := validChain(t)
	for name, in := range map[string]string{
		"PEM":                      c.leafPEM,
		"plain base64":             base64.StdEncoding.EncodeToString(c.leafDER),
		"only managedFields entry": "f:tls.crt: {}",
	} {
		if _, ok := ParseSecret(in); ok {
			t.Errorf("%s: detected as a Secret", name)
		}
	}
}

func TestSecretDecodeErrors(t *testing.T) {
	c := validChain(t)
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	tests := []struct {
		name, in, wantErr string
	}{
		{"tls.crt not base64", "tls.crt: AAAAA=AA", "tls.crt: not valid base64"},
		{"tls.crt not a cert", "tls.crt: " + b64("hello world"), "tls.crt: decoded data is not PEM"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, ok := ParseSecret(tt.in)
			if !ok {
				t.Fatal("not detected as a Secret")
			}
			_, _, _, err := s.Decode()
			checkErr(t, err, tt.wantErr)
		})
	}

	res := Parse(Request{Input: "tls.key: " + b64(c.leafKeyPEM)})
	if !strings.Contains(res.Error, "the Secret has no tls.crt, ca.crt or keystore (.p12 / .pfx / .jks) entry") {
		t.Errorf("key only: error = %q", res.Error)
	}
}
