// Package secreator is the dvool tool "Kubernetes Secret creator".
//
// Build a Kubernetes Secret (Opaque or TLS) as YAML and seal it like kubeseal, all on this machine.
package secreator

import (
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Secret types this tool makes.
const (
	TypeOpaque = "Opaque"
	TypeTLS    = "kubernetes.io/tls"
)

// maxData is what Kubernetes allows in one Secret (all keys and values
// together).
const maxData = 1 << 20

// maxKeys caps the keys of one Secret: each costs an RSA encryption when
// sealing; real Secrets have a few, rarely hundreds.
const maxKeys = 1000

// Entry is one data key and its value.
type Entry struct {
	Key string `json:"key"`
	// Value is the text, or the base64 of the bytes when Binary is set
	// (a binary file opened in the UI).
	Value  string `json:"value"`
	Binary bool   `json:"binary,omitempty"`
}

// Request is one Secret to build, and optionally to seal.
type Request struct {
	Name      string  `json:"name"`
	Namespace string  `json:"namespace,omitempty"`
	Type      string  `json:"type,omitempty"` // TypeOpaque (default) or TypeTLS
	Data      []Entry `json:"data"`
	// SealCert is the sealed-secrets controller's certificate (PEM, as
	// `kubeseal --fetch-cert` prints it); empty = do not seal.
	SealCert string `json:"sealCert,omitempty"`
	// Scope is the sealing scope: "strict" (default), "namespace-wide" or
	// "cluster-wide".
	Scope string `json:"scope,omitempty"`
}

// Check is one finding about the input, e.g. "tls.key matches tls.crt".
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok, warn or error
	Result string `json:"result"`
}

// Result is the manifest, or why it could not be made.
type Result struct {
	// Secret is the Secret manifest (YAML); it holds the values, base64
	// encoded, so it is as sensitive as they are.
	Secret string `json:"secret,omitempty"`
	// Sealed is the SealedSecret manifest (YAML), when a sealing
	// certificate was given.
	Sealed string   `json:"sealed,omitempty"`
	Keys   []string `json:"keys,omitempty"` // data keys, sorted as written
	Checks []Check  `json:"checks,omitempty"`
	Error  string   `json:"error,omitempty"`
}

// Process holds the whole flow; the API handler and the CLI both call it.
// Nothing is written when a check fails with an error.
func Process(r Request) Result {
	s, err := build(r)
	if err != nil {
		return Result{Error: err.Error()}
	}
	res := Result{Keys: s.keys()}
	if s.Type == TypeTLS {
		res.Checks = tlsChecks(s.data)
	}
	var sealer *sealer
	if strings.TrimSpace(r.SealCert) != "" {
		var c Check
		sealer, c, err = newSealer(r.SealCert, r.Scope)
		if err != nil {
			return Result{Error: err.Error(), Checks: res.Checks}
		}
		res.Checks = append(res.Checks, c)
		// Strict and namespace-wide seal for a namespace. Without one,
		// kubeseal takes the kubectl context's, "default" when unset; dvool
		// does not read kubeconfig, so it is "default", said in a warning.
		if sealer.scope != ScopeClusterWide && s.Namespace == "" {
			s.Namespace = "default"
			res.Checks = append(res.Checks, Check{Name: "Namespace", Status: "warn", Result: "none given: sealed for namespace default, as kubeseal does with a fresh kubectl context; set it if the Secret goes elsewhere"})
		}
	}
	for _, c := range res.Checks {
		if c.Status == "error" {
			res.Error = c.Name + ": " + c.Result
			return res
		}
	}
	res.Secret = secretYAML(s)
	if sealer != nil {
		sealed, err := sealer.seal(s)
		if err != nil {
			return Result{Error: "sealing failed: " + err.Error(), Checks: res.Checks}
		}
		res.Sealed = sealed
	}
	return res
}

// secret is a checked Request: valid names, decoded values.
type secret struct {
	Name, Namespace, Type string
	data                  map[string][]byte
}

// keys returns the data keys sorted, as kubectl writes them.
func (s *secret) keys() []string {
	keys := make([]string, 0, len(s.data))
	for k := range s.data {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

var (
	// RFC 1123 subdomain (Secret names) and label (namespaces).
	subdomainRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
	labelRE     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	// Secret data keys: what Kubernetes accepts (a file name, more or less).
	keyRE = regexp.MustCompile(`^[-._a-zA-Z0-9]+$`)
)

// build checks the request: names as Kubernetes wants them, keys valid and
// unique, values decoded, the total within maxData, TLS keys present.
func build(r Request) (*secret, error) {
	s := &secret{Name: strings.TrimSpace(r.Name), Namespace: strings.TrimSpace(r.Namespace), Type: r.Type, data: map[string][]byte{}}
	if err := checkName(s.Name); err != nil {
		return nil, err
	}
	if s.Namespace != "" {
		if len(s.Namespace) > 63 || !labelRE.MatchString(s.Namespace) {
			return nil, fmt.Errorf("namespace %q is not valid: lowercase letters, digits and '-', at most 63 characters", s.Namespace)
		}
	}
	switch s.Type {
	case "", TypeOpaque:
		s.Type = TypeOpaque
	case TypeTLS:
	default:
		return nil, fmt.Errorf("type %q is not supported: %s or %s", s.Type, TypeOpaque, TypeTLS)
	}

	total := 0
	for i, e := range r.Data {
		key := strings.TrimSpace(e.Key)
		if key == "" && e.Value == "" {
			continue // an empty row in the form
		}
		// ca.crt is optional in a TLS Secret, but an empty one is more
		// likely a CA forgotten than one left out on purpose.
		if s.Type == TypeTLS && key == "ca.crt" && strings.TrimSpace(e.Value) == "" {
			return nil, fmt.Errorf("ca.crt is empty: fill it, or remove the row for a Secret without a CA")
		}
		if err := checkKey(key); err != nil {
			return nil, fmt.Errorf("entry #%d: %w", i+1, err)
		}
		if _, dup := s.data[key]; dup {
			return nil, fmt.Errorf("key %q is given twice", key)
		}
		v := []byte(e.Value)
		if e.Binary {
			var err error
			if v, err = base64.StdEncoding.DecodeString(e.Value); err != nil {
				return nil, fmt.Errorf("key %q: the file's content is not valid base64", key)
			}
		}
		total += len(key) + len(v)
		if total > maxData {
			return nil, errors.New("the keys and values add up to more than 1 MiB, the most Kubernetes stores in one Secret")
		}
		s.data[key] = v
		if len(s.data) > maxKeys {
			return nil, fmt.Errorf("more than %d keys in one Secret", maxKeys)
		}
	}
	if s.Type == TypeTLS {
		for _, k := range []string{"tls.crt", "tls.key"} {
			if len(s.data[k]) == 0 {
				return nil, fmt.Errorf("a TLS Secret needs %s", k)
			}
		}
	}
	if len(s.data) == 0 {
		return nil, errors.New("no data: add at least one key and value")
	}
	return s, nil
}

// checkName checks a Secret name.
func checkName(name string) error {
	if name == "" {
		return errors.New("the Secret needs a name")
	}
	if len(name) > 253 || !subdomainRE.MatchString(name) {
		return fmt.Errorf("name %q is not valid: lowercase letters, digits, '-' and '.', starting and ending with a letter or digit, at most 253 characters", name)
	}
	return nil
}

// checkKey checks a data key.
func checkKey(key string) error {
	if key == "" {
		return errors.New("a value without a key")
	}
	if len(key) > 253 || !keyRE.MatchString(key) || key == "." || key == ".." {
		return fmt.Errorf("key %q is not valid: letters, digits, '-', '_' and '.', at most 253 characters", key)
	}
	return nil
}
