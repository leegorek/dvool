// Package cerxplorer decodes X.509 certificate chains (PEM, base64, PKCS#7)
// into a readable, per-certificate description.
package cerxplorer

import (
	"crypto/x509"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"
)

// maxInput caps a single paste. A chain of a few dozen certificates is well
// under this; anything larger is a mistake rather than a chain.
const maxInput = 4 << 20 // 4 MiB

type parseRequest struct {
	Input  string `json:"input"`
	Format string `json:"format,omitempty"` // "pem", "base64", or empty to autodetect
	Binary bool   `json:"binary,omitempty"` // input is a binary file the UI base64-encoded
}

type parseResponse struct {
	Certs  []CertInfo  `json:"certs,omitempty"`
	Format string      `json:"format,omitempty"` // what was detected/used
	Keys   []KeyMatch  `json:"keys,omitempty"`   // private keys found and what they match
	Secret *SecretInfo `json:"secret,omitempty"` // set when the input is a Kubernetes Secret
	Error  string      `json:"error,omitempty"`
}

// Register adds the cerxplorer API routes to mux under /api/cerxplorer/.
func Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/cerxplorer/parse", handleParse)
}

func handleParse(w http.ResponseWriter, r *http.Request) {
	var req parseRequest
	body := io.LimitReader(r.Body, maxInput)
	if err := json.NewDecoder(body).Decode(&req); err != nil {
		writeJSON(w, parseResponse{Error: "could not read request: " + err.Error()})
		return
	}

	if req.Format == "" && !req.Binary {
		if s, ok := ParseSecret(req.Input); ok {
			writeJSON(w, secretResponse(s))
			return
		}
	}

	var (
		certs  []*x509.Certificate
		format string
		err    error
	)
	switch req.Format {
	case "pem":
		certs, err = ParsePEMChain(req.Input)
		format = DetectFormat(req.Input)
	case "base64":
		certs, err = ParseBase64Chain(req.Input)
		format = DetectFormat(req.Input)
	default:
		certs, format, err = ParseChain(req.Input)
	}
	// A binary file arrives base64-encoded by the UI; say what it really was.
	if req.Binary {
		format = "binary file" + strings.TrimPrefix(format, "base64")
	}
	if err != nil {
		writeJSON(w, parseResponse{Format: format, Error: err.Error()})
		return
	}

	writeJSON(w, parseResponse{Certs: Describe(certs), Format: format, Keys: CheckKeys(req.Input, certs)})
}

// secretResponse decodes a Kubernetes Secret and runs the usual chain and
// key checks on its tls.crt, ca.crt and tls.key.
func secretResponse(s *Secret) parseResponse {
	resp := parseResponse{Format: s.Label(), Secret: &s.Info}
	certs, sources, keyPEM, err := s.Decode()
	if err != nil {
		resp.Error = err.Error()
		return resp
	}
	resp.Certs = Describe(certs)
	for i := range resp.Certs {
		resp.Certs[i].Source = sources[i]
	}
	resp.Keys = CheckKeys(keyPEM, certs)
	return resp
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("cerxplorer: writing response: %v", err)
	}
}
