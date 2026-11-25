// Package cerxplorer decodes X.509 certificate chains (PEM, base64, PKCS#7)
// into a readable, per-certificate description.
package cerxplorer

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
)

// maxInput caps one input: a pasted text or a file, in the web UI and on the
// command line. A chain of a few dozen certificates is well under this;
// anything larger is a mistake rather than a chain.
const maxInput = 4 << 20 // 4 MiB

// maxRequest caps the request body: room for an input of maxInput after
// base64 (binary files grow by 4/3) and JSON escaping.
const maxRequest = 2 * maxInput

// errTooLarge is the error for an input over maxInput.
var errTooLarge = errors.New("input is larger than 4 MiB — a certificate chain is a few KB")

type parseRequest struct {
	Input  string `json:"input"`
	Format string `json:"format,omitempty"` // "pem", "base64", or empty to autodetect
	Binary bool   `json:"binary,omitempty"` // input is a binary file the UI base64-encoded
}

// Register adds the cerxplorer API routes to mux under /api/cerxplorer/.
func Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/cerxplorer/parse", handleParse)
}

func handleParse(w http.ResponseWriter, r *http.Request) {
	var req parseRequest
	body := http.MaxBytesReader(w, r.Body, maxRequest)
	if err := json.NewDecoder(body).Decode(&req); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeJSON(w, Result{Error: errTooLarge.Error()})
			return
		}
		writeJSON(w, Result{Error: "could not read request: " + err.Error()})
		return
	}
	size := len(req.Input)
	if req.Binary { // the file's own size: base64 without its "=" padding
		size = base64.StdEncoding.DecodedLen(size) - (size - len(strings.TrimRight(req.Input, "=")))
	}
	if size > maxInput {
		writeJSON(w, Result{Error: errTooLarge.Error()})
		return
	}

	writeJSON(w, Parse(req.Input, req.Format, req.Binary))
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("cerxplorer: writing response: %v", err)
	}
}
