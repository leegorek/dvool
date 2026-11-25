// Package cerxplorer decodes X.509 certificate chains (PEM, base64, PKCS#7)
// into a readable, per-certificate description.
package cerxplorer

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
)

// maxInput caps a single paste. A chain of a few dozen certificates is well
// under this; anything larger is a mistake rather than a chain.
const maxInput = 4 << 20 // 4 MiB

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
	body := io.LimitReader(r.Body, maxInput)
	if err := json.NewDecoder(body).Decode(&req); err != nil {
		writeJSON(w, Result{Error: "could not read request: " + err.Error()})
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
