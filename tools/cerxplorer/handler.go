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

// Register adds the cerxplorer API routes to mux under /api/cerxplorer/.
func Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/cerxplorer/parse", handleParse)
	mux.HandleFunc("POST /api/cerxplorer/export", handleExport)
	mux.HandleFunc("POST /api/cerxplorer/save", handleSave)
}

func handleParse(w http.ResponseWriter, r *http.Request) {
	var req Request
	if err := readRequest(w, r, &req, &req); err != nil {
		writeJSON(w, Result{Error: err.Error()})
		return
	}
	writeJSON(w, Parse(req))
}

// ExportRequest is the body of POST /api/cerxplorer/export: the input as for
// parse, and whether to include the private key (tls.key). The UI asks for
// it only after the user confirmed.
type ExportRequest struct {
	Request
	Key bool `json:"key,omitempty"`
}

func handleExport(w http.ResponseWriter, r *http.Request) {
	var req ExportRequest
	if err := readRequest(w, r, &req, &req.Request); err != nil {
		writeJSON(w, Files{Error: err.Error()})
		return
	}
	writeJSON(w, Export(req.Request, req.Key))
}

// SaveRequest is the body of POST /api/cerxplorer/save: an ExportRequest
// and the folder to write into (absolute, or starting with "~").
type SaveRequest struct {
	ExportRequest
	Dir string `json:"dir"`
}

func handleSave(w http.ResponseWriter, r *http.Request) {
	var req SaveRequest
	if err := readRequest(w, r, &req, &req.Request); err != nil {
		writeJSON(w, Saved{Error: err.Error()})
		return
	}
	writeJSON(w, Save(req.Request, req.Key, req.Dir))
}

// readRequest decodes the JSON body into v and checks the size of its
// input in in: at most maxInput (for binary, the decoded size).
func readRequest(w http.ResponseWriter, r *http.Request, v any, in *Request) error {
	body := http.MaxBytesReader(w, r.Body, maxRequest)
	if err := json.NewDecoder(body).Decode(v); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return errTooLarge
		}
		return errors.New("could not read request: " + err.Error())
	}
	size := len(in.Input)
	if in.Binary { // the file's own size: base64 without its "=" padding
		size = base64.StdEncoding.DecodedLen(size) - (size - len(strings.TrimRight(in.Input, "=")))
	}
	if size > maxInput {
		return errTooLarge
	}
	return nil
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("cerxplorer: writing response: %v", err)
	}
}
