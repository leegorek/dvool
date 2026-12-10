package secreator

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
)

// maxRequest caps the request body.
const maxRequest = 4 << 20 // 1 MiB of values, base64 or JSON-escaped, plus a certificate

// Register adds the secreator API route to mux under /api/secreator/.
func Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/secreator/run", handleRun)
	mux.HandleFunc("POST /api/secreator/split", handleSplit)
}

// SplitRequest is the files and pastes to split into a TLS Secret's keys.
type SplitRequest struct {
	Inputs []SplitInput `json:"inputs"`
}

// SplitInput is one file or paste and its keystore password (empty: the
// first password given).
type SplitInput struct {
	Input    string `json:"input"`
	Binary   bool   `json:"binary,omitempty"` // Input is base64 of a binary file
	Password string `json:"password,omitempty"`
	Name     string `json:"name,omitempty"` // file name, for messages
}

func handleSplit(w http.ResponseWriter, r *http.Request) {
	var req SplitRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequest)).Decode(&req); err != nil {
		writeJSON(w, map[string]string{"error": "could not read request: " + err.Error()})
		return
	}
	var inputs []Input
	for i, in := range req.Inputs {
		data := []byte(in.Input)
		if in.Binary {
			var err error
			if data, err = base64.StdEncoding.DecodeString(in.Input); err != nil {
				writeJSON(w, map[string]string{"error": fmt.Sprintf("input #%d: the file's content is not valid base64", i+1)})
				return
			}
		}
		if strings.TrimSpace(string(data)) != "" {
			inputs = append(inputs, Input{Data: data, Password: in.Password, Name: in.Name})
		}
	}
	if len(inputs) == 0 {
		writeJSON(w, map[string]string{"error": "nothing to split: paste or open a file"})
		return
	}
	writeJSON(w, Split(inputs))
}

func handleRun(w http.ResponseWriter, r *http.Request) {
	var req Request
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequest)).Decode(&req); err != nil {
		writeJSON(w, Result{Error: "could not read request: " + err.Error()})
		return
	}
	writeJSON(w, Process(req))
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("secreator: writing response: %v", err)
	}
}
