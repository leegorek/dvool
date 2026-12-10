package sslxplorer

import (
	"encoding/json"
	"log"
	"net/http"
)

// maxRequest caps the request body: a target, a server name, a DNS server, a
// timeout and extra CAs (maxCA).
const maxRequest = maxCA + 4<<10

// Register adds the sslxplorer API route to mux under /api/sslxplorer/.
func Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/sslxplorer/probe", handleProbe)
}

func handleProbe(w http.ResponseWriter, r *http.Request) {
	var req Request
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequest)).Decode(&req); err != nil {
		writeJSON(w, Result{Error: "could not read request: " + err.Error()})
		return
	}
	writeJSON(w, Probe(r.Context(), req))
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("sslxplorer: writing response: %v", err)
	}
}
