package main

import (
	"mime"
	"net"
	"net/http"
	"strings"
)

// localOnly guards the local server against other websites open in the
// same browser:
//
//   - the Host header must be "localhost" or an IP address. A page can only
//     reach the server under its own domain name by DNS rebinding (pointing
//     that name at 127.0.0.1), and then the browser would let it read the
//     answers; that name is refused here.
//   - a request that sends data (POST etc.) must be application/json, which
//     a browser only sends cross-site after asking the server first (CORS
//     preflight, which dvool does not answer). Plain form or text posts
//     from another site are refused.
func localOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !localHost(r.Host) {
			http.Error(w, "dvool: open it as localhost or by IP address", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if t, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); t != "application/json" {
				http.Error(w, "dvool: requests must be application/json", http.StatusUnsupportedMediaType)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// localHost reports whether host (a Host header, with or without port) is
// "localhost" or an IP address, not some other name.
func localHost(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
	return strings.EqualFold(host, "localhost") || net.ParseIP(host) != nil
}
