package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLocalOnly(t *testing.T) {
	h := localOnly(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	tests := []struct {
		method, host, contentType string
		want                      int
	}{
		{"GET", "127.0.0.1:8088", "", 200},
		{"GET", "localhost:8088", "", 200},
		{"GET", "LOCALHOST.:8088", "", 200},
		{"GET", "[::1]:8088", "", 200},
		{"GET", "192.168.1.10:8088", "", 200}, // -addr 0.0.0.0:8088, opened from another machine
		{"GET", "127.0.0.1", "", 200},
		{"GET", "evil.example:8088", "", 403}, // DNS rebinding: the attacker's name, pointed at 127.0.0.1
		{"GET", "localhost.evil.example", "", 403},
		{"GET", "", "", 403},
		{"POST", "127.0.0.1:8088", "application/json", 200},
		{"POST", "127.0.0.1:8088", "application/json; charset=utf-8", 200},
		{"POST", "127.0.0.1:8088", "text/plain", 415}, // a cross-site "simple" request
		{"POST", "127.0.0.1:8088", "application/x-www-form-urlencoded", 415},
		{"POST", "127.0.0.1:8088", "", 415},
		{"POST", "evil.example:8088", "application/json", 403},
	}
	for _, tt := range tests {
		r := httptest.NewRequest(tt.method, "/api/cerxplorer/parse", strings.NewReader("{}"))
		r.Host = tt.host
		if tt.contentType != "" {
			r.Header.Set("Content-Type", tt.contentType)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tt.want {
			t.Errorf("%s Host %q Content-Type %q: status %d, want %d", tt.method, tt.host, tt.contentType, w.Code, tt.want)
		}
	}
}
