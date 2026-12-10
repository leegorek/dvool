package sslxplorer

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leegorek/dvool/internal/help"
)

func run(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = Run(args, strings.NewReader(""), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestRunUsage(t *testing.T) {
	for _, args := range [][]string{{}, {"a", "b"}, {"-json", "-pem", "a"}, {"-timeout", "0s", "a"}, {"a", "-timeout", "0s"}, {"a", "-json", "-pem"}, {"a", "-v", "b"}, {"-nope", "a"}, {"a", "-nope"}} {
		if code, _, stderr := run(args...); code != 2 || !strings.Contains(stderr, "usage:") {
			t.Errorf("Run(%q) = %d, %q; want 2 and the usage", args, code, stderr)
		}
	}
	code, stdout, _ := run("-h")
	if code != 0 || !strings.Contains(stdout, "sslxplorer") || !strings.Contains(stdout, "-sni") {
		t.Errorf("-h = %d, %q", code, stdout)
	}
}

// TestRunUntrusted runs against httptest's self-signed server, which the
// system does not trust: the text shows it, -check fails, -pem and -json
// still print the chain.
func TestRunUntrusted(t *testing.T) {
	srv := tlsServer(t, nil)
	addr := target(srv)

	code, stdout, _ := run("-sni", "example.com", addr)
	if code != 0 || !strings.Contains(stdout, "Connected: "+addr) || !strings.Contains(stdout, "Not trusted") || !strings.Contains(stdout, "Matches example.com") {
		t.Errorf("text = %d:\n%s", code, stdout)
	}

	code, _, stderr := run("-check", "-sni", "example.com", addr)
	if code != 1 || !strings.Contains(stderr, "check failed, 1 problem:") {
		t.Errorf("-check = %d, %q", code, stderr)
	}

	code, stdout, _ = run("-pem", addr)
	block, rest := pem.Decode([]byte(stdout))
	if code != 0 || block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		t.Errorf("-pem = %d:\n%s", code, stdout)
	}

	code, stdout, _ = run(addr, "-pem")
	if block, _ := pem.Decode([]byte(stdout)); code != 0 || block == nil {
		t.Errorf("flag after the target: -pem = %d:\n%s", code, stdout)
	}

	code, stdout, _ = run("-json", addr)
	var res Result
	if err := json.Unmarshal([]byte(stdout), &res); code != 0 || err != nil || len(res.Certs) != 1 || res.Protocol == "" {
		t.Errorf("-json = %d, %v:\n%s", code, err, stdout)
	}
}

func TestRunDNS(t *testing.T) {
	srv := tlsServer(t, nil)
	dns := dnsServer(t, "example.com")
	_, port, _ := net.SplitHostPort(target(srv))

	code, stdout, stderr := run("-dns", dns, "example.com:"+port)
	if code != 0 || !strings.Contains(stdout, "Resolved:  via "+dns+" → 127.0.0.1") || !strings.Contains(stdout, "→ 127.0.0.1:"+port) {
		t.Errorf("-dns = %d:\n%s%s", code, stdout, stderr)
	}
}

func TestRunExtraCA(t *testing.T) {
	srv, ca := rootedServer(t)
	dir := t.TempDir()
	pemFile, derFile := filepath.Join(dir, "root.pem"), filepath.Join(dir, "root.der")
	os.WriteFile(pemFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}), 0o600)
	os.WriteFile(derFile, ca.Raw, 0o600)

	for _, f := range []string{pemFile, derFile} {
		code, stdout, stderr := run("-check", "-ca", f, "-sni", "leaf.test", target(srv))
		// The system store may not know Test Root; the extra CA makes it trusted.
		if code != 0 || !strings.Contains(stdout, "Extra CAs: Test Root") || !strings.Contains(stdout, "an extra CA you gave") {
			t.Errorf("-ca %s = %d:\n%s%s", filepath.Base(f), code, stdout, stderr)
		}
	}
	if code, _, stderr := run("-ca", filepath.Join(dir, "missing.pem"), target(srv)); code != 2 || !strings.Contains(stderr, "missing.pem") {
		t.Errorf("-ca missing = %d, %q", code, stderr)
	}
}

func TestRunConnectError(t *testing.T) {
	code, stdout, stderr := run("127.0.0.1:1")
	if code != 1 || stdout != "" || !strings.Contains(stderr, "could not connect") {
		t.Errorf("Run = %d, %q, %q", code, stdout, stderr)
	}
}

// TestReadmeMentionsFlags: every flag in -h (from the flag definitions)
// is in the README's Command line section and the usage line.
func TestReadmeMentionsFlags(t *testing.T) {
	for _, name := range help.Required {
		if help.Section(Readme, name) == "" {
			t.Errorf("README.md has no %q section", name)
		}
	}
	_, stdout, _ := run("-h")
	cmd := help.Section(Readme, help.CommandLine)
	n := 0
	for _, line := range strings.Split(stdout, "\n") {
		f, _, _ := strings.Cut(strings.TrimSpace(line), " ")
		if !strings.HasPrefix(f, "-") || len(f) < 2 {
			continue
		}
		n++
		if !strings.Contains(cmd, "`"+f) {
			t.Errorf("README Command line does not mention %s", f)
		}
		if !strings.Contains(usageLine, f) {
			t.Errorf("usageLine does not mention %s", f)
		}
	}
	if n < 6 {
		t.Errorf("found %d flags in -h; want 6", n)
	}
}

func TestHandler(t *testing.T) {
	srv := tlsServer(t, nil)
	mux := http.NewServeMux()
	Register(mux)

	post := func(body string) Result {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("POST", "/api/sslxplorer/probe", strings.NewReader(body)))
		var res Result
		if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
			t.Fatalf("reply %q: %v", rec.Body.String(), err)
		}
		return res
	}
	if res := post(`{"target":"` + target(srv) + `","sni":"example.com"}`); res.Error != "" || len(res.Certs) != 1 {
		t.Errorf("probe: %+v", res)
	}
	if res := post(`{"target":`); !strings.HasPrefix(res.Error, "could not read request") {
		t.Errorf("bad JSON: %q", res.Error)
	}
	if res := post(`{"target":"` + strings.Repeat("a", maxRequest) + `"}`); !strings.HasPrefix(res.Error, "could not read request") {
		t.Errorf("too large: %q", res.Error)
	}
}
