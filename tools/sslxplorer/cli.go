package sslxplorer

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/leegorek/dvool/internal/cli"
	"github.com/leegorek/dvool/internal/help"
	"github.com/leegorek/dvool/tools/cerxplorer"
)

// Readme is the tool's README.md: the single source of its description. The
// built-in help (-h, and the Help panel in the web UI) is made of its brief
// sections.
//
//go:embed README.md
var Readme string

// usageLine is the one-line synopsis shown in the help and on usage errors.
const usageLine = "dvool sslxplorer [-sni name] [-dns ip[:port]] [-ca file] [-starttls proto] [-versions] [-timeout 10s] [-v] [-json | -pem] [-check] host[:port]"

// Run is the command line entry point: `dvool sslxplorer [flags]
// host[:port]`. It probes the target like the web UI does and prints the
// result to stdout; -h prints the help page built from README.md.
//
// Exit code: 0 on success, 1 when the connection fails or -check finds
// problems, 2 on a usage error.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sslxplorer", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sni := fs.String("sni", "", "server name to send and check the certificate against (default: the target's host)")
	dns := fs.String("dns", "", "DNS server (IP or IP:port) that resolves the host (default: this system's resolver)")
	caFile := fs.String("ca", "", "file with extra CA certificates to trust besides the system's (PEM, DER, PKCS#7)")
	starttls := fs.String("starttls", startAuto, "protocol before the TLS handshake: auto (by port), none, "+strings.Join(StartTLSProtocols, ", "))
	versions := fs.Bool("versions", false, "also test each TLS version 1.0 to 1.3 (up to 3 more connections)")
	timeout := fs.Duration("timeout", defaultTimeout, "time allowed for resolving, connecting and the handshake (at most 30s)")
	verbose := fs.Bool("v", false, "also print the main fields of each certificate (names, SANs, serial, usage, SHA-256)")
	asJSON := fs.Bool("json", false, "print the full result as JSON (same as the API)")
	asPEM := fs.Bool("pem", false, "print only the certificates the server sent, as PEM (like openssl s_client -showcerts)")
	check := fs.Bool("check", false, "exit 1 when something is wrong: not trusted, wrong name, expired, broken chain")
	fs.Usage = func() {} // printed below: full help for -h, a short hint on errors
	shortUsage := func() {
		fmt.Fprintln(stderr, "usage:", usageLine)
		fmt.Fprintln(stderr, "run \"dvool sslxplorer -h\" for help")
	}
	pos, err := cli.Parse(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printHelp(stdout, fs)
			return 0
		}
		shortUsage()
		return 2
	}
	if len(pos) != 1 || (*asJSON && *asPEM) || *timeout <= 0 {
		shortUsage()
		return 2
	}

	var ca string
	if *caFile != "" {
		data, err := readCA(*caFile)
		if err != nil {
			fmt.Fprintln(stderr, "sslxplorer:", err)
			return 2
		}
		ca = data
	}

	secs := int((*timeout + time.Second - 1) / time.Second) // whole seconds, rounded up
	res := Probe(context.Background(), Request{Target: pos[0], SNI: *sni, DNS: *dns, CA: ca, StartTLS: *starttls, Versions: *versions, TimeoutSec: secs})

	switch {
	case *asJSON:
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			fmt.Fprintln(stderr, "sslxplorer:", err)
			return 2
		}
	case *asPEM:
		for _, c := range res.sent {
			pem.Encode(stdout, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
		}
	default:
		color := cerxplorer.UseColor(stdout)
		printText(stdout, res, color)
		if *verbose {
			cerxplorer.PrintDetails(stdout, res.Certs, color)
		}
	}

	if res.Error != "" {
		if !*asJSON {
			fmt.Fprintln(stderr, "sslxplorer:", cerxplorer.Clean(res.Error))
		}
		return 1
	}
	if problems := res.Problems(); *check && len(problems) > 0 {
		word := "problems"
		if len(problems) == 1 {
			word = "problem"
		}
		fmt.Fprintf(stderr, "sslxplorer: check failed, %d %s:\n", len(problems), word)
		for _, p := range problems {
			fmt.Fprintln(stderr, "  "+cerxplorer.Clean(p))
		}
		return 1
	}
	return 0
}

// versionsLine is the version scan in one line: "TLS 1.0 no, TLS 1.2 yes, …".
func versionsLine(vs []VersionResult) string {
	parts := make([]string, len(vs))
	for i, v := range vs {
		switch {
		case v.Error != "":
			parts[i] = v.Version + " ?"
		case v.Accepted:
			parts[i] = v.Version + " yes"
		default:
			parts[i] = v.Version + " no"
		}
	}
	return strings.Join(parts, ", ")
}

// readCA reads the -ca file, at most maxCA bytes. A binary file (DER,
// PKCS#7) is passed on as base64, which cerxplorer reads too.
func readCA(name string) (string, error) {
	f, err := os.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxCA+1))
	if err != nil {
		return "", err
	}
	if len(data) > maxCA {
		return "", fmt.Errorf("%s: larger than %d KiB", name, maxCA>>10)
	}
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return base64.StdEncoding.EncodeToString(data), nil
	}
	return string(data), nil
}

// printText writes the short form: where it connected, the TLS parameters,
// the checks (coloured like the UI badges) and the chain table.
func printText(w io.Writer, res Result, color bool) {
	if len(res.Resolved) > 0 {
		via := res.DNS
		if via == "" {
			via = "system resolver"
		}
		fmt.Fprintln(w, cerxplorer.Clean("Resolved:  via "+via+" → "+strings.Join(res.Resolved, ", ")))
	}
	if res.Address == "" {
		return // nothing connected; the error goes to stderr
	}
	conn := "Connected: " + res.Target
	if res.Address != res.Target {
		conn += " → " + res.Address
	}
	if res.SNI != "" {
		conn += " (SNI " + res.SNI + ")"
	} else {
		conn += " (no SNI)"
	}
	if res.StartTLS != "" {
		conn += ", STARTTLS " + res.StartTLS
	}
	fmt.Fprintln(w, cerxplorer.Clean(conn))
	if res.Protocol == "" {
		// The handshake failed; a version scan may still say why.
		if len(res.Versions) > 0 {
			fmt.Fprintln(w, "Versions: "+versionsLine(res.Versions))
			for _, c := range res.Checks {
				fmt.Fprintf(w, "%-19s %s\n", c.Name+":", cerxplorer.Paint(c.Status, cerxplorer.Clean(c.Result), color))
			}
		}
		return
	}
	alpn := res.ALPN
	if alpn == "" {
		alpn = "none"
	}
	stapled := "no"
	if res.OCSPStapled {
		stapled = "yes"
	}
	cipher := res.Cipher
	if cipher == "" {
		cipher = "cipher unknown"
	}
	fmt.Fprintf(w, "TLS: %s, %s, ALPN %s, OCSP stapled %s, handshake %d ms\n",
		res.Protocol, cipher, cerxplorer.Clean(alpn), stapled, res.HandshakeMS)
	if len(res.ExtraCAs) > 0 {
		fmt.Fprintln(w, cerxplorer.Clean("Extra CAs: "+strings.Join(res.ExtraCAs, ", ")))
	}
	if len(res.Versions) > 0 {
		fmt.Fprintln(w, "Versions: "+versionsLine(res.Versions))
	}
	for _, c := range res.Checks {
		fmt.Fprintf(w, "%-19s %s\n", c.Name+":", cerxplorer.Paint(c.Status, cerxplorer.Clean(c.Result), color))
	}
	if len(res.ClientCAs) > 0 {
		fmt.Fprintln(w, "Client certificate CAs accepted:")
		for _, ca := range res.ClientCAs {
			fmt.Fprintln(w, "  "+cerxplorer.Clean(ca))
		}
	}
	if len(res.Certs) > 0 {
		fmt.Fprintln(w)
		cerxplorer.PrintChain(w, res.Certs, color)
	}
}

// printHelp writes the help page: the README's intro, the usage and flags
// (from the flag definitions, so they cannot drift), then the README's
// Input, Output and Command line sections.
func printHelp(w io.Writer, fs *flag.FlagSet) {
	fmt.Fprint(w, help.Text(help.Intro(Readme)))

	var usage strings.Builder
	usage.WriteString(usageLine + "\n\n")
	fs.VisitAll(func(f *flag.Flag) {
		fmt.Fprintf(&usage, "%-10s %s\n", "-"+f.Name, f.Usage)
	})
	fmt.Fprint(w, help.Block("Usage", usage.String()))

	for _, name := range []string{help.Input, help.Output, help.CommandLine} {
		fmt.Fprint(w, help.Block(name, help.Text(help.Section(Readme, name))))
	}
}
