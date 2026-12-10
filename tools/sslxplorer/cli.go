package sslxplorer

import (
	"context"
	_ "embed"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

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
const usageLine = "dvool sslxplorer [-sni name] [-dns ip[:port]] [-timeout 10s] [-v] [-json | -pem] [-check] host[:port]"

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
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printHelp(stdout, fs)
			return 0
		}
		shortUsage()
		return 2
	}
	if fs.NArg() != 1 || (*asJSON && *asPEM) || *timeout <= 0 {
		shortUsage()
		return 2
	}

	secs := int((*timeout + time.Second - 1) / time.Second) // whole seconds, rounded up
	res := Probe(context.Background(), Request{Target: fs.Arg(0), SNI: *sni, DNS: *dns, TimeoutSec: secs})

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
	fmt.Fprintln(w, cerxplorer.Clean(conn))
	if res.Protocol == "" {
		return // the handshake failed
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
		fmt.Fprintf(&usage, "%-9s %s\n", "-"+f.Name, f.Usage)
	})
	fmt.Fprint(w, help.Block("Usage", usage.String()))

	for _, name := range []string{help.Input, help.Output, help.CommandLine} {
		fmt.Fprint(w, help.Block(name, help.Text(help.Section(Readme, name))))
	}
}
