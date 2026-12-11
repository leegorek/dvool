// Certificates with a negative serial number break RFC 5280, and Go refuses
// them by default, but some older roots still in trust bundles (e.g. Fedora's
// ca-bundle.trust.crt) have one; an inspection tool should still show them.
//go:debug x509negativeserial=1

package main

import (
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"time"

	"github.com/leegorek/dvool/internal/help"
	"github.com/leegorek/dvool/tools/cerxplorer"
	"github.com/leegorek/dvool/tools/secreator"
	"github.com/leegorek/dvool/tools/sslxplorer"
)

//go:embed web
var webFiles embed.FS

// Tool describes one tool in the set. Its UI lives in web/<Slug>/ and its
// API routes under /api/<Slug>/.
type Tool struct {
	Name        string                   `json:"name"`
	Slug        string                   `json:"slug"`
	Description string                   `json:"description"`
	Icon        string                   `json:"icon,omitempty"` // name in web/icons.js; empty = default
	Register    func(mux *http.ServeMux) `json:"-"`
	// Readme is the tool's README.md. Its brief sections are served as the
	// UI help at GET /api/<Slug>/help; empty means the tool has no help.
	Readme string `json:"-"`
	// Run is the tool's command line entry point (`dvool <slug> [args]`); it
	// returns the exit code. Nil means the tool has no command line.
	Run func(args []string, stdin io.Reader, stdout, stderr io.Writer) int `json:"-"`
}

// tools is the registry: the single source of truth for which tools exist.
// The home page and the sidebar are built from it via /api/tools.
var tools = []Tool{
	{
		Name:        "cerxplorer",
		Slug:        "cerxplorer",
		Description: "Decode certificate chains, keystores and Kubernetes Secrets; check expiry, chain links and which key belongs where.",
		Icon:        "cert",
		Register:    cerxplorer.Register,
		Readme:      cerxplorer.Readme,
		Run:         cerxplorer.Run,
	},
	{
		Name:        "sslxplorer",
		Slug:        "sslxplorer",
		Description: "Connect to a TLS endpoint (host:port) and see what it presents: protocol, cipher, certificate chain, trust and name checks.",
		Icon:        "globe-lock",
		Register:    sslxplorer.Register,
		Readme:      sslxplorer.Readme,
		Run:         sslxplorer.Run,
	},
	{
		Name:        "secreator",
		Slug:        "secreator",
		Description: "Build a Kubernetes Secret (Opaque or TLS) as YAML and seal it like kubeseal, all on this machine.",
		Icon:        "lock",
		Register:    secreator.Register,
		Readme:      secreator.Readme,
		Run:         secreator.Run,
	},
}

func main() {
	// `dvool <tool> [args]` runs a tool on the command line, without a server.
	// `dvool help [tool]` is the same as `dvool -h` / `dvool <tool> -h`.
	if len(os.Args) > 1 {
		if os.Args[1] == "help" {
			if len(os.Args) == 2 {
				flag.CommandLine.SetOutput(os.Stdout)
				usage()
				os.Exit(0)
			}
			os.Args = []string{os.Args[0], os.Args[2], "-h"}
		}
		for _, t := range tools {
			if t.Slug == os.Args[1] && t.Run != nil {
				os.Exit(t.Run(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
			}
		}
	}

	addr := flag.String("addr", "127.0.0.1:8088", "address to listen on (port 0 picks a free one)")
	noBrowser := flag.Bool("no-browser", false, "do not open a browser window on start")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Usage = usage
	flag.Parse()
	if *showVersion {
		fmt.Println("dvool", dvoolVersion())
		return
	}
	if flag.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "dvool: unknown command %q\n", flag.Arg(0))
		usage()
		os.Exit(2)
	}

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatalf("dvool: cannot listen on %s: %v", *addr, err)
	}

	static, err := fs.Sub(webFiles, "web")
	if err != nil {
		log.Fatalf("dvool: %v", err)
	}

	mux := http.NewServeMux()
	mux.Handle("/", http.FileServer(http.FS(static)))
	mux.HandleFunc("GET /api/tools", handleTools)
	for _, t := range tools {
		t.Register(mux)
		if t.Readme != "" {
			mux.HandleFunc("GET /api/"+t.Slug+"/help", handleHelp(t))
		}
	}

	url := fmt.Sprintf("http://%s/", ln.Addr().String())
	fmt.Printf("dvool listening on %s\n", url)
	fmt.Println("All data is processed locally. Press Ctrl+C to stop.")

	if !*noBrowser {
		go openBrowser(url)
	}

	// Timeouts so a slow or stuck client cannot hold a connection open:
	// reading a request (at most a few MB, from this machine) takes well
	// under ReadTimeout; WriteTimeout leaves room for slow work such as
	// keystore key derivation (capped iterations, a few seconds at most).
	srv := &http.Server{
		Handler:           localOnly(mux),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		log.Fatalf("dvool: %v", err)
	}
}

// version is set for release builds (-ldflags "-X main.version=v1.2.3",
// see .goreleaser.yaml).
var version string

// dvoolVersion is the release version, else the version Go stamps into the
// build (a `go install …@v1.2.3` version, or a pseudo-version from git such
// as v0.0.0-20261126…-a6216f7+dirty), else "dev".
func dvoolVersion() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}

// usage prints the server flags and the tools that have a command line.
func usage() {
	out := flag.CommandLine.Output()
	fmt.Fprintln(out, "dvool", dvoolVersion(), "— local DevOps tools")
	fmt.Fprintln(out, "\nusage: dvool [flags]              start the web UI")
	fmt.Fprintln(out, "       dvool <tool> [args]        run a tool on the command line")
	fmt.Fprintln(out, "       dvool help <tool>          what a tool does and how to use it")
	fmt.Fprintln(out, "\ntools:")
	for _, t := range tools {
		if t.Run != nil {
			fmt.Fprintf(out, "  %-12s %s\n", t.Slug, t.Description)
		}
	}
	fmt.Fprintln(out, "\nflags:")
	flag.PrintDefaults()
}

// handleTools returns the tool registry as JSON for the UI.
func handleTools(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(tools); err != nil {
		log.Printf("dvool: writing tools: %v", err)
	}
}

// handleHelp serves a tool's brief help for the web UI as Markdown: the
// README's intro and its Input, Output and Web UI sections, plus a pointer to
// the command line if the tool has one.
func handleHelp(t Tool) http.HandlerFunc {
	md := help.Brief(t.Readme, help.Input, help.Output, help.WebUI)
	if t.Run != nil {
		md += fmt.Sprintf("\n## %s\n\nThis tool also runs in a terminal, without the web UI: `dvool help %s`\n", help.CommandLine, t.Slug)
	}
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		fmt.Fprint(w, md)
	}
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "could not open a browser automatically — open %s yourself\n", url)
	}
}
