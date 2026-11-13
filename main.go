package main

import (
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"time"

	"dvool/tools/cerxplorer"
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
}

// tools is the registry: the single source of truth for which tools exist.
// The home page and the sidebar are built from it via /api/tools.
var tools = []Tool{
	{
		Name:        "cerxplorer",
		Slug:        "cerxplorer",
		Description: "Decode X.509 certificate chains (PEM, base64, PKCS#7) and check how they link.",
		Icon:        "cert",
		Register:    cerxplorer.Register,
	},
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8088", "address to listen on (port 0 picks a free one)")
	noBrowser := flag.Bool("no-browser", false, "do not open a browser window on start")
	flag.Parse()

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
	}

	url := fmt.Sprintf("http://%s/", ln.Addr().String())
	fmt.Printf("dvool listening on %s\n", url)
	fmt.Println("All data is processed locally. Press Ctrl+C to stop.")

	if !*noBrowser {
		go openBrowser(url)
	}

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		log.Fatalf("dvool: %v", err)
	}
}

// handleTools returns the tool registry as JSON for the UI.
func handleTools(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(tools); err != nil {
		log.Printf("dvool: writing tools: %v", err)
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
