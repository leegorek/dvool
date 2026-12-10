package cerxplorer

import (
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/leegorek/dvool/internal/cli"
	"github.com/leegorek/dvool/internal/help"
)

// Readme is the tool's README.md: the single source of its description. The
// built-in help (-h, and the Help panel in the web UI) is made of its brief
// sections.
//
//go:embed README.md
var Readme string

// passwordEnv names the environment variable holding the password for
// keystores (.p12, .pfx, .jks), alone or in a Secret: kept out of the
// arguments, so it does not show up in shell history or process lists.
const passwordEnv = "CERXPLORER_PASSWORD"

// usageLine is the one-line synopsis shown in the help and on usage errors.
const usageLine = "dvool cerxplorer [-v] [-json] [-check] [-out dir [-key]] [file]"

// Run is the command line entry point: `dvool cerxplorer [-v] [-json]
// [-check] [-out dir [-key]] [file]`. It reads the file, or stdin when no file (or "-") is given, parses
// it like the web UI does and prints the result to stdout. Text output is
// coloured when stdout is a terminal and NO_COLOR is not set. -h prints the
// help page built from README.md.
//
// Exit code: 0 on success, 1 when the input cannot be parsed or -check finds
// problems, 2 on a usage or read error.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cerxplorer", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "print the full result as JSON (same as the API)")
	verbose := fs.Bool("v", false, "also print the main fields of each certificate (names, SANs, serial, usage, SHA-256)")
	check := fs.Bool("check", false, "exit 1 when something is wrong: validity, chain links, keys, keystores, Secret checks")
	out := fs.String("out", "", "save tls.crt (leaf + intermediates) and ca.crt (roots) as PEM into this folder; existing files are not overwritten")
	withKey := fs.Bool("key", false, "with -out: also save tls.key, the leaf's private key, unencrypted (mode 0600)")
	fs.Usage = func() {} // printed below: full help for -h, a short hint on errors
	shortUsage := func() {
		fmt.Fprintln(stderr, "usage:", usageLine)
		fmt.Fprintln(stderr, "run \"dvool cerxplorer -h\" for help")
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
	// Nothing piped in and no file: show the usage instead of waiting for
	// typed input. An explicit "-" still reads the terminal.
	if len(pos) > 1 || (len(pos) == 0 && isTerminal(stdin)) || (*withKey && *out == "") {
		shortUsage()
		return 2
	}

	name := ""
	if len(pos) == 1 {
		name = pos[0]
	}
	data, err := readInput(name, stdin)
	if err != nil {
		fmt.Fprintln(stderr, "cerxplorer:", err)
		return 2
	}

	res := ParseBytes(data, os.Getenv(passwordEnv))
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			fmt.Fprintln(stderr, "cerxplorer:", err)
			return 2
		}
	} else {
		color := useColor(stdout)
		printText(stdout, res, color)
		if *verbose {
			PrintDetails(stdout, res.Certs, color)
		}
	}

	if res.Error != "" {
		if !*asJSON {
			fmt.Fprintln(stderr, "cerxplorer:", clean(res.Error))
		}
		return 1
	}
	if *out != "" {
		files := res.Files(*withKey)
		if files.Error != "" {
			fmt.Fprintln(stderr, "cerxplorer: nothing saved:", clean(files.Error))
			return 1
		}
		saved, err := saveFiles(*out, files)
		for _, name := range saved {
			fmt.Fprintln(stderr, "cerxplorer: saved", name)
		}
		if err != nil {
			fmt.Fprintln(stderr, "cerxplorer:", err)
			return 1
		}
		if files.TLSKey != "" {
			fmt.Fprintln(stderr, "cerxplorer: warning: tls.key holds the private key unencrypted; keep it safe")
		}
	}
	if problems := res.Problems(); *check && len(problems) > 0 {
		fmt.Fprintf(stderr, "cerxplorer: check failed, %s:\n", plural(len(problems), "problem"))
		for _, p := range problems {
			fmt.Fprintln(stderr, "  "+clean(p))
		}
		return 1
	}
	return 0
}

// printHelp writes the help page: the README's intro, the usage and flags
// (from the flag definitions, so they cannot drift), then the README's
// Input, Output and Command line sections.
func printHelp(w io.Writer, fs *flag.FlagSet) {
	fmt.Fprint(w, help.Text(help.Intro(Readme)))

	usage := usageLine + "\nreads piped stdin when no file is given; \"-\" always reads stdin\n\n"
	fs.VisitAll(func(f *flag.Flag) {
		usage += fmt.Sprintf("%-8s %s\n", "-"+f.Name, f.Usage)
	})
	fmt.Fprint(w, help.Block("Usage", usage))

	for _, name := range []string{help.Input, help.Output, help.CommandLine} {
		fmt.Fprint(w, help.Block(name, help.Text(help.Section(Readme, name))))
	}
}

// readInput reads the named file, or stdin for "" and "-", up to maxInput.
func readInput(name string, stdin io.Reader) ([]byte, error) {
	r := stdin
	if name != "" && name != "-" {
		f, err := os.Open(name)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	data, err := io.ReadAll(io.LimitReader(r, maxInput+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxInput {
		return nil, errTooLarge
	}
	return data, nil
}

// ANSI escape codes for the text output.
const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "\x1b[1m"
	ansiRed    = "\x1b[31m"
	ansiGreen  = "\x1b[32m"
	ansiYellow = "\x1b[33m"
)

// useColor reports whether w is a terminal that wants colour: not a pipe or
// a file, and NO_COLOR (https://no-color.org) is not set.
func useColor(w io.Writer) bool {
	return os.Getenv("NO_COLOR") == "" && isTerminal(w)
}

// isTerminal reports whether v (a reader or writer) is a terminal rather
// than a pipe, a file or a buffer.
func isTerminal(v any) bool {
	f, ok := v.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// statusColor maps a status ("ok", "warn", "error") to its colour code.
func statusColor(status string) string {
	switch status {
	case "ok":
		return ansiGreen
	case "warn":
		return ansiYellow
	case "error":
		return ansiRed
	}
	return ""
}

// cell is one table cell: its text and an optional colour code.
type cell struct{ text, color string }

// printTable writes rows as aligned columns. Padding is computed from the
// text alone, so colour codes do not disturb the alignment.
func printTable(w io.Writer, rows [][]cell, color bool) {
	var widths []int
	for _, row := range rows {
		for i, c := range row {
			if i == len(widths) {
				widths = append(widths, 0)
			}
			widths[i] = max(widths[i], utf8.RuneCountInString(c.text))
		}
	}
	for _, row := range rows {
		var b strings.Builder
		for i, c := range row {
			if color && c.color != "" {
				b.WriteString(c.color + c.text + ansiReset)
			} else {
				b.WriteString(c.text)
			}
			if i < len(row)-1 {
				b.WriteString(strings.Repeat(" ", widths[i]-utf8.RuneCountInString(c.text)+2))
			}
		}
		fmt.Fprintln(w, b.String())
	}
}

// printText writes the short, human-readable form of a result: what was
// detected, the Secret (if any), the chain summary table and the key checks.
// With color, validity, chain links and key checks are green, yellow or red,
// like the badges in the web UI.
func printText(w io.Writer, res Result, color bool) {
	if res.Format != "" {
		fmt.Fprintln(w, "Detected:", clean(res.Format))
	}
	if s := res.Secret; s != nil {
		var parts []string
		for _, p := range []struct{ label, value string }{
			{"name", s.Name}, {"namespace", s.Namespace}, {"type", s.Type},
			{"ignored", strings.Join(s.Ignored, ", ")},
		} {
			if p.value != "" {
				parts = append(parts, p.label+" "+clean(p.value))
			}
		}
		if len(parts) > 0 {
			fmt.Fprintln(w, "Secret:", strings.Join(parts, ", "))
		}
	}
	for _, st := range res.Stores {
		result := clean(st.Result)
		if c := statusColor(st.Status); color && c != "" {
			result = c + result + ansiReset
		}
		fmt.Fprintf(w, "Store %s: %s\n", clean(st.Name), result)
	}
	if res.Secret != nil {
		for _, ch := range res.Secret.Checks {
			result := clean(ch.Result)
			if c := statusColor(ch.Status); color && c != "" {
				result = c + result + ansiReset
			}
			fmt.Fprintf(w, "Check %s: %s\n", clean(ch.Name), result)
		}
	}

	if len(res.Certs) > 0 {
		fmt.Fprintln(w)
		PrintChain(w, res.Certs, color)
	}

	if len(res.Keys) > 0 {
		fmt.Fprintln(w)
		for _, k := range res.Keys {
			result := clean(k.Result)
			if c := statusColor(k.Status); color && c != "" {
				result = c + result + ansiReset
			}
			key := clean(k.Key)
			if k.Source != "" {
				key += " (" + clean(k.Source) + ")"
			}
			fmt.Fprintf(w, "Key #%d: %s — %s\n", k.Index, key, result)
		}
	}
}

// PrintChain writes certs as the chain table of the text output: one row
// per certificate with type, CN (and source), key, expiry, validity and the
// link to the next one. With color, validity and links are green, yellow or
// red. Certificate text passes through Clean.
func PrintChain(w io.Writer, certs []CertInfo, color bool) {
	var header []cell
	for _, h := range []string{"#", "TYPE", "CN", "KEY", "NOT AFTER", "STATUS", "CHAIN"} {
		header = append(header, cell{h, ansiBold})
	}
	rows := [][]cell{header}
	for _, c := range certs {
		cn := c.CommonName
		if c.Source != "" {
			cn += " (" + c.Source + ")"
		}
		rows = append(rows, []cell{
			{text: fmt.Sprint(c.Index)},
			{text: clean(c.Position)},
			{text: clean(cn)},
			{text: clean(c.KeyInfo)},
			{text: clean(c.NotAfter)},
			{clean(c.Validity), statusColor(c.Status)},
			{clean(c.Link), statusColor(c.LinkStatus)},
		})
	}
	printTable(w, rows, color)
}

// Clean makes untrusted certificate text safe for a terminal (see clean).
func Clean(s string) string { return clean(s) }

// UseColor reports whether w is a terminal that wants colour (see useColor).
func UseColor(w io.Writer) bool { return useColor(w) }

// Paint colours text by status ("ok", "warn", "error") when color is set.
func Paint(status, text string, color bool) string {
	if c := statusColor(status); color && c != "" {
		return c + text + ansiReset
	}
	return text
}

// detailFields are the certificate fields -v prints: the ones worth reading
// in a terminal. Each row joins the values of one or more Field labels from
// Describe; everything else is left to -json.
var detailFields = []struct {
	name   string
	labels []string
}{
	{"Subject", []string{"Subject"}},
	{"Issuer", []string{"Issuer"}},
	{"SANs", []string{"DNS names", "IP addresses", "Email addresses", "URIs"}},
	{"Key usage", []string{"Key usage"}},
	{"Ext key usage", []string{"Extended key usage"}},
	{"SHA-256", []string{"SHA-256 fingerprint"}},
}

// PrintDetails writes one block per certificate with its main fields, in
// the order of detailFields plus the validity window and the serial number.
// Fields a certificate does not have are skipped.
func PrintDetails(w io.Writer, certs []CertInfo, color bool) {
	for _, c := range certs {
		values := map[string][]string{}
		for _, f := range c.Fields {
			values[f.Label] = f.Values
		}

		title := fmt.Sprintf("#%d %s", c.Index, clean(c.CommonName))
		if color {
			title = ansiBold + title + ansiReset
		}
		fmt.Fprintf(w, "\n%s\n", title)

		row := func(name string, vals ...string) {
			if len(vals) > 0 {
				fmt.Fprintf(w, "  %-15s%s\n", name+":", clean(strings.Join(vals, ", ")))
			}
		}
		for _, d := range detailFields {
			var vals []string
			for _, l := range d.labels {
				vals = append(vals, values[l]...)
			}
			row(d.name, vals...)
			// Validity and serial sit right after the names.
			if d.name == "Issuer" {
				if v := values["Validity"]; len(v) >= 2 {
					row("Valid", strings.TrimSpace(strings.TrimPrefix(v[0], "Not before:"))+
						" → "+strings.TrimSpace(strings.TrimPrefix(v[1], "Not after:")))
				}
				if v := values["Serial number"]; len(v) > 0 {
					row("Serial", v[0])
				}
			}
		}
	}
}

// clean makes untrusted certificate text safe for a terminal: control
// characters (escape sequences, tabs, newlines) and invisible format
// characters (bidi overrides such as U+202E that reorder the text around
// them, zero-width spaces) become "?".
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return '?'
		}
		return r
	}, s)
}
