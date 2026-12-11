package secreator

import (
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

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
const usageLine = "dvool secreator -name name [-namespace ns] [-from-file [key=]path]... [-from-env-file path]... [-from-env key=VAR]... [-cert file -key file [-ca file] | -bundle file...] [-seal cert.pem [-scope strict]] [-out dir] [-json]"

// passwordEnv holds the password for a keystore given with -bundle (an
// environment variable keeps it out of shell history and process lists).
const passwordEnv = "SECREATOR_PASSWORD"

// list is a flag that may be given several times.
type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

// Run is the command line entry point: `dvool secreator [flags]`. It builds
// the Secret from files and environment variables (never from values on
// the command line, which end up in shell history and process lists) and
// prints it, or the SealedSecret with -seal, to stdout; -out saves them
// instead. -h prints the help page built from README.md.
//
// Exit code: 0 on success, 1 when the Secret cannot be made, 2 on a usage
// or read error.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("secreator", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "the Secret's name (required)")
	namespace := fs.String("namespace", "", "the Secret's namespace (sealing without one uses default, with a warning)")
	var files, envFiles, envs list
	fs.Var(&files, "from-file", "add a file as a key: key=path, or path (key = file name); path - reads stdin (repeatable)")
	fs.Var(&envFiles, "from-env-file", "add each KEY=value line of a file as a key; # comments and blank lines skipped (repeatable)")
	fs.Var(&envs, "from-env", "add an environment variable's value: key=VAR (repeatable)")
	cert := fs.String("cert", "", "TLS Secret: certificate chain file (PEM, leaf first) as tls.crt")
	key := fs.String("key", "", "TLS Secret: private key file (PEM) as tls.key; must match the certificate")
	ca := fs.String("ca", "", "TLS Secret: CA certificates file (PEM) as ca.crt (optional)")
	var bundles list
	fs.Var(&bundles, "bundle", "TLS Secret from files: PEM bundle, keystore (.p12, .jks), truststore or Secret, split into tls.crt, tls.key, ca.crt (repeatable); passwords in $"+passwordEnv+", or $"+passwordEnv+"_1, _2, … per file")
	seal := fs.String("seal", "", "seal with this sealed-secrets controller certificate (PEM from kubeseal --fetch-cert, base64 or DER); prints the SealedSecret")
	scope := fs.String("scope", ScopeStrict, "sealing scope: "+strings.Join(Scopes, ", "))
	out := fs.String("out", "", "save <name>.yaml (and sealed-<name>.yaml with -seal) into this folder instead of printing; existing files are not overwritten")
	asJSON := fs.Bool("json", false, "print the full result as JSON (same as the API)")
	fs.Usage = func() {} // printed below: full help for -h, a short hint on errors
	shortUsage := func() {
		fmt.Fprintln(stderr, "usage:", usageLine)
		fmt.Fprintln(stderr, "run \"dvool secreator -h\" for help")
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
	tls := *cert != "" || *key != "" || *ca != ""
	if len(pos) > 0 || *name == "" || (tls && (*cert == "" || *key == "")) || (tls && len(bundles) > 0) || (*out != "" && *asJSON) {
		shortUsage()
		return 2
	}

	req := Request{Name: *name, Namespace: *namespace, Scope: *scope}
	in := &inputs{stdin: stdin}
	if tls {
		req.Type = TypeTLS
		in.file(&req, "tls.crt", *cert)
		in.file(&req, "tls.key", *key)
		if *ca != "" {
			in.file(&req, "ca.crt", *ca)
		}
	}
	if len(bundles) > 0 {
		req.Type = TypeTLS
		in.bundle(&req, bundles)
	}
	for _, f := range files {
		k, path, ok := strings.Cut(f, "=")
		if !ok {
			k, path = filepath.Base(f), f
		}
		if path == "-" && !ok {
			in.err = errors.New("-from-file -: give a key for stdin, e.g. -from-file password=-")
		}
		in.file(&req, k, path)
	}
	for _, f := range envFiles {
		in.envFile(&req, f)
	}
	for _, e := range envs {
		k, v, ok := strings.Cut(e, "=")
		if !ok || v == "" {
			in.err = fmt.Errorf("-from-env %s: use key=VAR", e)
			break
		}
		val, set := os.LookupEnv(v)
		if !set {
			in.err = fmt.Errorf("-from-env %s: environment variable %s is not set", e, v)
			break
		}
		req.Data = append(req.Data, Entry{Key: k, Value: val})
	}
	if *seal != "" {
		data, err := readFile(*seal)
		if err != nil && in.err == nil {
			in.err = err
		}
		req.SealCert, _ = asText(data) // a DER file goes in as base64
	}
	if in.err != nil {
		fmt.Fprintln(stderr, "secreator:", cerxplorer.Clean(in.err.Error()))
		var ce contentError
		if errors.As(in.err, &ce) {
			return 1 // the files were read, the Secret cannot be made from them
		}
		return 2
	}

	res := Process(req)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			fmt.Fprintln(stderr, "secreator:", cerxplorer.Clean(err.Error()))
			return 2
		}
		if res.Error != "" {
			return 1
		}
		return 0
	}
	for _, c := range res.Checks {
		if c.Status == "warn" { // an error check is res.Error, printed below
			fmt.Fprintf(stderr, "secreator: warning: %s: %s\n", c.Name, cerxplorer.Clean(c.Result))
		}
	}
	if res.Error != "" {
		fmt.Fprintln(stderr, "secreator:", cerxplorer.Clean(res.Error))
		return 1
	}
	if *out != "" {
		saved, err := saveFiles(*out, req.Name, res)
		for _, f := range saved {
			fmt.Fprintln(stdout, "saved", f)
		}
		if err != nil {
			fmt.Fprintln(stderr, "secreator:", cerxplorer.Clean(err.Error()))
			return 2
		}
		return 0
	}
	if res.Sealed != "" {
		fmt.Fprint(stdout, res.Sealed)
	} else {
		fmt.Fprint(stdout, res.Secret)
	}
	return 0
}

// inputs reads the values for the command line; the first error stays.
// contentError is an input that was read but cannot make the Secret
// (exit 1, as a failed Process), unlike a read or usage error (exit 2).
type contentError struct{ error }

type inputs struct {
	stdin     io.Reader
	stdinUsed bool
	err       error
}

// file adds a file's bytes (or stdin's, for "-") as key.
func (in *inputs) file(req *Request, key, path string) {
	if in.err != nil {
		return
	}
	var data []byte
	if path == "-" {
		if in.stdinUsed {
			in.err = errors.New("stdin (-) can be read only once")
			return
		}
		in.stdinUsed = true
		data, in.err = io.ReadAll(io.LimitReader(in.stdin, maxData+1))
		if in.err == nil && len(data) > maxData {
			in.err = errors.New("stdin: more than 1 MiB")
		}
	} else {
		data, in.err = readFile(path)
	}
	if in.err != nil {
		return
	}
	// Bytes as they are: base64 keeps binary files whole.
	req.Data = append(req.Data, Entry{Key: key, Value: base64.StdEncoding.EncodeToString(data), Binary: true})
}

// bundle splits the files with Split: tls.crt (leaf and intermediates),
// tls.key (the leaf's key), ca.crt (roots and truststore certificates).
func (in *inputs) bundle(req *Request, paths []string) {
	if in.err != nil {
		return
	}
	var all []Input
	for i, p := range paths {
		data, err := readFile(p)
		if err != nil {
			in.err = err
			return
		}
		// SECREATOR_PASSWORD_2 for the second -bundle …, else
		// SECREATOR_PASSWORD; with neither, Split uses the first given.
		pw := os.Getenv(fmt.Sprintf("%s_%d", passwordEnv, i+1))
		if pw == "" {
			pw = os.Getenv(passwordEnv)
		}
		all = append(all, Input{Data: data, Password: pw, Name: filepath.Base(p)})
	}
	f := Split(all)
	if f.Error != "" {
		hint := ""
		if len(f.NeedPassword) > 0 {
			hint = fmt.Sprintf(" (set %s, or %s_n for the n-th -bundle file)", passwordEnv, passwordEnv)
		}
		in.err = contentError{fmt.Errorf("-bundle: %s%s", f.Error, hint)}
		return
	}
	req.Data = append(req.Data, Entry{Key: "tls.crt", Value: f.TLSCrt}, Entry{Key: "tls.key", Value: f.TLSKey})
	if f.CACrt != "" { // no CA found: a Secret without ca.crt
		req.Data = append(req.Data, Entry{Key: "ca.crt", Value: f.CACrt})
	}
}

// envFile adds each KEY=value line of a file (as kubectl's --from-env-file:
// a byte order mark and leading blanks dropped, # comments and blank lines
// skipped, a blank before = refused, the value kept as written).
func (in *inputs) envFile(req *Request, path string) {
	if in.err != nil {
		return
	}
	data, err := readFile(path)
	if err != nil {
		in.err = err
		return
	}
	text := strings.TrimPrefix(string(data), "\ufeff") // saved with a byte order mark
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(strings.TrimLeft(line, " \t"), "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			in.err = fmt.Errorf("%s line %d: not KEY=value", path, i+1)
			return
		}
		if k != strings.TrimRight(k, " \t") {
			in.err = fmt.Errorf("%s line %d: blank before =; write KEY=value (kubectl refuses it too)", path, i+1)
			return
		}
		req.Data = append(req.Data, Entry{Key: k, Value: v})
	}
}

// readFile reads a file of at most maxData bytes.
func readFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxData+1))
	if err == nil && len(data) > maxData {
		err = fmt.Errorf("%s: more than 1 MiB", path)
	}
	return data, err
}

// saveFiles writes <name>.yaml (mode 0600: it holds the values) and, when
// sealed, sealed-<name>.yaml (0644) into dir, created if missing (0700).
// Nothing is overwritten: when a file exists, none is written.
func saveFiles(dir, name string, res Result) ([]string, error) {
	files := []struct {
		path string
		data string
		mode os.FileMode
	}{{filepath.Join(dir, name+".yaml"), res.Secret, 0o600}}
	if res.Sealed != "" {
		files = append(files, struct {
			path string
			data string
			mode os.FileMode
		}{filepath.Join(dir, "sealed-"+name+".yaml"), res.Sealed, 0o644})
	}
	for _, f := range files {
		if _, err := os.Lstat(f.path); err == nil {
			return nil, fmt.Errorf("%s exists; nothing saved", f.path)
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	var saved []string
	for _, f := range files {
		fh, err := os.OpenFile(f.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, f.mode)
		if err != nil {
			return saved, err
		}
		_, err = fh.WriteString(f.data)
		if cerr := fh.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return saved, err
		}
		saved = append(saved, f.path)
	}
	return saved, nil
}

// printHelp writes the help page: the README's intro, the usage with the
// flags, then its brief sections.
func printHelp(w io.Writer, fs *flag.FlagSet) {
	fmt.Fprint(w, help.Text(help.Intro(Readme)))

	var usage strings.Builder
	usage.WriteString(usageLine + "\n\n")
	fs.VisitAll(func(f *flag.Flag) {
		fmt.Fprintf(&usage, "%-15s %s\n", "-"+f.Name, f.Usage)
	})
	fmt.Fprint(w, help.Block("Usage", usage.String()))

	for _, name := range []string{help.Input, help.Output, help.CommandLine} {
		fmt.Fprint(w, help.Block(name, help.Text(help.Section(Readme, name))))
	}
}
