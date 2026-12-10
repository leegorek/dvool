// Package cli holds helpers shared by the tools' command lines.
package cli

import "flag"

// Parse parses args with fs like fs.Parse, but also accepts flags after the
// positional arguments ("host:587 -timeout 2s"). It returns the positional
// arguments in order. Everything after "--" is positional.
func Parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		// flag consumes a "--" and stops there: the rest is positional.
		if used := len(args) - len(rest); used > 0 && args[used-1] == "--" {
			return append(pos, rest...), nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}
