// Package help builds a tool's brief help from its README.md, so the README
// is the single place where a tool is described. A README has an intro (title
// and opening text) followed by "## " sections; each surface (command line,
// web UI) shows the intro plus the sections it needs.
package help

import (
	"regexp"
	"strings"
)

// Section names every tool README must have. Intro, Input and Output are
// shared by all surfaces; the other two are specific to one.
const (
	Input       = "Input"
	Output      = "Output"
	CommandLine = "Command line"
	WebUI       = "Web UI"
)

// Required lists the sections every tool README must have.
var Required = []string{Input, Output, CommandLine, WebUI}

// Intro returns the README's title and opening text: everything before the
// first "## " section.
func Intro(readme string) string {
	return sections(readme)[""]
}

// Section returns the Markdown body of the "## heading" section, or "" if
// the README has no such section.
func Section(readme, heading string) string {
	return sections(readme)[heading]
}

// sections splits a README by its "## " headings. The intro has the key "".
func sections(readme string) map[string]string {
	out := map[string]string{}
	var (
		name  string
		body  []string
		fence bool
	)
	flush := func() { out[name] = strings.TrimSpace(strings.Join(body, "\n")) }
	for _, line := range strings.Split(readme, "\n") {
		if strings.HasPrefix(line, "```") {
			fence = !fence
		}
		if !fence && strings.HasPrefix(line, "## ") {
			flush()
			name, body = strings.TrimSpace(line[3:]), nil
			continue
		}
		body = append(body, line)
	}
	flush()
	return out
}

// Brief returns a README's brief help as Markdown: the intro without its
// "# " title, then the named sections, each under its "## " heading. HTML
// comments are removed and missing sections are skipped.
func Brief(readme string, headings ...string) string {
	all := sections(readme)
	intro := all[""]
	if strings.HasPrefix(intro, "# ") {
		_, intro, _ = strings.Cut(intro, "\n")
	}
	parts := []string{intro}
	for _, h := range headings {
		if body := all[h]; body != "" {
			parts = append(parts, "## "+h+"\n\n"+body)
		}
	}
	md := reComment.ReplaceAllString(strings.Join(parts, "\n\n"), "")
	return strings.TrimSpace(reBlanks.ReplaceAllString(md, "\n\n")) + "\n"
}

var (
	reComment = regexp.MustCompile(`(?s)<!--.*?-->`)
	reLink    = regexp.MustCompile(`\[([^\]]+)\]\([^)]+\)`)
	reHeading = regexp.MustCompile(`^#+\s+`)
	reBlanks  = regexp.MustCompile(`\n{3,}`)
)

// Text renders simple Markdown as plain text for a terminal: headings lose
// their "#", sub-headings ("###") get a colon, code blocks are indented, and
// inline marks (backticks, bold, links) and HTML comments are removed.
func Text(md string) string {
	md = reComment.ReplaceAllString(md, "")
	var (
		out   []string
		fence bool
	)
	for _, line := range strings.Split(md, "\n") {
		switch {
		case strings.HasPrefix(line, "```"):
			fence = !fence
			continue
		case fence:
			line = "  " + line
		default:
			if reHeading.MatchString(line) {
				sub := strings.HasPrefix(line, "###")
				line = reHeading.ReplaceAllString(line, "")
				if sub {
					line += ":"
				}
			}
			line = reLink.ReplaceAllString(line, "$1")
			line = strings.NewReplacer("`", "", "**", "").Replace(line)
		}
		out = append(out, strings.TrimRight(line, " "))
	}
	// Only blank lines are trimmed: a code block's indent on the first line
	// stays.
	text := strings.Trim(strings.Join(out, "\n"), "\n")
	return reBlanks.ReplaceAllString(text, "\n\n") + "\n"
}

// Block formats one help section for a terminal: the title in capitals on
// its own line, then the body (already plain text) indented under it.
func Block(title, body string) string {
	var b strings.Builder
	b.WriteString("\n" + strings.ToUpper(title) + "\n")
	for _, line := range strings.Split(strings.Trim(body, "\n"), "\n") {
		if line != "" {
			line = "  " + line
		}
		b.WriteString(line + "\n")
	}
	return b.String()
}
