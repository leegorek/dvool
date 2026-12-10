package help

import "testing"

const sample = "# tool — a test tool\n" +
	"\n" +
	"Does `things` locally.\n" +
	"\n" +
	"<!-- note for\n     editors -->\n" +
	"\n" +
	"## Input\n" +
	"\n" +
	"- **PEM** chain, see [docs](http://example.test/x)\n" +
	"\n" +
	"```sh\n" +
	"## not a heading\n" +
	"tool `file`\n" +
	"```\n" +
	"\n" +
	"## Output\n" +
	"\n" +
	"### Table\n" +
	"\n" +
	"one row\n"

func TestSections(t *testing.T) {
	if got := Intro(sample); got[:6] != "# tool" {
		t.Errorf("Intro = %q", got)
	}
	want := "- **PEM** chain, see [docs](http://example.test/x)\n\n```sh\n## not a heading\ntool `file`\n```"
	if got := Section(sample, Input); got != want {
		t.Errorf("Section(Input) = %q", got)
	}
	if got := Section(sample, "Missing"); got != "" {
		t.Errorf("Section(Missing) = %q", got)
	}
}

func TestText(t *testing.T) {
	if got, want := Text(Intro(sample)), "tool — a test tool\n\nDoes things locally.\n"; got != want {
		t.Errorf("Text(intro) = %q, want %q", got, want)
	}
	// Code blocks are indented and kept as they are.
	want := "- PEM chain, see docs\n\n  ## not a heading\n  tool `file`\n"
	if got := Text(Section(sample, Input)); got != want {
		t.Errorf("Text(input) = %q, want %q", got, want)
	}
	if got, want := Text(Section(sample, Output)), "Table:\n\none row\n"; got != want {
		t.Errorf("Text(output) = %q, want %q", got, want)
	}
	// A code block at the start keeps the indent on its first line too.
	if got, want := Text("\n```\na\nb\n```\n\n- c\n"), "  a\n  b\n\n- c\n"; got != want {
		t.Errorf("Text(code first) = %q, want %q", got, want)
	}
}

func TestBrief(t *testing.T) {
	want := "Does `things` locally.\n\n## Output\n\n### Table\n\none row\n"
	if got := Brief(sample, Output, "Missing"); got != want {
		t.Errorf("Brief = %q, want %q", got, want)
	}
}

func TestBlock(t *testing.T) {
	if got, want := Block("Input", "a\n\n  b\n"), "\nINPUT\n  a\n\n    b\n"; got != want {
		t.Errorf("Block = %q, want %q", got, want)
	}
	if got, want := Block("Command line", "\n  a\n  b\n"), "\nCOMMAND LINE\n    a\n    b\n"; got != want {
		t.Errorf("Block(indented first line) = %q, want %q", got, want)
	}
}
