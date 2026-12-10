package cli

import (
	"flag"
	"io"
	"reflect"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	tests := []struct {
		args    []string
		pos     []string
		timeout time.Duration
		v       bool
	}{
		{nil, nil, time.Second, false},
		{[]string{"host"}, []string{"host"}, time.Second, false},
		{[]string{"-v", "host"}, []string{"host"}, time.Second, true},
		{[]string{"host", "-timeout", "2s"}, []string{"host"}, 2 * time.Second, false},
		{[]string{"-v", "host", "-timeout=3s"}, []string{"host"}, 3 * time.Second, true},
		{[]string{"a", "-v", "b"}, []string{"a", "b"}, time.Second, true},
		{[]string{"-", "-v"}, []string{"-"}, time.Second, true},
		{[]string{"-v", "--", "-x", "-timeout"}, []string{"-x", "-timeout"}, time.Second, true},
		{[]string{"host", "--", "-v"}, []string{"host", "-v"}, time.Second, false},
	}
	for _, tt := range tests {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		timeout := fs.Duration("timeout", time.Second, "")
		v := fs.Bool("v", false, "")
		pos, err := Parse(fs, tt.args)
		if err != nil {
			t.Errorf("%q: %v", tt.args, err)
			continue
		}
		if !reflect.DeepEqual(pos, tt.pos) || *timeout != tt.timeout || *v != tt.v {
			t.Errorf("%q: got %q %v %v, want %q %v %v", tt.args, pos, *timeout, *v, tt.pos, tt.timeout, tt.v)
		}
	}
}

func TestParseErrors(t *testing.T) {
	for _, args := range [][]string{{"host", "-nope"}, {"host", "-timeout"}, {"host", "-h"}} {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		fs.Duration("timeout", time.Second, "")
		if _, err := Parse(fs, args); err == nil {
			t.Errorf("%q: no error", args)
		}
	}
}
