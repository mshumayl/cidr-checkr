package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestRun(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		args       []string
		stdin      string
		wantStatus int
		wantOut    string
		wantErr    string // substring of stderr; "" means stderr must be empty
	}{
		{
			name:       "no overlaps",
			args:       []string{"check", "10.0.0.0/16", "10.1.0.0/16", "2001:db8::/32"},
			wantStatus: exitOK,
			wantOut:    "no overlaps among 3 CIDRs\n",
		},
		{
			name:       "nested arguments report the smallest container",
			args:       []string{"check", "10.1.2.0/24", "192.168.0.0/16", "10.0.0.0/8", "10.1.0.0/16"},
			wantStatus: exitOverlap,
			wantOut: "10.1.2.0/24 (argument 1) is inside 10.1.0.0/16 (argument 4)\n" +
				"10.1.0.0/16 (argument 4) is inside 10.0.0.0/8 (argument 3)\n" +
				"3 overlapping pairs among 4 CIDRs\n",
		},
		{
			name:       "stdin with comments and blank lines",
			args:       []string{"check"},
			stdin:      "# prod\n10.0.0.0/8   # main\n\n  10.0.0.0/9\n172.16.0.0/12\n",
			wantStatus: exitOverlap,
			wantOut:    "10.0.0.0/9 (stdin:4) is inside 10.0.0.0/8 (stdin:2)\n1 overlapping pair among 3 CIDRs\n",
		},
		{
			name:       "-f - reads stdin",
			args:       []string{"check", "-f", "-"},
			stdin:      "10.0.0.0/8\n11.0.0.0/8\n",
			wantStatus: exitOK,
			wantOut:    "no overlaps among 2 CIDRs\n",
		},
		{
			name:       "identical entries are overlaps",
			args:       []string{"check", "10.0.0.0/24", "10.0.0.0/24", "10.0.0.5/24"},
			wantStatus: exitOverlap,
			wantOut: "10.0.0.0/24 (argument 2) is the same block as 10.0.0.0/24 (argument 1)\n" +
				"10.0.0.5/24 (argument 3) is the same block as 10.0.0.0/24 (argument 2)\n" +
				"3 overlapping pairs among 3 CIDRs\n",
			wantErr: `warning: argument 3: "10.0.0.5/24" has host bits set; treated as 10.0.0.0/24`,
		},
		{
			name:       "IPv4 and IPv4-mapped IPv6 do not overlap",
			args:       []string{"check", "10.0.0.0/8", "::ffff:10.0.0.0/104"},
			wantStatus: exitOK,
			wantOut:    "no overlaps among 2 CIDRs\n",
		},
		{
			name:       "every invalid entry is reported",
			args:       []string{"check"},
			stdin:      "10.0.0.0/8\nbad\n10.0.0.0/33\n",
			wantStatus: exitError,
			wantErr:    "stdin:2: parse CIDR \"bad\"",
		},
		{
			name:       "empty input",
			args:       []string{"check"},
			stdin:      "# nothing\n\n",
			wantStatus: exitError,
			wantErr:    "no CIDRs to check",
		},
		{
			name:       "arguments and -f together",
			args:       []string{"check", "-f", "x", "10.0.0.0/8"},
			wantStatus: exitError,
			wantErr:    "not both",
		},
		{name: "missing file", args: []string{"check", "-f", "does-not-exist"}, wantStatus: exitError, wantErr: "does-not-exist"},
		{name: "no command", args: nil, wantStatus: exitError, wantErr: "usage:"},
		{name: "unknown command", args: []string{"lint"}, wantStatus: exitError, wantErr: `unknown command "lint"`},
		{name: "unknown flag", args: []string{"check", "-x"}, wantStatus: exitError, wantErr: "-x"},
		{name: "help", args: []string{"help"}, wantStatus: exitOK, wantOut: usage},
		{name: "check -h", args: []string{"check", "-h"}, wantStatus: exitOK, wantErr: "usage:"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr strings.Builder
			status := run(tt.args, strings.NewReader(tt.stdin), &stdout, &stderr)
			if status != tt.wantStatus {
				t.Errorf("status = %d, want %d; stderr %q", status, tt.wantStatus, stderr.String())
			}
			if diff := cmp.Diff(tt.wantOut, stdout.String()); diff != "" {
				t.Errorf("stdout mismatch (-want +got):\n%s", diff)
			}
			if tt.wantErr == "" && stderr.Len() > 0 {
				t.Errorf("stderr = %q, want empty", stderr.String())
			}
			if !strings.Contains(stderr.String(), tt.wantErr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tt.wantErr)
			}
		})
	}
}

func TestRunReportsEveryInvalidLine(t *testing.T) {
	t.Parallel()

	var stdout, stderr strings.Builder
	run([]string{"check"}, strings.NewReader("bad\n10.0.0.0/8\nalso-bad\n"), &stdout, &stderr)
	for _, want := range []string{"stdin:1:", "stdin:3:"} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("stderr = %q, want it to mention %s", stderr.String(), want)
		}
	}
	if stdout.Len() > 0 {
		t.Errorf("stdout = %q, want nothing when input is invalid", stdout.String())
	}
}

func TestRunReadsFile(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "cidrs.txt")
	if err := os.WriteFile(path, []byte("10.0.0.0/8\n10.5.0.0/16\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr strings.Builder
	status := run([]string{"check", "-f", path}, strings.NewReader(""), &stdout, &stderr)
	if status != exitOverlap {
		t.Errorf("status = %d, want %d; stderr %q", status, exitOverlap, stderr.String())
	}
	want := "10.5.0.0/16 (" + path + ":2) is inside 10.0.0.0/8 (" + path + ":1)\n1 overlapping pair among 2 CIDRs\n"
	if diff := cmp.Diff(want, stdout.String()); diff != "" {
		t.Errorf("stdout mismatch (-want +got):\n%s", diff)
	}
}

// failingWriter fails every write, like stdout closed by the reader of a pipe.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

func TestRunReportsWriteFailure(t *testing.T) {
	t.Parallel()

	var stderr strings.Builder
	status := run([]string{"check", "10.0.0.0/8", "10.0.0.0/9"}, strings.NewReader(""), failingWriter{}, &stderr)
	if status != exitError || !strings.Contains(stderr.String(), "broken pipe") {
		t.Errorf("status = %d, stderr %q; want %d and the write error", status, stderr.String(), exitError)
	}
}
