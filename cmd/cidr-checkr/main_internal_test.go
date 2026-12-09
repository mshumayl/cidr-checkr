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

	usageErr := func(msg string) string { return "cidr-checkr: " + msg + "\n\n" + usage }
	tests := []struct {
		name       string
		args       []string
		stdin      string
		wantStatus int
		wantOut    string
		// wantErr is the exact stderr, unless wantErrContains is set, which
		// is for messages that come from the standard library.
		wantErr         string
		wantErrContains string
	}{
		{
			name:       "no overlaps",
			args:       []string{"check", "10.0.0.0/16", "10.1.0.0/16", "2001:db8::/32"},
			wantStatus: exitOK,
			wantOut:    "no overlaps among 3 CIDRs\n",
		},
		{
			name:       "a single CIDR",
			args:       []string{"check", "10.0.0.0/8"},
			wantStatus: exitOK,
			wantOut:    "no overlaps among 1 CIDR\n",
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
			name:       "stdin with comments, blank lines, CRLF and a byte order mark",
			args:       []string{"check"},
			stdin:      "\uFEFF# prod\r\n10.0.0.0/8   # main\r\n\r\n  10.0.0.0/9\r\n172.16.0.0/12\r\n",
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
			wantErr: `cidr-checkr: warning: argument 3: "10.0.0.5/24" has host bits set; treated as 10.0.0.0/24` + "\n",
		},
		{
			name:       "IPv4 and IPv4-mapped IPv6 do not overlap",
			args:       []string{"check", "10.0.0.0/8", "::ffff:10.0.0.0/104"},
			wantStatus: exitOK,
			wantOut:    "no overlaps among 2 CIDRs\n",
		},
		{
			name:            "an invalid line",
			args:            []string{"check"},
			stdin:           "10.0.0.0/8\nbad\n",
			wantStatus:      exitError,
			wantErrContains: `cidr-checkr: stdin:2: parse CIDR "bad"`,
		},
		{
			name:       "a line over the scanner limit",
			args:       []string{"check"},
			stdin:      "10.0.0.0/8\n" + strings.Repeat("x", 65_536) + "\n",
			wantStatus: exitError,
			wantErr:    "cidr-checkr: stdin:2: line is 65536 bytes or longer\n",
		},
		{
			name:       "empty input",
			args:       []string{"check"},
			stdin:      "# nothing\n\n",
			wantStatus: exitError,
			wantErr:    "cidr-checkr: no CIDRs to check\n",
		},
		{
			name:       "arguments and -f together",
			args:       []string{"check", "-f", "x", "10.0.0.0/8"},
			wantStatus: exitError,
			wantErr:    usageErr("give CIDRs as arguments or with -f, not both"),
		},
		{
			name:       "a flag after the CIDRs",
			args:       []string{"check", "10.0.0.0/8", "-f", "x"},
			wantStatus: exitError,
			wantErr:    usageErr(`flags must come before the CIDRs; got "-f" after them`),
		},
		{
			name:       "a bare - argument",
			args:       []string{"check", "-"},
			wantStatus: exitError,
			wantErr:    usageErr("use -f - to read stdin, or give no arguments"),
		},
		{
			name:       "-f with an empty name",
			args:       []string{"check", "-f", ""},
			wantStatus: exitError,
			wantErr:    usageErr(`-f needs a file name ("-" for stdin)`),
		},
		{
			name:            "missing file",
			args:            []string{"check", "-f", "does-not-exist"},
			wantStatus:      exitError,
			wantErrContains: "cidr-checkr: open does-not-exist:",
		},
		{name: "no command", args: nil, wantStatus: exitError, wantErr: usage},
		{name: "unknown command", args: []string{"lint"}, wantStatus: exitError, wantErr: "cidr-checkr: unknown command \"lint\"\n\n" + usage},
		{name: "unknown flag", args: []string{"check", "-x"}, wantStatus: exitError, wantErr: usageErr("flag provided but not defined: -x")},
		{name: "help", args: []string{"help"}, wantStatus: exitOK, wantOut: usage},
		{name: "check -h", args: []string{"check", "-h"}, wantStatus: exitOK, wantOut: usage},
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
			if tt.wantErrContains != "" {
				if !strings.Contains(stderr.String(), tt.wantErrContains) {
					t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tt.wantErrContains)
				}
			} else if diff := cmp.Diff(tt.wantErr, stderr.String()); diff != "" {
				t.Errorf("stderr mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

// TestRunRejectsCharDeviceStdin uses /dev/null, a character device like a
// terminal: reading a terminal would wait for typing, so check refuses.
func TestRunRejectsCharDeviceStdin(t *testing.T) {
	t.Parallel()

	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = devNull.Close() })
	var stdout, stderr strings.Builder
	status := run([]string{"check"}, devNull, &stdout, &stderr)
	if want := "cidr-checkr: no CIDRs given, and stdin is a terminal or device, not piped input\n\n" + usage; status != exitError || stderr.String() != want {
		t.Errorf("status = %d, stderr %q; want %d and %q", status, stderr.String(), exitError, want)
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
