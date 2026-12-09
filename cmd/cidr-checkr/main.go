// Command cidr-checkr checks CIDR blocks for overlaps from the command line.
//
// Usage:
//
//	cidr-checkr check [CIDR...]
//	cidr-checkr check -f FILE     (FILE "-" means stdin)
//	... | cidr-checkr check
//
// Files and stdin hold one CIDR per line. Blank lines and anything after a "#"
// are ignored.
//
// Every CIDR that lies inside another is printed with the smallest one
// containing it, followed by the exact number of overlapping pairs. Identical
// blocks are reported as overlaps, so a repeated entry is caught too.
//
// Exit status: 0 if nothing overlaps, 1 if anything does, 2 for invalid input
// or usage.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/mshumayl/cidr-checkr/cidr"
)

const (
	exitOK      = 0
	exitOverlap = 1
	exitError   = 2
)

const usage = `usage:
  cidr-checkr check [CIDR...]
  cidr-checkr check -f FILE     (FILE "-" means stdin)
  ... | cidr-checkr check

Exit status: 0 if nothing overlaps, 1 if anything does, 2 for invalid input.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run executes the command and returns its exit status. A failure to write
// output is an error too, so a closed pipe can't pass for a clean check.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	buf := bufio.NewWriter(stdout)
	out, diag := &errWriter{w: buf}, &errWriter{w: stderr}
	status := dispatch(args, stdin, out, diag)
	if out.err == nil {
		out.err = buf.Flush()
	}
	if out.err != nil {
		diag.printf("cidr-checkr: write output: %v\n", out.err)
		return exitError
	}
	if diag.err != nil {
		return exitError
	}
	return status
}

// errWriter remembers its first write error, so output code can print freely
// and the error is checked once, in run.
type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) printf(format string, args ...any) {
	if e.err == nil {
		_, e.err = fmt.Fprintf(e.w, format, args...)
	}
}

func (e *errWriter) Write(p []byte) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	var n int
	n, e.err = e.w.Write(p)
	return n, e.err
}

func dispatch(args []string, stdin io.Reader, out, diag *errWriter) int {
	if len(args) == 0 {
		diag.printf("%s", usage)
		return exitError
	}
	switch args[0] {
	case "check":
		return check(args[1:], stdin, out, diag)
	case "help", "-h", "-help", "--help":
		out.printf("%s", usage)
		return exitOK
	default:
		diag.printf("cidr-checkr: unknown command %q\n\n%s", args[0], usage)
		return exitError
	}
}

// entry is one CIDR as written, and where it came from.
type entry struct {
	text  string
	where string // e.g. "argument 2", "stdin:3", "cidrs.txt:3"
}

func check(args []string, stdin io.Reader, out, diag *errWriter) int {
	entries, err := readEntries(args, stdin, diag)
	if errors.Is(err, flag.ErrHelp) {
		return exitOK
	}
	if err != nil {
		diag.printf("cidr-checkr: %v\n", err)
		return exitError
	}
	if len(entries) == 0 {
		diag.printf("cidr-checkr: no CIDRs to check\n")
		return exitError
	}
	blocks, ok := parseEntries(entries, diag)
	if !ok {
		return exitError
	}
	return report(out, entries, blocks)
}

// readEntries collects CIDRs from the arguments, the -f file, or stdin.
func readEntries(args []string, stdin io.Reader, diag *errWriter) ([]entry, error) {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(diag)
	fs.Usage = func() { diag.printf("%s", usage) }
	file := fs.String("f", "", `read CIDRs from FILE, one per line ("-" for stdin)`)
	if err := fs.Parse(args); err != nil {
		return nil, err
	}

	switch {
	case *file != "" && fs.NArg() > 0:
		return nil, errors.New("give CIDRs as arguments or with -f, not both")
	case fs.NArg() > 0:
		entries := make([]entry, fs.NArg())
		for i, a := range fs.Args() {
			entries[i] = entry{text: a, where: "argument " + strconv.Itoa(i+1)}
		}
		return entries, nil
	case *file == "" || *file == "-":
		return readLines(stdin, "stdin")
	default:
		f, err := os.Open(*file)
		if err != nil {
			return nil, err
		}
		entries, err := readLines(f, *file)
		return entries, errors.Join(err, f.Close())
	}
}

// readLines reads one CIDR per line, skipping blank lines and "#" comments.
func readLines(r io.Reader, name string) ([]entry, error) {
	var entries []entry
	sc := bufio.NewScanner(r)
	for line := 1; sc.Scan(); line++ {
		text, _, _ := strings.Cut(sc.Text(), "#")
		if text = strings.TrimSpace(text); text != "" {
			entries = append(entries, entry{text: text, where: name + ":" + strconv.Itoa(line)})
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	return entries, nil
}

// parseEntries parses every entry, reporting each invalid one (not just the
// first) and warning about host bits. It reports false if any entry is
// invalid.
func parseEntries(entries []entry, diag *errWriter) ([]cidr.Block, bool) {
	blocks := make([]cidr.Block, len(entries))
	ok := true
	for i, e := range entries {
		b, hostBits, err := cidr.Parse(e.text)
		if err != nil {
			diag.printf("cidr-checkr: %s: %v\n", e.where, err)
			ok = false
			continue
		}
		if hostBits {
			diag.printf("cidr-checkr: warning: %s: %q has host bits set; treated as %s\n", e.where, e.text, b)
		}
		blocks[i] = b
	}
	return blocks, ok
}

// report prints each block that lies inside another, with its smallest
// container, then the exact overlap count, and returns the exit status.
//
// The overlapping pairs are exactly each block with each block on its chain of
// containers (see [cidr.Nest]), so this says everything in one line per block
// however many pairs there are.
func report(out *errWriter, entries []entry, blocks []cidr.Block) int {
	count := 0
	for i, n := range cidr.Nest(blocks) {
		count += n.Depth
		if n.Parent == -1 {
			continue
		}
		relation := "is inside"
		if blocks[i] == blocks[n.Parent] {
			relation = "is the same block as"
		}
		p := entries[n.Parent]
		out.printf("%s (%s) %s %s (%s)\n", entries[i].text, entries[i].where, relation, p.text, p.where)
	}
	if count == 0 {
		out.printf("no overlaps among %d CIDRs\n", len(blocks))
		return exitOK
	}
	out.printf("%d overlapping %s among %d CIDRs\n", count, plural(count, "pair", "pairs"), len(blocks))
	return exitOverlap
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
