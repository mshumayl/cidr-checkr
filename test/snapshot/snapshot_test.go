// Package snapshot_test pins the HTTP behaviour of the API server.
//
// It builds ./cmd/api from SNAPSHOT_SRC (default: this repository), starts it,
// sends every request in testdata/<suite>/*.request.json and compares the
// response with the matching .golden file. The tests only speak HTTP and import
// nothing from the module, so CI can run the same snapshots against a build of
// the base branch to prove a refactor did not change behaviour.
//
// Environment:
//
//	SNAPSHOT_SRC      source tree to build (default ../..)
//	SNAPSHOT_SUITES   comma-separated suites to run (default: all)
//	UPDATE_SNAPSHOTS  set to 1 to rewrite .golden files from actual responses
package snapshot_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

type request struct {
	Method      string       `json:"method"`
	Path        string       `json:"path"`
	Body        string       `json:"body"`
	RepeatCIDR  *repeatCIDR  `json:"repeat_cidr,omitempty"`
	NestedChain *nestedChain `json:"nested_chain,omitempty"`
}

// repeatCIDR generates {"cidrs":[cidr, cidr, ...]} for large-input cases.
type repeatCIDR struct {
	CIDR  string `json:"cidr"`
	Count int    `json:"count"`
}

// nestedChain generates the distinct CIDRs ::/0 through ::/(depth-1), then
// leaves distinct /128s inside all of them, for overlap-heavy cases. It makes
// depth(depth-1)/2 + leaves*depth overlaps.
type nestedChain struct {
	Depth  int `json:"depth"`
	Leaves int `json:"leaves"`
}

// cidrs returns the generated CIDRs. It rejects parameters for which the
// overlap formula above wouldn't hold: the innermost block, ::/(depth-1),
// must hold every leaf, and a /128 chain block would duplicate leaf ::.
func (c nestedChain) cidrs() ([]string, error) {
	if c.Depth < 0 || c.Depth > 128 || c.Leaves < 0 || c.Leaves > 1<<16 {
		// Leaves are written as ::<hex>/128, which has room for 16 bits.
		return nil, fmt.Errorf("nested_chain: need 0 <= depth <= 128 and 0 <= leaves <= 65536, got %+v", c)
	}
	if c.Depth > 0 && 129-c.Depth < 63 && uint64(c.Leaves) > uint64(1)<<(129-c.Depth) {
		return nil, fmt.Errorf("nested_chain: ::/%d holds only %d leaves, got %d", c.Depth-1, uint64(1)<<(129-c.Depth), c.Leaves)
	}
	cidrs := make([]string, 0, c.Depth+c.Leaves)
	for bits := range c.Depth {
		cidrs = append(cidrs, fmt.Sprintf("::/%d", bits))
	}
	for i := range c.Leaves {
		cidrs = append(cidrs, fmt.Sprintf("::%x/128", i))
	}
	return cidrs, nil
}

func (r request) body() (string, error) {
	var (
		cidrs []string
		err   error
	)
	switch {
	case r.RepeatCIDR == nil && r.NestedChain == nil:
		return r.Body, nil
	case r.Body != "" || (r.RepeatCIDR != nil && r.NestedChain != nil):
		return "", errors.New("set only one of body, repeat_cidr and nested_chain")
	case r.RepeatCIDR != nil:
		cidrs = slices.Repeat([]string{r.RepeatCIDR.CIDR}, r.RepeatCIDR.Count)
	default:
		if cidrs, err = r.NestedChain.cidrs(); err != nil {
			return "", err
		}
	}
	b, err := json.Marshal(map[string][]string{"cidrs": cidrs})
	if err != nil {
		return "", fmt.Errorf("generate body: %w", err)
	}
	return string(b), nil
}

func TestSnapshots(t *testing.T) {
	t.Parallel()

	suites, err := selectedSuites()
	if err != nil {
		t.Fatal(err)
	}
	baseURL := startServer(t)
	update := os.Getenv("UPDATE_SNAPSHOTS") == "1"

	for _, suite := range suites {
		files, err := filepath.Glob(filepath.Join("testdata", suite, "*.request.json"))
		if err != nil {
			t.Fatal(err)
		}
		if len(files) == 0 {
			t.Fatalf("suite %q has no cases", suite)
		}
		for _, file := range files {
			name := suite + "/" + strings.TrimSuffix(filepath.Base(file), ".request.json")
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				runCase(t, baseURL, file, update)
			})
		}
	}
}

func runCase(t *testing.T, baseURL, file string, update bool) {
	t.Helper()

	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var req request
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		t.Fatalf("parse %s: %v", file, err)
	}
	body, err := req.body()
	if err != nil {
		t.Fatalf("%s: %v", file, err)
	}

	got := do(t, baseURL, req.Method, req.Path, body)

	golden := strings.TrimSuffix(file, ".request.json") + ".golden"
	if update {
		if err := os.WriteFile(golden, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("read golden (run with UPDATE_SNAPSHOTS=1 to create it): %v", err)
	}
	if diff := cmp.Diff(string(want), got); diff != "" {
		t.Errorf("response mismatch for %s (-golden +actual):\n%s", file, diff)
	}
}

// do sends the request and renders the response in golden-file form: status,
// recorded headers, blank line, body. JSON bodies are indented so goldens are
// readable; indentation keeps field order and number literals exactly.
func do(t *testing.T, baseURL, method, path, body string) string {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), method, baseURL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			t.Error(err)
		}
	}()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "HTTP %d\n", resp.StatusCode)
	// Every header except Date, which varies. Content-Length is kept because
	// a HEAD response has no body to pin it.
	for _, h := range slices.Sorted(maps.Keys(resp.Header)) {
		if h == "Date" {
			continue
		}
		for _, v := range resp.Header[h] {
			fmt.Fprintf(&b, "%s: %s\n", h, v)
		}
	}
	b.WriteString("\n")
	b.WriteString(goldenBody(resp.Header.Get("Content-Type"), respBody))
	return b.String()
}

// indentedMarker precedes a body that goldenBody has indented.
const indentedMarker = "# body is compact JSON plus a newline, shown indented\n"

// goldenBody indents a JSON body for readable golden files, but only when the
// body is exactly its compact form plus a newline, and then marks it. The
// compact form can be rebuilt from the indented one, and the marker separates
// indented bodies from raw ones, so the golden pins every byte.
func goldenBody(contentType string, body []byte) string {
	if !strings.HasPrefix(contentType, "application/json") {
		return string(body)
	}
	var compact, indented bytes.Buffer
	if json.Compact(&compact, body) != nil || compact.String()+"\n" != string(body) {
		return string(body)
	}
	if err := json.Indent(&indented, compact.Bytes(), "", "  "); err != nil {
		return string(body)
	}
	return indentedMarker + indented.String() + "\n"
}

func selectedSuites() ([]string, error) {
	if s := os.Getenv("SNAPSHOT_SUITES"); s != "" {
		return strings.Split(s, ","), nil
	}
	entries, err := os.ReadDir("testdata")
	if err != nil {
		return nil, fmt.Errorf("list suites: %w", err)
	}
	var suites []string
	for _, e := range entries {
		if e.IsDir() {
			suites = append(suites, e.Name())
		}
	}
	return suites, nil
}

// startServer builds ./cmd/api from SNAPSHOT_SRC, runs it on a free port and
// returns its base URL. The process is killed when the test ends.
func startServer(t *testing.T) string {
	t.Helper()

	src := os.Getenv("SNAPSHOT_SRC")
	if src == "" {
		src = filepath.Join("..", "..")
	}
	src, err := filepath.Abs(src)
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "api")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", bin, "./cmd/api")
	build.Dir = src
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build server from %s: %v\n%s", src, err, out)
	}

	port := freePort(t)
	srv := exec.CommandContext(t.Context(), bin)
	srv.Env = append(os.Environ(), "PORT="+strconv.Itoa(port))
	var logs bytes.Buffer
	srv.Stdout, srv.Stderr = &logs, &logs
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = srv.Process.Kill()
		_ = srv.Wait()
		if t.Failed() {
			t.Logf("server logs:\n%s", logs.String())
		}
	})

	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	deadline := time.Now().Add(10 * time.Second)
	for {
		conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", addr)
		if err == nil {
			_ = conn.Close()
			return "http://" + addr
		}
		if time.Now().After(deadline) {
			t.Fatalf("server did not start listening on %s: %v", addr, err) // logs are printed by the cleanup
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := l.Close(); err != nil {
			t.Error(err)
		}
	}()
	addr, ok := l.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("unexpected listener address type %T", l.Addr())
	}
	return addr.Port
}
