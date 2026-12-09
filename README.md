# cidr-checkr

cidr-checkr is a tool for quickly analyzing CIDR ranges, detecting overlaps, and providing detailed insights into IP address allocations. It is designed for network engineers, security teams, and DevOps professionals to validate and manage IP address configurations effectively.

It comes as a command-line tool for scripts and CI, an HTTP API server, and a Go library.

## Why?
For more background on the pain points this solution aims to solve, you can check out [this post](https://www.shumayl.site/post/cidr-checkr).

## Features

- **CIDR Analysis**: Provides detailed information about CIDR ranges, including the first IP, last IP, and total number of hosts.
- **Overlap Detection**: Identifies overlapping CIDRs and calculates the overlapping range and number of overlapping hosts.
- **Command line**: `cidr-checkr check` exits non-zero on any overlap, so it can gate CI.
- **REST API**: Exposes functionality via a REST API for easy integration into other systems or automation workflows.

## Use Cases

- **Cloud Infrastructure**: Manage CIDR ranges in cloud environments (e.g., AWS VPCs, Azure VNets) to prevent conflicts.
- **Network Design**: Validate IP address allocation plans and avoid overlapping subnets.
- **Security Audits**: Detect overlapping CIDRs in firewall rules or VPN configurations.
- **DevOps Automation**: Integrate into CI/CD pipelines to validate network configurations before deployment.

## Command line

```bash
go install github.com/mshumayl/cidr-checkr/cmd/cidr-checkr@latest
```

Check CIDRs given as arguments, in a file, or on stdin (one per line; blank lines and `#` comments are ignored):
```console
$ cidr-checkr check 10.1.2.0/24 192.168.0.0/16 10.0.0.0/8 10.1.0.0/16
10.1.2.0/24 (argument 1) is inside 10.1.0.0/16 (argument 4)
10.1.0.0/16 (argument 4) is inside 10.0.0.0/8 (argument 3)
3 overlapping pairs among 4 CIDRs
$ echo $?
1
$ cidr-checkr check -f subnets.txt
$ terraform output -json subnet_cidrs | jq -r '.[]' | cidr-checkr check
```

- Each CIDR that lies inside another is printed with the smallest one containing it. Following those links gives every overlapping pair, and the last line gives their exact count.
- Identical entries are reported as `is the same block as`, so a repeated line is caught too.
- Exit status: `0` if nothing overlaps, `1` if anything does, `2` for invalid input. Every invalid line is reported, not just the first.

## API server

1. Clone the repository:
```bash
git clone https://github.com/mshumayl/cidr-checkr.git
cd cidr-checkr
```

2. Build the project:
```bash
go build ./...
```

3. Run the server:
```bash
go run ./cmd/api
```

The server starts on http://localhost:8080. Configuration (flags take precedence over the environment):

| Flag | Environment | Default | Meaning |
|---|---|---|---|
| `-port` | `PORT` | `8080` | Port to listen on (`0` picks a free port) |
| `-max-body-bytes` | | `1048576` | Largest accepted request body |
| `-max-cidrs` | | `10000` | Most CIDRs accepted in one request (at least 2) |
| `-max-legacy-overlaps` | | `10000` | Most overlapping pairs the legacy route lists; more returns `422` |

Invalid configuration, or a port already in use, stops the server at startup with a clear error and exit status 1.

## API Endpoints

| Endpoint | Purpose |
|---|---|
| `POST /api/v1/analyze` | Analyze CIDRs. Overlaps are reported as a containment forest (each CIDR points to its smallest container), so the response stays linear in the input however many CIDRs overlap. Errors use the JSON format below |
| `POST /api/analyze-cidrs` | Legacy route: lists every overlapping pair, with plain-text errors. Kept for existing clients; it rejects duplicates (`400`) and more than `-max-legacy-overlaps` pairs (`422`) |
| `GET /healthz` | Returns `{"status":"ok"}` while the server is up |

### `POST /api/v1/analyze`

Request body:
```json
{
  "cidrs": ["10.1.0.0/16", "192.168.1.0/24", "10.0.0.0/8"]
}
```

Response:
```json
{
  "cidr_details": [
    {
      "cidr": "10.1.0.0/16",
      "first_ip": "10.1.0.0",
      "last_ip": "10.1.255.255",
      "total_hosts": 65534,
      "total_addresses": 65536,
      "parent": 2
    },
    {
      "cidr": "192.168.1.0/24",
      "first_ip": "192.168.1.0",
      "last_ip": "192.168.1.255",
      "total_hosts": 254,
      "total_addresses": 256
    },
    {
      "cidr": "10.0.0.0/8",
      "first_ip": "10.0.0.0",
      "last_ip": "10.255.255.255",
      "total_hosts": 16777214,
      "total_addresses": 16777216
    }
  ],
  "overlap_count": 1,
  "has_collision": true
}
```

How overlaps are reported:
- CIDR blocks are either nested or disjoint, and duplicates are rejected, so two CIDRs overlap exactly when one contains the other.
- `parent` is the index of the smallest other CIDR containing this one. It is absent when none does.
- Following `parent` links from a CIDR gives every CIDR that contains it. The overlapping pairs are exactly each CIDR paired with each CIDR on that chain. The shared range of a pair is the inner CIDR's `first_ip`–`last_ip`.
- `overlap_count` is the exact number of overlapping pairs.
- Listing the pairs directly could take millions of entries for 10,000 nested CIDRs. This form says the same thing in one entry per CIDR.

### `POST /api/analyze-cidrs` (legacy)

This route takes the same request. It returns `cidr_details` without `parent`, and an `overlaps` list in place of `overlap_count`:
```json
"overlaps": [
  {
    "cidr1": "10.0.0.0/8",
    "cidr2": "10.1.0.0/16",
    "overlap_range": "10.1.0.0 - 10.1.255.255",
    "overlap_hosts": 65536
  }
]
```
- `cidr1` contains `cidr2`.
- `overlap_hosts` counts every address in the overlapping range, so compare it with `total_addresses`.
- The pairs are counted exactly before any is built. Above `-max-legacy-overlaps` the route returns `422` without doing the work.

### Notes for both routes
- IPv4 and IPv6 are both supported. Address counts are exact JSON integers, which can exceed 64 bits for IPv6.
- `total_hosts` is the number of usable hosts. For IPv4 it excludes the network and broadcast addresses, except for `/31` and `/32` (RFC 3021). For IPv6 every address is counted. `total_addresses` is the full size of the block.
- CIDRs are echoed exactly as you sent them. CIDRs with host bits set (e.g. `10.0.0.5/8`) are treated as their network (`10.0.0.0/8`) and reported in `warnings`.
- IPv4 and IPv6 ranges never overlap each other.
- Duplicate CIDRs are rejected with `400`. A duplicate is the same block after host bits are cleared, so `10.0.0.5/8` duplicates `10.0.0.0/8`.
- Other invalid input also returns `400`: an unparseable CIDR, fewer than 2 CIDRs, or more than `-max-cidrs`. Bodies over `-max-body-bytes` return `413`.

Errors from `/api/v1/analyze` are JSON:
```json
{
  "error": {
    "code": "invalid_cidr",
    "message": "failed to parse CIDR \"bad\": netip.ParsePrefix(\"bad\"): no '/'",
    "input": "bad"
  }
}
```
`code` is one of `invalid_json`, `body_too_large`, `too_few_cidrs`, `too_many_cidrs`, `invalid_cidr`, `duplicate_cidr`, `method_not_allowed` or `internal_error`. `input` is present only for `invalid_cidr` and `duplicate_cidr`.

## Using the Go library

The analysis is available as an importable package with no HTTP dependencies:

```go
import "github.com/mshumayl/cidr-checkr/cidr"

a, _, err := cidr.Parse("10.0.0.0/8")
// handle err (a *cidr.ParseError)
b, _, _ := cidr.Parse("10.1.0.0/16")

blocks := []cidr.Block{a, b}
for _, o := range cidr.Overlaps(blocks) {
	fmt.Printf("%v contains %v\n", blocks[o.A], blocks[o.B]) // 10.0.0.0/8 contains 10.1.0.0/16
}

// Nest describes the same overlaps in O(n log n), without listing them:
// each block's smallest container (Parent, or -1) and how many contain it (Depth).
for i, n := range cidr.Nest(blocks) {
	fmt.Println(blocks[i], n.Parent, n.Depth) // 10.0.0.0/8 -1 0, then 10.1.0.0/16 0 1
}
```

See the package documentation (`go doc github.com/mshumayl/cidr-checkr/cidr`) for details.

## Development

`make check` runs everything CI runs: a ban on `//nolint` suppressions, a `go.mod` tidiness check, [golangci-lint](https://golangci-lint.run) (`make tools` installs the pinned version), race-enabled tests and `govulncheck`. The rules and the reasoning behind them are in [`.golangci.yml`](.golangci.yml) and issue #5.

Other targets: `make fmt`, `make fuzz` (fuzzes the overlap algorithm against a brute-force version), `make bench`, and `make hooks`, which installs a git pre-push hook that runs `make check`. The hook checks the working tree, not just the commits being pushed, and `govulncheck` needs network access.

Commit subjects are `<scope>: <description>`, where the first scope is listed in [`.commit-scopes`](.commit-scopes), e.g. `cmd/cidr-checkr: read CIDRs from stdin`.

### HTTP snapshot tests
`test/snapshot` builds and runs the real server and compares every response with a golden file in `test/snapshot/testdata/<suite>/`. To add a case, add a `<name>.request.json` and generate its golden with:
```bash
UPDATE_SNAPSHOTS=1 go test ./test/snapshot
```
On pull requests, CI also runs the `legacy` suite against a build of the base branch, which proves the legacy route did not change. A PR that changes legacy behaviour on purpose needs the `api-change` label.

## Project Structure
```
cidr-checkr/
├── cidr/            # Importable library: Block, Parse, Overlaps, Nest (no HTTP, JSON or logging)
├── internal/
│   └── api/         # HTTP server: routes, wire formats, error mapping, middleware
├── cmd/
│   ├── api/         # Server entry point: config, startup, graceful shutdown
│   └── cidr-checkr/ # Command-line tool: cidr-checkr check
├── test/
│   └── snapshot/    # Black-box HTTP snapshot tests and golden files
├── .golangci.yml    # Lint rules
└── Makefile         # make check runs every CI check
```

## Contributing
Contributions are welcome! If you have ideas for new features or improvements, feel free to open an issue or submit a pull request.