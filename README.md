# cidr-checkr

`cidr-checkr` is a lightweight HTTP API for analyzing CIDR ranges, detecting overlaps, and gaining quick insights into IP address space. It's built for network engineers, security teams, and DevOps professionals who want to improve efficiency over manual CIDR calculations and IP lookups.

By automating IP math and conflict detection, `cidr-checkr` helps validate subnets, prevent misconfigurations, and manage complex network topologies with confidence.

Delivered as a headless API server, it integrates seamlessly into CI/CD pipelines, infrastructure-as-code workflows, or any custom automation system.

## Why?
For more background on the pain points this solution aims to solve, you can check out [this post](https://www.shumayl.site/post/cidr-checkr).

## Features

- **CIDR Analysis**: Provides detailed information about CIDR ranges, including the first IP, last IP, and total number of hosts.
- **Overlap Detection**: Identifies overlapping CIDRs and calculates the overlapping range and number of overlapping hosts.
- **REST API**: Exposes functionality via a REST API for easy integration into other systems or automation workflows.

## Use Cases

- **Cloud Infrastructure**: Manage CIDR ranges in cloud environments (e.g., AWS VPCs, Azure VNets) to prevent conflicts.
- **Network Design**: Validate IP address allocation plans and avoid overlapping subnets.
- **Security Audits**: Detect overlapping CIDRs in firewall rules or VPN configurations.
- **DevOps Automation**: Integrate into CI/CD pipelines to validate network configurations before deployment.

## Installation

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
| `-max-overlaps` | | `100000` | Most overlaps one response may report; more returns `422` |

Invalid configuration, or a port already in use, stops the server at startup with a clear error and exit status 1.

## API Endpoints

| Endpoint | Purpose |
|---|---|
| `POST /api/v1/analyze` | Analyze CIDRs; errors use the JSON format below |
| `POST /api/analyze-cidrs` | Legacy route: same analysis, plain-text errors. Kept for existing clients; it also rejects duplicates (`400`) and too many overlaps (`422`) |
| `GET /healthz` | Returns `{"status":"ok"}` while the server is up |

_Analyze CIDRs_
Endpoint: `/api/v1/analyze` (or the legacy `/api/analyze-cidrs`)
Method: `POST`
Description: Analyzes a list of CIDRs and returns details about each CIDR and any overlaps.

Request Body:
```json
{
  "cidrs": ["192.168.1.0/24", "10.0.0.0/8"]
}
```

Response:
```json
{
  "cidr_details": [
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
  "overlaps": [
    {
      "cidr1": "192.168.1.0/24",
      "cidr2": "192.168.1.0/25",
      "overlap_range": "192.168.1.0 - 192.168.1.127",
      "overlap_hosts": 128
    }
  ],
  "has_collision": true
}
```

Notes:
- IPv4 and IPv6 are both supported. Address counts are exact JSON integers, which can exceed 64 bits for IPv6.
- `total_hosts` is the number of usable hosts: for IPv4 it excludes the network and broadcast addresses, except for `/31` and `/32` (RFC 3021). For IPv6 every address is counted. `total_addresses` is the full size of the block.
- `overlap_hosts` counts every address in the overlapping range, so compare it with `total_addresses`.
- `cidr1`/`cidr2` echo your input exactly. CIDRs with host bits set (e.g. `10.0.0.5/8`) are treated as their network (`10.0.0.0/8`) and reported in `warnings`.
- IPv4 and IPv6 ranges never overlap each other.
- Duplicate CIDRs are rejected with `400`. A duplicate is the same block after host bits are cleared, so `10.0.0.5/8` duplicates `10.0.0.0/8`.
- Invalid input (unparseable CIDR, duplicates, fewer than 2 or more than `-max-cidrs` CIDRs) returns `400`. Bodies over `-max-body-bytes` return `413`. Input whose overlaps exceed `-max-overlaps` returns `422`.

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
`code` is one of `invalid_json`, `body_too_large`, `too_few_cidrs`, `too_many_cidrs`, `invalid_cidr`, `duplicate_cidr`, `too_many_overlaps`, `method_not_allowed` or `internal_error`. `input` is present only for `invalid_cidr` and `duplicate_cidr`.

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
```

See the package documentation (`go doc github.com/mshumayl/cidr-checkr/cidr`) for details.

## Development

`make check` runs everything CI runs: a ban on `//nolint` suppressions, a `go.mod` tidiness check, [golangci-lint](https://golangci-lint.run) (`make tools` installs the pinned version), race-enabled tests and `govulncheck`. The rules and the reasoning behind them are in [`.golangci.yml`](.golangci.yml) and issue #5.

Other targets: `make fmt`, `make fuzz` (fuzzes the overlap algorithm against a brute-force version), `make bench`.

### HTTP snapshot tests
`test/snapshot` builds and runs the real server and compares every response with a golden file in `test/snapshot/testdata/<suite>/`. To add a case, add a `<name>.request.json` and generate its golden with:
```bash
UPDATE_SNAPSHOTS=1 go test ./test/snapshot
```
On pull requests, CI also runs the `legacy` suite against a build of the base branch, which proves the legacy route did not change. A PR that changes legacy behaviour on purpose needs the `api-change` label.

## Project Structure
```
cidr-checkr/
├── cidr/            # Importable library: Block, Parse, Overlaps (no HTTP, JSON or logging)
├── internal/
│   └── api/         # HTTP server: routes, wire formats, error mapping, middleware
├── cmd/
│   └── api/         # Server entry point: config, startup, graceful shutdown
├── test/
│   └── snapshot/    # Black-box HTTP snapshot tests and golden files
├── .golangci.yml    # Lint rules
└── Makefile         # make check runs every CI check
```

## Contributing
Contributions are welcome! If you have ideas for new features or improvements, feel free to open an issue or submit a pull request.