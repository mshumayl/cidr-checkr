# `make check` runs every check CI runs. Install the pinned tools with `make tools`.

GOLANGCI_LINT_VERSION := v2.15.0
GOVULNCHECK_VERSION   := v1.10.0
FUZZTIME              ?= 30s

.PHONY: check lint fmt test tidy-check vuln no-suppressions fuzz bench tools

check: no-suppressions tidy-check lint test vuln

lint:
	golangci-lint run ./...

fmt:
	golangci-lint fmt ./...

test:
	go test -race -count=1 ./...

# Fails if go.mod or go.sum are out of date (instead of silently fixing them)
# or not tracked by git.
tidy-check:
	go mod tidy -diff
	git ls-files --error-unmatch go.mod go.sum > /dev/null

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

# Lint suppressions are not allowed (see .golangci.yml).
no-suppressions:
	@if grep -rn --include='*.go' 'nolint' .; then \
		echo 'error: //nolint suppressions are not allowed; fix the code or change .golangci.yml'; exit 1; \
	fi

fuzz:
	go test -run '^$$' -fuzz FuzzOverlaps -fuzztime $(FUZZTIME) ./cidr

bench:
	go test -run '^$$' -bench . -benchmem ./cidr

tools:
	go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
