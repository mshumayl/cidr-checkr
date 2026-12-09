# `make check` runs every check CI runs. Install the pinned tools with `make tools`.

GOLANGCI_LINT_VERSION := v2.15.0
GOVULNCHECK_VERSION   := v1.10.0
FUZZTIME              ?= 30s

.PHONY: check lint fmt test tidy-check vuln no-suppressions fuzz bench tools hooks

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

# Installs a git pre-push hook that runs `make check` on the working tree, so a
# failing change can't be pushed. It won't overwrite a pre-push hook it didn't
# write. With a custom hooks directory configured, git runs this hook only if
# that directory's pre-push hands off to the repo's own hook, so it warns.
PRE_PUSH_MARKER := installed by make hooks
hooks:
	@dir="$$(git rev-parse --git-common-dir)/hooks"; hook="$$dir/pre-push"; \
	if [ -e "$$hook" ] && ! grep -q '$(PRE_PUSH_MARKER)' "$$hook"; then \
		echo "error: $$hook exists and wasn't written by make hooks; merge it by hand"; exit 1; \
	fi; \
	custom="$$(git config core.hooksPath)"; \
	if [ -n "$$custom" ]; then \
		echo "warning: git uses the hooks in $$custom; this hook runs only if $$custom/pre-push hands off to $$hook"; \
	fi; \
	mkdir -p "$$dir" && \
	printf '#!/bin/sh\n# $(PRE_PUSH_MARKER): run every CI check before pushing.\nexec make check\n' > "$$hook" && \
	chmod +x "$$hook" && echo "installed $$hook"
