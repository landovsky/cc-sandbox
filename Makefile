# ccsbx build. Every tunable is a make variable: `make GO=/path/to/go test`.
#   make vet     go vet + the zero-modules check (no go.sum allowed)
#   make test    vet + unit tests (HOME is a tmpdir) + the fence-test cleanup guard and the e2e exit traps (stub docker)
#   make build   static binary into bin/ccsbx for this machine, plus a cross-compile check
#   make dist    linux/darwin x amd64/arm64 into dist/
#   make dist-linux   the installer's binaries (ccsbx ccsbx-root ccsbx-hostd ccsbx-signer, those whose cmd/ exists) for
#                linux/$(LINUX_ARCH) into dist/, with a SHA256SUMS that lists exactly them (install-linux.sh gate "bins")
#   make dist-policy  ccsbx-policy (the policy server, its own Go module policy/) for linux/$(LINUX_ARCH) into dist/;
#                apart from dist-linux so the root install's SHA256SUMS gate is untouched (units/policy-install.sh --bin)
#   make dist-dbops   ccsbx-dbops (the db-ops MCP server, its own Go module dbops/ with pgx) for linux/$(LINUX_ARCH) into dist/
#   make test-dbops-pg  db-ops against a throwaway postgres:16 in docker (not in `make test`: needs docker and the image)
#   make e2e     build, then e2e/run: one TAP stream in a scratch realm (e2e/run --help; skips are listed)
GO      ?= $(HOME)/.local/go/bin/go
VERSION ?= $(shell git describe --always --dirty 2>/dev/null || echo dev)
LDFLAGS  = -s -w -X main.version=$(VERSION)
TARGETS ?= linux/amd64 linux/arm64 darwin/amd64 darwin/arm64

LINUX_ARCH ?= $(shell $(GO) env GOARCH)
INSTALL_BINS = ccsbx ccsbx-root ccsbx-hostd ccsbx-signer

.PHONY: vet test build dist dist-linux dist-policy dist-dbops test-dbops-pg e2e
# policy/ and dbops/ are their own Go modules (cedar-go, pgx, pinned in their go.sum): the zero-module rule is for the
# main module only
vet:
	@test ! -e go.sum || (echo "go.sum present: ccsbx must have zero third-party modules" && exit 1)
	$(GO) vet ./...
	cd policy && $(GO) vet ./...
	cd dbops && $(GO) vet ./...

test: vet
	tests/no-conflict-markers-test.sh  # a committed merge marker fails the build
	tests/no-tracked-binaries-test.sh  # a committed ELF/Mach-O binary fails the build
	HOME=$$(mktemp -d) $(GO) test ./...
	cd policy && HOME=$$(mktemp -d) $(GO) test ./...
	cd dbops && GOMODCACHE=$$($(GO) env GOMODCACHE) HOME=$$(mktemp -d) $(GO) test ./...  # a pure-Go fake DB; postgres: make test-dbops-pg
	tests/policy-install-test.sh  # the policy server's installer/unit vs `ccsbx-policy serve --help`
	tests/policy-mcp-test.sh      # the real MCP endpoint asking the real policy server (two Go modules, one contract)
	tests/dbops-policy-test.sh    # endpoint -> policy server (--entities db-ops=Db:name) -> wrap -> ccsbx-dbops; the sample Cedar
	tests/fence-cleanup-test.sh
	tests/e2e-lib-test.sh
	tests/e2e-version-test.sh       # e2e scripts refuse binaries not built from HEAD (make build)
	tests/egress-install-test.sh  # egress-install.sh: exactly one of --keyring and --machines-dir (neither/both refused)
	tests/model-install-test.sh   # the model door installer/unit vs `ccsbx model --help` (FD2)
	tests/mcp-install-test.sh     # the MCP endpoint installer/unit vs `ccsbx mcp --help` (mcp-layer-path step 1)
	tests/hp-host-test.sh         # units/hp-host root jobs, stub docker/setpriv
	tests/nightly-selftest-test.sh # skips and fails reach the morning table; a twin skip is not green
	tests/install-linux-test.sh   # ~40 s, no root: catches unit/installer flags drifting from the binaries' --help

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/ccsbx ./cmd/ccsbx
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/ccsbx-hostd ./cmd/ccsbx-hostd
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/ccsbx-signer ./cmd/ccsbx-signer
	cd policy && CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o ../bin/ccsbx-policy ./cmd/ccsbx-policy
	cd dbops && CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o ../bin/ccsbx-dbops ./cmd/ccsbx-dbops
	@for t in $(TARGETS); do \
	  CGO_ENABLED=0 GOOS=$${t%/*} GOARCH=$${t#*/} $(GO) build -trimpath -ldflags "$(LDFLAGS)" ./... || exit 1; \
	done

dist:
	@for t in $(TARGETS); do \
	  CGO_ENABLED=0 GOOS=$${t%/*} GOARCH=$${t#*/} $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/ccsbx-$${t%/*}-$${t#*/} ./cmd/ccsbx || exit 1; \
	done

dist-linux:
	@mkdir -p dist
	@built=""; for b in $(INSTALL_BINS); do \
	  if [ -d cmd/$$b ]; then CGO_ENABLED=0 GOOS=linux GOARCH=$(LINUX_ARCH) $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/$$b ./cmd/$$b || exit 1; built="$$built $$b"; \
	  else echo "dist-linux: cmd/$$b does not exist yet, so the installer's binaries gate will refuse (a file of that name left in dist/ is NOT listed)"; fi; \
	done; cd dist && sha256sum $$built > SHA256SUMS && cat SHA256SUMS
	@echo "dist-linux: SHA256SUMS lists only what this run built. It sits next to the binaries, so it guards against accidents, not against a writer of dist/: compare it with a build you trust (CI, a second machine) before 'install --yes'."

dist-policy:
	@mkdir -p dist
	cd policy && CGO_ENABLED=0 GOOS=linux GOARCH=$(LINUX_ARCH) $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o ../dist/ccsbx-policy ./cmd/ccsbx-policy
	cd dist && sha256sum ccsbx-policy

dist-dbops:
	@mkdir -p dist
	cd dbops && CGO_ENABLED=0 GOOS=linux GOARCH=$(LINUX_ARCH) $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o ../dist/ccsbx-dbops ./cmd/ccsbx-dbops
	cd dist && sha256sum ccsbx-dbops

test-dbops-pg:
	GO=$(GO) tests/dbops-pg-test.sh

e2e: build
	CCSBX_BIN=$(CURDIR)/bin/ccsbx e2e/run
