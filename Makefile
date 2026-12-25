BINARY := tricut
PKG := ./cmd/tricut
VERSION ?= 1.1.0
COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo "dev")
BUILD_DATE := $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
LDFLAGS := -s -w -X github.com/S3096/tricut/internal/version.Version=$(VERSION) \
	-X github.com/S3096/tricut/internal/version.Commit=$(COMMIT) \
	-X github.com/S3096/tricut/internal/version.BuildDate=$(BUILD_DATE)

.PHONY: all build install uninstall build-ui build-wasm test test-race bench vet rules-validate self-scan benchmark-demo demo visual-qa clean

all: vet test-race build rules-validate self-scan

build-ui:
	node scripts/build_dashboard.mjs

build-wasm:
	@mkdir -p docs/playground
	GOOS=js GOARCH=wasm go build -trimpath -ldflags "$(LDFLAGS)" -o docs/playground/tricut.wasm ./cmd/tricut-wasm
	@cp "$$(go env GOROOT)/lib/wasm/wasm_exec.js" docs/playground/wasm_exec.js
	@ls -lh docs/playground/tricut.wasm docs/playground/wasm_exec.js

build:
	@mkdir -p bin
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY) $(PKG)
	@echo "Built ./bin/$(BINARY) — run './bin/$(BINARY) --help' or 'make install' to use '$(BINARY)' globally."

install: build
	@DEST="$(INSTALL_DIR)"; \
	if [ -z "$$DEST" ]; then \
	  if [ -d /opt/homebrew/bin ] && [ -w /opt/homebrew/bin ]; then DEST=/opt/homebrew/bin; \
	  elif [ -d /usr/local/bin ] && [ -w /usr/local/bin ]; then DEST=/usr/local/bin; \
	  else DEST="$$HOME/.local/bin"; fi; \
	fi; \
	mkdir -p "$$DEST"; \
	install -m 0755 "bin/$(BINARY)" "$$DEST/$(BINARY)"; \
	echo "Installed $(BINARY) -> $$DEST/$(BINARY)"; \
	case ":$$PATH:" in \
	  *":$$DEST:"*) echo "Ready! Run '$(BINARY) --help' from any directory." ;; \
	  *) echo "NOTE: $$DEST is not in your PATH yet. Add it with:"; \
	     echo "  export PATH=\"$$DEST:\$$PATH\"" ;; \
	esac

uninstall:
	@for d in "$(INSTALL_DIR)" /opt/homebrew/bin /usr/local/bin "$$HOME/.local/bin"; do \
	  if [ -n "$$d" ] && [ -f "$$d/$(BINARY)" ]; then \
	    rm -f "$$d/$(BINARY)" && echo "Removed $$d/$(BINARY)"; \
	  fi; \
	done

test:
	go test -v ./...

test-race:
	go test -race -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -n 1

bench:
	go test -bench=. -benchmem ./internal/analyzer/ruleengine ./internal/graph ./benchmarks

vet:
	go vet ./...

rules-validate: build
	./bin/$(BINARY) rules validate --strict ./rules

self-scan: build
	./bin/$(BINARY) scan --repo . --fail-on low

benchmark-demo: build
	./bin/$(BINARY) scan --repo ./benchmarks/vulnerable-fixtures --lang en --html tricut-report.html --badge docs/security-badge.svg

demo: build
	./bin/$(BINARY) scan --repo ./benchmarks/vulnerable-fixtures --lang en --demo-mode --html docs/demo/index.html --no-color >/dev/null
	@python3 -c 'import pathlib; p=pathlib.Path("docs/demo/index.html"); p.write_text(p.read_text(encoding="utf-8").replace("$(CURDIR)", "/workspace/tricut"), encoding="utf-8")'
	@echo "Offline interactive demo generated at docs/demo/index.html (local paths sanitized)"

visual-qa: build
	node scripts/visual_qa.mjs

clean:
	rm -rf bin coverage.out tricut-report.html
