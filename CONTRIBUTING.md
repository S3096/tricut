<p align="right">
  <strong>English</strong> · <a href="CONTRIBUTING_CN.md">简体中文</a> · <a href="README.md">← Back to README</a>
</p>

# Contributing to Tricut

Whether you're a security researcher, a prompt-injection hacker, an AI tooling builder, or a Go engineer—**welcome aboard!** You don't even have to write a single line of Go to land a high-impact Pull Request.

---

## 3 High-Impact Ways to Contribute

### 1. Ship a New Bilingual YAML Rule (5 Minutes, Zero Go!)
Spotted a new MCP CVE, a risky WorkBuddy / DeepSeek Harness / Cursor pattern, or a clever RAG injection trick?

1. Scaffold a rule in 1 second:
   ```bash
   ./bin/tricut rules new TRICUT-MCP-011 --category mcp --severity high --owasp ASI04
   ```
2. Fill in the bilingual English + Chinese metadata and RE2 / JSONPath / YAMLPath match clauses (see [docs/RULE_DSL.md](docs/RULE_DSL.md)).
3. Add a minimal **vulnerable** sample under `benchmarks/vulnerable-fixtures/` and a safe **benign** counter-example under `benchmarks/benign-fixtures/` to prove 0% false positives.
4. Run our local gate—the exact same check our `.github/workflows/rule-pr-check.yml` bot runs automatically on every rule PR:
   ```bash
   ./bin/tricut rules validate --strict ./rules
   go test -race -v ./benchmarks ./internal/analyzer/ruleengine
   ```

### 2. Add or Expand an AI Agent Ecosystem Adapter (`internal/adapter/`)
Want Tricut to support a newly launched AI IDE, coding CLI, or enterprise agent framework?
- Implement the 2-method `adapter.Adapter` interface (`Name() string` and `Discover(ctx Context) ([]model.Asset, error)`).
- Register it in `internal/discovery/discovery.go` and add unit tests covering both `--repo` and `--host` discovery.
- Keep it strictly **zero-execution** (never spawn scanned binaries/scripts) and **JSONC/YAML-safe**.

### 3. Add a Rollback-Safe Autofixer (`internal/remediate/`) or Sandbox Target (`internal/sandbox/`)
Every autofixer must:
- Be **idempotent** and preserve user formatting cleanly.
- Support dry-run Unified Diff previews and bilingual `Description` / `DescriptionZH`.
- Pass an end-to-end `fix -> verify -> restore` test guaranteeing byte-exact rollback.

### 4. Improve the Web Console, WASM Playground, or Security Radar
All web UIs are zero-CDN and self-contained. When editing UI assets, rebuild and verify locally before opening a PR:

- **Main Console & Live Demo** (`internal/report/assets/src/*`):
  ```bash
  make build-ui && make build && make demo
  node scripts/build_dashboard.mjs --check
  node scripts/visual_qa.mjs
  ```
- **Browser Go WASM Engine** (`cmd/tricut-wasm/` & `docs/playground/index.html`):
  ```bash
  make build-wasm
  ```
- **Live 50-Repo MCP Security Radar** (`scripts/radar-template.html`):
  ```bash
  node scripts/build_radar.mjs --from-markdown docs/STATE_OF_MCP_SECURITY.md --out docs/radar
  ```
---

## Pull Request Checklist

Before opening a PR, run the full local quality gate:

```bash
make all      # go vet + go test -race -cover + 48 strict YAML rules + 100/100 self-scan
```

- Fork the repository and create a focused branch (`rule/tricut-mcp-011`, `feat/adapter-xyz`, `fix/...`).
- Keep commits clear and atomic (`feat(rules): detect CVE-2026-xxxxx in MCP proxy`).
- Make sure both English (`*_EN` / `.md`) and Chinese (`*_ZH` / `_CN.md`) strings stay in sync!
