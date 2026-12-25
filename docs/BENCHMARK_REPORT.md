<p align="right">
  <strong>English</strong> · <a href="BENCHMARK_REPORT_CN.md">简体中文</a> · <a href="../README.md">← Back to README</a>
</p>

# Tricut Quantitative Security & Performance Benchmark Report (`v1.0.0`)

> **No cherry-picked numbers, no cloud black boxes.** Every metric below is 100% reproducible on your own laptop in seconds with `make all && make bench`.

---

## Executive Takeaways

- **Zero Alert Fatigue**: **0.0% False Positive Rate (100/100 Grade A)** across hardened real-world configs (including Claude Code, Cursor, DeepSeek Harness `!!js process.env.*`, WorkBuddy, OpenClaw, Docker Compose, GitHub Actions, FastMCP) AND a **1,000-file synthetic monorepo**.
- **20:1 Remediation Compression**: On a heavily compromised multi-ecosystem workspace (`42` assets, `73` findings, `40` cross-tool Lethal Trifecta chains, `17` trust-boundary crossings), Tricut's Min-Cut solver pinpoints **just 2 minimal edits** that sever **all 40 attack chains**.
- **Pre-Commit Hook Speed**: Scanning **1,000 files takes 37.6 ms**—faster than a single blink—with all **72 strict YAML rules** and **44 deep analyzers** active and **0.0% FPR** (and `--staged` / `--since <ref>` scans only changed files in single-digit milliseconds).

---

## 1. Detection Accuracy & Zero False-Positive Gate

Measured on `benchmarks/vulnerable-fixtures` (12 ecosystems incl. DeepSeek Harness & WorkBuddy), `benchmarks/benign-fixtures` (hardened configs), and Tricut's own repository dogfooding scan:

| Benchmark Target | Score | Grade | Discovered Assets | Findings (C / H) | Trifecta Chains | Min-Cut Actions | Compression Ratio |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `benchmarks/vulnerable-fixtures` | **1 / 100** | **F** | 42 | 73 (33C / 35H) | 40 | **2** | **20.0 : 1** (2 edits sever 40 chains) |
| `benchmarks/benign-fixtures` | **100 / 100** | **A** | 47 | 0 (0C / 0H) | 0 | 0 | Clean (0.0% FPR) |
| `tricut` (Self-Scan) | **100 / 100** | **A** | 48 | 0 (0C / 0H) | 0 | 0 | Clean (0.0% FPR) |

- **100% Detector Recall**: All **69 embedded declarative bilingual YAML rules** (+ 3 domain packs = **72 total**, hot-updatable via Ed25519-verified `tricut rules update`) + **44 deep analyzers** (**116 total detectors**, incl. Active Canary Tripwire, Zero-Secret Credential Broker, Intent Alignment Guard, Trail of Bits TOFU/ANSI/Arg-Inject/Response shields, 2026 CVEs `CVE-2026-156671`/`22813`/`25130`/`35603`/`48989`, `cc-switch` & `hermes-agent`, Cross-Asset Tool Squatting & Homoglyphs, Persistent Memory Guard, Trojanized IDE Extensions, MCP Streamable HTTP/OAuth 2.1, RAG & Vector DBs, K8s Agent Pods, AgentGuard, DevContainer, 5-Language Drift, Browser MCP, Git Archaeology) spanning **OWASP ASI01–ASI10** & **MITRE ATLAS™**.
- **64/64 (100.0%) Full-Stack Red-Team Defense Rate**: `tricut redteam` verifies 64 in-memory attacks + verified SHA-256 hash-chain audit ledger in `<1 ms`, backed by **28 native Go fuzzers (0 crashes)**, concurrent `proxy`/`hub` race-stress suites, and **86.3% statement coverage** across **52 Go packages**.
- **Bilingual Completeness Gate**: Automated tests verify that *every* emitted finding includes both English and Chinese titles and remediation guidance.

---

## 2. Speed & Memory Benchmarks (`darwin/arm64`, Apple M5)

Measured via `go test -bench=. -benchmem ./internal/analyzer/ruleengine ./internal/graph ./benchmarks`:

| Pipeline Stage | Mean Latency | Memory / Op | Allocations / Op | What It Means in Practice |
| :--- | ---: | ---: | ---: | :--- |
| **72-Rule YAML Engine (`BenchmarkRuleEngineEvaluate`)** | **69.5 µs** | 12.4 KB | 153 | >14,300 assets/sec per core |
| **5-Tier Graph + Centrality + Counterfactuals + Min-Cut (`BenchmarkGraphAndMinCut`)** | **11.5 µs** | 21.0 KB | 228 | Instant real-time What-If simulation in UI |
| **Full Multi-Ecosystem Audit (`BenchmarkFullScanVulnerableFixtures`)** | **15.4 ms** | 14.27 MB | 109,625 | Instant local & IDE feedback |
| **1,000-File Monorepo (`BenchmarkLargeMonorepo1000Files`)** | **37.6 ms** | 13.45 MB | 117,204 | Effortless pre-commit & CI gating (0% FPR) |

---

## 3. Reliability, Fuzzing & Engineering Quality Gates

- **Race-Checked Statement Coverage**: **86.3%** across all **52 Go packages** with **28 native Go fuzzers (0 crashes)**, concurrent goroutine race-stress tests on `proxy` and `hub`, and **32+ automated 6-Theme + Go WASM Playground Headless Chrome CDP visual QA checks (`make visual-qa`)**.
- **In-Memory Adversarial Red-Team Arena (`tricut redteam`)**: **64 / 64 (100.0%)** full-stack, Canary/Broker/Intent, Ed25519 Receipt & 2026 CVE attacks neutralized in **<1 ms** with verified **SHA-256 hash chain**.
- **Native Go Fuzzing (1,270,968+ executions, 0 crashes / 0 panics)**:
  - `FuzzStripJSONC` (`322,894` execs): Zero expansion & zero panic invariant on malformed JSONC.
  - `FuzzUnicodeAnalyzeAndStrip` (`207,253` execs): Strict idempotence on arbitrary Unicode Tag / BiDi byte streams.
  - `FuzzDecodeSuspiciousPayloads` (`236,240` execs): Bounded, DoS-safe Base64/Hex decoding.
  - `FuzzProxyInspect` (`504,581` execs): Zero-crash runtime JSON-RPC firewall parsing on untrusted traffic.

---

## 4. Capability Comparison

| Capability | Traditional SAST / Secret Scanners | MCP-Only Point Tools | **Tricut (`v1.0.0`)** |
| :--- | :---: | :---: | :---: |
| 12 AI Ecosystems (incl. DeepSeek Harness, WorkBuddy/CodeBuddy, Qwen, Kimi, Qoder) | Partial | MCP only | **Full-Stack Native** |
| Cross-Tool 5-Tier Capability Attack Graph (`Lethal Trifecta`) | No | No | **Exact Graph + Storyboard + Auto-Zoom** |
| Optimal Minimum-Cut Hardening Solver (Branch-and-Bound / Chvátal) | No | No | **Exact + Interactive What-If** |
| Multi-Hop Taint + Scope-Aware MCP Drift + Typosquatting + Opt-In LLM Judge | No | Rare | **Built-in (`TAINT/DRIFT/SUPPLY/LLM`)** |
| Zero-Trust Runtime MCP Firewall (`stdio` + `HTTP/SSE`) + **HITL Web Approvals** | No | Rare | **Unified (`tricut proxy --policy approve`)** |
| Least-Privilege OS/Container Sandbox Generator (`Seatbelt`/`bwrap`/`Docker`) | No | No | **Built-in (`tricut sandbox`)** |
| Self-Hosting MCP Server (`tricut mcp-server`) | No | No | **Built-in (4 Read-Only Tools)** |
| Unified-Diff Selective Rollback-Safe Autofix (14 Fixers) | No | No | **Built-in + Byte-Exact Snapshots** |
| Standards Exports (SARIF 2.1.0 + CycloneDX 1.6 AI-BOM + Mermaid/DOT/SVG/PNG/Badge) | SARIF only | JSON only | **All 8 Formats** |
| Zero-Dependency Bilingual (`中文 | EN`) Google M3 Console + Rules Explorer + Offline Demo | No | No | **Built-in (Single Go Binary)** |

---

## 5. Reproduce Everything Locally

```bash
make all      # go vet + go test -race -cover + 72 strict YAML rules + self-scan (100/100 A)
make bench    # micro-benchmarks + 1,000-file monorepo benchmark
make demo     # regenerate zero-install offline interactive demo at docs/demo/index.html
./bin/tricut batch ./benchmarks/vulnerable-fixtures ./benchmarks/benign-fixtures . --html batch-leaderboard.html
```
