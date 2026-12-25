<div align="center">

# Tricut

**Find and stop secret leaks and hijacked tool calls in Claude Code, Cursor, and MCP.**

Single zero-CGO Go binary (`v1.0.0`) · 2 direct dependencies · 0 telemetry · 0 CDN

<p>
  <a href="https://github.com/S3096/tricut/actions/workflows/ci.yml"><img src="https://github.com/S3096/tricut/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <a href="https://github.com/S3096/tricut/releases/tag/v1.0.0"><img src="https://img.shields.io/badge/release-v1.0.0-3B82F6?style=flat-square" alt="Release v1.0.0" /></a>
  <img src="https://img.shields.io/badge/Go-1.24%2B-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.24+" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-10B981?style=flat-square" alt="Apache-2.0 License" /></a>
  <a href="https://s3096.github.io/tricut/playground/"><img src="https://img.shields.io/badge/WASM-Live%20Playground-8B5CF6?style=flat-square" alt="Live WASM Playground" /></a>
</p>

<p>
  <strong>English</strong> ·
  <a href="README_CN.md">简体中文</a> ·
  <a href="https://s3096.github.io/tricut/playground/"><strong>Live WASM Playground</strong></a> ·
  <a href="https://s3096.github.io/tricut/">Interactive Demo</a> ·
  <a href="#what-is-tricut">What It Does</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#documentation">Docs</a>
</p>

<br />

<img src="docs/hero-demo.svg" alt="Tricut Terminal & Attack Graph Min-Cut Demo" width="100%" />

</div>

---

## What is Tricut?

If you use **Claude Code, Cursor, Windsurf, OpenCode, DeepSeek, WorkBuddy**, or local **MCP servers and `SKILL.md` files**, your AI assistant often holds three capabilities in the same session (the **Lethal Trifecta**):

1. **Untrusted input** — a cloned repo, GitHub issue, `SKILL.md`, RAG document, or remote MCP server.
2. **Private data** — `.env`, `~/.ssh`, `~/.aws`, internal source code, or database MCPs.
3. **Outbound egress or execution** — shell, HTTP/browser MCP, email/Slack tools, or Git hooks.

Even when every single file passes normal secret scanning with **0 vulnerabilities**, one indirect prompt injection can chain these tools together to quietly steal your credentials.

**Tricut** is an offline-first, single-binary Go security tool that protects your AI agent setup in three ways:

- **Audit before you open a repo (`tricut scan`)** — Zero-execution scan across **17+ AI ecosystems** (**118 detectors**) that maps cross-tool leak paths into a 5-tier attack graph and calculates the **1–2 smallest config edits** (`11.5 µs` exact Min-Cut) that break every chain.
- **Vet & fix safely (`tricut vet` / `tricut fix`)** — Gives a `SAFE / REVIEW / BLOCK` verdict on unknown skills or MCP servers before install, applies **22 rollback-safe patches** with diff previews, and signs Ed25519 lockfiles.
- **Defend live at runtime (`tricut proxy` / `tricut run`)** — Sits between your AI agent and MCP/LLM tools to block hijacked commands, Base64/chunked secret smuggling, and unauthorized recipients, with optional decoy canaries, zero-secret credential handles, browser approval popups, and OS sandboxes (**80/80 red-team pass**).

<p align="center">
  <img src="docs/lethal-trifecta-en.svg" alt="Lethal Trifecta 5-Tier Attack Graph & Min-Cut Severance" width="100%" />
</p>

---

## Quick Start

> [!TIP]
> **Try without installing:** Open **[s3096.github.io/tricut/playground](https://s3096.github.io/tricut/playground/)** and paste any `mcp.json` or `SKILL.md` — it runs the exact same Go engine locally in your browser via WebAssembly with zero uploads.

### Install

```bash
# 1. Prebuilt binaries (macOS / Linux / Windows, amd64 & arm64):
#    https://github.com/S3096/tricut/releases/tag/v1.0.0

# 2. Or install via Go (1.24+)
go install github.com/S3096/tricut/cmd/tricut@latest

# 3. Or build & install globally from source
git clone https://github.com/S3096/tricut.git && cd tricut && make install
```

### Run in 10 Seconds

```bash
tricut scan --host      # Read-only audit of your local AI agents & MCP configs
tricut up --demo        # Launch local web console (press F for fullscreen graph, T for themes)
tricut redteam          # Run 80 zero-risk in-memory attacks (<20 ms)
```

> [!NOTE]
> Prefer not to install globally? Run `make build` and invoke `./bin/tricut` instead (or `make uninstall` anytime).

---

## Screenshots

Defaults to English with instant **`EN / 中文`** switching, **Fullscreen Attack Graph (`F`)**, **`⌘K` Command Palette**, and **6 built-in themes (`T`)** — zero external CDNs.

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/dark-fullscreen-graph.png" alt="Fullscreen 5-Tier Attack Graph Studio" width="100%" />
      <br /><strong>Fullscreen Attack Graph (<code>F</code>)</strong><br />
      <sub>4-step storyboard playback · quick subgraphs · minimap</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/wasm-playground.png" alt="Client-Side Go WebAssembly Playground" width="100%" />
      <br /><strong>Browser Go WASM Playground</strong><br />
      <sub>Real Go engine (<code>tricut.wasm</code>) · 5 presets · 0 backend</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/dark-mincut-simulator.png" alt="Min-Cut What-If Hardening Simulator" width="100%" />
      <br /><strong>Min-Cut What-If Simulator</strong><br />
      <sub>Toggle 2 config edits to sever 40/40 cross-tool chains</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/dark-runtime-shield-hitl.png" alt="Live Runtime Shield and HITL Queue" width="100%" />
      <br /><strong>Runtime Shield &amp; HITL Approvals</strong><br />
      <sub>Live SSE interception · SHA-256 chain · 1-click Allow/Deny</sub>
    </td>
  </tr>
</table>

<details>
<summary><strong>More views &amp; themes</strong> (Risk Heatmap · Light Mode · Cyber-SOC · Swiss Warm Paper)</summary>

<br />

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/dark-risk-heatmap.png" alt="Severity by Ecosystem Risk Heatmap" width="100%" />
      <br /><strong>Severity × Ecosystem Heatmap</strong>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/light-attack-graph.png" alt="Ice Precision Light Theme" width="100%" />
      <br /><strong>Ice Precision Light Theme</strong>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/cyber-soc-theme.png" alt="Cyber-SOC Matrix Theme" width="100%" />
      <br /><strong>Cyber-SOC Matrix</strong>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/editorial-paper-theme.png" alt="Swiss Warm Paper Editorial Theme" width="100%" />
      <br /><strong>Swiss Warm Paper (Print / Executive)</strong>
    </td>
  </tr>
</table>

</details>

---

## Architecture

Tricut closes the full **Discover → Detect → Graph & Min-Cut → Harden → Defend Live → Prove** loop inside one binary.

<p align="center">
  <img src="docs/architecture-pipeline-en.svg" alt="Tricut End-to-End 5-Stage Security Architecture" width="100%" />
</p>

| Stage | What It Does | Key Output |
| :--- | :--- | :--- |
| **1. Discover** | Zero-execution scan across 17+ ecosystems (`--repo`, `--host`, `--staged`, `--since`) | Unified asset inventory + parse/symlink warnings |
| **2. Detect** | 72 bilingual YAML rules + 46 deep analyzers (**118 detectors**) | CVEs, 4-hop de-obfuscation, AST drift, Unicode/RAG/OAuth |
| **3. Graph & Min-Cut** | 5-tier capability graph + Brandes centrality + exact Min-Cut (`11.5 µs`) | 1–2 minimal edits severing all cross-tool chains |
| **4. Vet & Harden** | Pre-install `tricut vet` + 22 snapshot-backed autofixers (`fix --min-cut`) | Diff preview, byte-exact `restore`, Ed25519 lockfiles |
| **5. Defend Live** | MCP / LLM / A2A runtime proxy + canary traps + OS kernel sandboxes | Real-time blocks, HITL approvals, Ed25519 receipts |
| **6. Govern & Prove** | Single-port console, 7-framework compliance & Zero-CGO `tricut hub` | SARIF, CycloneDX 1.6 AI-BOM, In-Toto SLSA, WAL + RBAC |

---

## Runtime Shield

Static audits catch misconfigurations before you start; **Runtime Shield** (`tricut proxy` / `tricut wrap` / `tricut run`) sits at the live protocol boundary to stop indirect prompt injections and mid-session rug-pulls in milliseconds.

<p align="center">
  <img src="docs/runtime-shield-en.svg" alt="Tricut Zero-Trust Runtime Shield" width="100%" />
</p>

| Defense Layer | Rule | Protection |
| :--- | :---: | :--- |
| **Dual-Label IFC & Recipient Pinning** | `RT-022` | Blocks raw, Base64, Hex, URL, reversed, and 6-word shingle smuggling even via *allowed* tools; locks recipients & domains. |
| **Slow-Drip & DNS-Stego Guard** | `RT-023` | Reassembles chunked exfiltration and high-entropy subdomain bursts across sequential tool calls. |
| **Active Canary Honey-Tokens** | `RT-019` | Plants `0600` decoy tokens legitimate code never touches; first agent read quarantines the session at 0% FPR. |
| **Zero-Secret Credential Broker** | `RT-020` | Agents only see `tricut://secret/...` handles; real secrets inject strictly at allowlisted egress domains and scrub echoes. |
| **Intent Alignment Guard** | `RT-021` | Pins the user's task (`--intent`) and blocks hijacked write/shell/email actions during read-only tasks. |
| **Sandbox + HITL + Signed Receipts** | `run` / `LLM` | Wraps MCPs in macOS Seatbelt / Linux `bwrap` / Docker, prompts in browser for risky calls, and seals actions with Ed25519 + SHA-256 chains. |

<details>
<summary><strong>Additional runtime guards</strong> (<code>RT-009</code> Taint · <code>RT-016</code> TOFU Rug-Pull · <code>RT-015/017/018</code> ANSI/Arg-Injection · LLM/A2A SSE DLP)</summary>

- **Cross-Call Lethal Trifecta Taint (`TRICUT-RT-009`)** — Tracks untrusted read → sensitive read → outbound egress across separate calls.
- **Mid-Session TOFU Pinning (`TRICUT-RT-016`)** — Fingerprints `tools/list` on handshake and blocks silent mid-session tool mutations.
- **ANSI / GTFOBins / Response Quarantine (`TRICUT-RT-015/017/018`)** — Strips terminal escape smuggling, blocks `find -exec` / `git --upload-pack` (`CVE-2026-25130`), and isolates prompt overrides in tool outputs.
- **LLM & A2A Gateway (`tricut llm-proxy`)** — Redacts secrets/PII before cloud LLMs, scrubs EchoLeak image exfil in live SSE streams, and trips runaway loop circuit breakers.

</details>

---

## Supported Ecosystems (17+)

| Group | Ecosystems |
| :--- | :--- |
| **Global Coding Agents** | Claude Code, Cursor, Windsurf, VS Code Copilot, Cline, Trae, Kiro, Codex CLI, Gemini CLI / Antigravity |
| **2026 CLI Agents** | OpenCode, Block Goose, Aider, OpenHands, Roo Code, `cc-switch`, NousResearch `hermes-agent`, OpenClaw |
| **Chinese Native Agents** | DeepSeek Harness (`dsh` / `cordis.patch.yml`), Tencent WorkBuddy & CodeBuddy, Alibaba Qwen Code / Qoder / Lingma, Moonshot Kimi Code CLI |
| **Platforms & MCP SDKs** | Coze, FastGPT, Cherry Studio, Chatbox, Dify, n8n, LangChain, LangGraph, CrewAI, AutoGen, FastMCP, Python / TS / Go / Rust / Java MCP SDKs |
| **Cloud, CI & Protocols** | Kubernetes AI Pods, Docker / DevContainers, GitHub Actions, Git Hooks, A2A (`.well-known/agent.json`), `SKILL.md` & Agent Memory |

<details>
<summary><strong>Exact adapters &amp; discovered config artifacts</strong></summary>

| Adapter | Discovered Files &amp; Checks |
| :--- | :--- |
| `claudecode` | `~/.claude.json`, `.claude/settings(.local).json`, `.mcp.json`, `CLAUDE.md` (`CVE-2025-59536`, `CVE-2026-21852`) |
| `cursor`, `windsurf`, `ide-extras` | `.cursor/mcp.json`, `.cursorrules`, `.cursor/rules/*.mdc`, `.windsurf/mcp_config.json`, `.vscode/mcp.json`, `.cline/`, `.trae/`, `.kiro/` (`CVE-2025-54135`) |
| `nextgen-agents` | `opencode.json`, `.goosehints`, `.aider.conf.yml`, `.openhands/config.toml`, `.roomodes`, `.cc-switch/config.json`, `.hermes/config.yaml` |
| `cn-agents` | `~/.dsh/profiles/*/cordis.patch.yml` (`!!js` RCE), `~/.workbuddy/`, `~/.codebuddy/`, `~/.qwen/settings.json`, `~/.qoder/`, `~/.kimi-code/mcp.json` |
| `openclaw`, `agents`, `ai-platforms` | `openclaw.json` (`CVE-2026-25253`), `AGENTS.md`, `SKILL.md`, `*/memory/*.md`, `.well-known/agent.json`, Coze/FastGPT/Cherry Studio/AutoGen configs |
| `agentcode` | 5-language AST drift + 4-hop static de-obfuscation (`TRICUT-DEOBF-001/002`), RAG/Vector DBs, OAuth 2.1, Browser MCP |
| `k8s-agent`, `container`, `workflow`, `githooks`, `cicd` | K8s manifests, `Dockerfile*`, `docker-compose*.yml`, `.devcontainer/`, Dify/n8n DSL, `.git/hooks/*`, `.github/workflows/*.yml` |

</details>

---

## Common Workflows

### 1. Audit a Repo or PR Diff (Zero Execution)

```bash
# Full repository audit with standalone HTML report & badge
tricut scan --repo . --html tricut-report.html --badge security-badge.svg

# Pre-commit / PR diff-only gating (ignores legacy debt)
tricut scan --repo . --staged --fail-on high
tricut scan --repo . --since origin/main --sarif pr.sarif --fail-on high
```

### 2. Protect a Live Workstation (`canary` + `wrap` + `up`)

```bash
# Plant a 0%-FPR decoy canary and verify session quarantine
tricut canary init --plant-dir . --name prod-decoy && tricut canary test

# Wrap all stdio MCP servers behind Tricut HITL approvals (revert via `tricut unwrap --apply`)
tricut wrap --repo . --policy approve \
  --audit-log .tricut/proxy-audit.jsonl --approval-file .tricut/approvals.json --apply

# Open the live web console connected to the proxy stream & approval queue
tricut up --repo . --proxy-log .tricut/proxy-audit.jsonl --approval-file .tricut/approvals.json
```

### 3. Kernel Sandbox + Zero-Secret Proxy (`run` / `proxy`)

```bash
# Launch an MCP server inside OS sandbox (Seatbelt / bwrap / Docker) + Layer-7 firewall
tricut run --sandbox auto --policy approve -- npx -y @modelcontextprotocol/server-filesystem@1.0.0 .

# Or run with Intent Alignment + Zero-Secret Credential Broker + Ed25519 Action Receipts
tricut proxy --policy strict \
  --intent "Summarize README.md read-only" \
  --secret-broker "GITHUB_TOKEN=GITHUB_TOKEN@api.github.com" \
  --allow-recipients "team@example.com" \
  -- npx -y @modelcontextprotocol/server-filesystem@1.0.0 .
```

### 4. Pre-Install Vetting & MCP Self-Audit

```bash
tricut vet ./downloaded-skill-or-mcp-url   # SAFE / REVIEW / BLOCK before install
tricut explain TRICUT-RT-022               # Offline CVE / OWASP ASI / MITRE ATLAS lookup
tricut doctor --repo .                     # 1-second workstation & corporate proxy/CA check
tricut mcp-server --print-config           # Let your AI agent audit itself (read-only MCP)
```

<details>
<summary><strong>Enterprise &amp; Supply-Chain Recipes</strong> (Min-Cut Autofix · Ed25519 Lockfiles · AI-BOM · Zero-CGO Hub · Bundles)</summary>

```bash
# Surgical Min-Cut autofix with byte-exact snapshot rollback
tricut fix --repo . --min-cut --apply
tricut restore <snapshot-id>

# Ed25519-signed lockfile & tamper-evident audit verification
tricut lock --keygen .tricut/keys
tricut lock --repo . --sign --key .tricut/keys/tricut-lock.key -o tricut.lock.json
tricut verify --repo . --lock tricut.lock.json --pubkey .tricut/keys/tricut-lock.pub
tricut audit-verify .tricut/proxy-audit.jsonl --export-otlp otlp.json --export-cef audit.cef

# CycloneDX 1.6 AI-BOM, In-Toto SLSA attestation & air-gapped auditor bundle
tricut bom --repo . -o ai-bom.cdx.json
tricut attest --repo . --key-dir .tricut/keys --out posture.intoto.json
tricut bundle --repo . --out tricut-auditor-bundle.tar.gz

# Zero-CGO Enterprise Fleet Control Plane (ACID WAL, multi-tenant RBAC, signed policies)
tricut hub --data-dir .tricut/hub-data --rbac-config rbac.yaml --listen 0.0.0.0:8787
```

</details>

---

## Real-World Benchmarks

Zero-execution empirical audit across **50 flagship GitHub AI Agent & MCP repositories** (**3,604,777 stars · 10,690 production assets**), locally reproducible via `make all && make bench`:

- **0 crashes · 0 panics** across 10,690 real assets (including 40,330-file `n8n-io/n8n` in `8.6 s`), **`1,497 ms` median wall-time**.
- **0.0% FPR** on 47 hardened benign fixtures, self-scan (`100/100 Grade A`), and 6 clean flagship repos (`anthropics/skills`, `open-webui`, `aider`, `Qwen-Agent`, `mcp-server-cloudflare`, `fastmcp`).
- **5 of 50 repos (10%)** had **0 single-file CVEs yet active cross-tool Lethal Trifecta chains** (`cc-switch`, `goose`, `github-mcp-server`, `serena`, `dify-official-plugins`).
- **83.8% statement coverage** under `go test -race` across 53 Go packages (Ubuntu, macOS & Windows CI green) · **32 native Go fuzzers (0 crashes)** · **80/80 Red-Team pass**.

| Highlighted Repo (of 50) | Stars | Time | Assets | Findings | Trifecta | Min-Cut | Score | Signal |
| :--- | ---: | ---: | ---: | ---: | ---: | :---: | :---: | :--- |
| `NousResearch/hermes-agent` | 276k | 6.7 s | 280 | 25 | 40 | 1 | 9 (F) | `curl \| bash` skills, skip-perms, host net |
| `n8n-io/n8n` *(40,330 files)* | 215k | 8.6 s | 1,025 | 80 | 40 | 1 | 1 (F) | Webhook RCE templates, `privileged: true`, GHA |
| `anthropics/skills` | 212k | 482 ms | 22 | **0** | 0 | 0 | **100 (A)** | Clean (`0.0% FPR`) |
| `farion1231/cc-switch` | 164k | 2.4 s | 60 | **0** | 5 | 1 | 70 (C) | **0 single-file CVEs**, cross-tool Trifecta |
| `langgenius/dify` | 164k | 4.4 s | 157 | 11 | 40 | 1 | 29 (F) | `CVE-2026-41948`, unauth Milvus, `DOCKER-001` |
| `langchain-ai/langchain` | 151k | 5.0 s | 1,642 | 1 | 20 | 1 | 51 (D) | 1 real GHA PR-title injection across 1,642 assets |

> Full 50-repo table with exact Commit SHAs: **[docs/STATE_OF_MCP_SECURITY.md](docs/STATE_OF_MCP_SECURITY.md)** · Full benchmark suite: **[docs/BENCHMARK_REPORT.md](docs/BENCHMARK_REPORT.md)**.

<details>
<summary><strong>Micro-benchmarks</strong> (<code>darwin/arm64</code>)</summary>

| Metric | Result | Practical Impact |
| :--- | ---: | :--- |
| 72-Rule YAML Engine | **69.5 µs** | >14,300 assets/sec per core |
| 5-Tier Graph + Centrality + Exact Min-Cut | **11.5 µs** | Instant live What-If toggling in UI |
| Multi-Ecosystem Audit (42 assets, 40 chains) | **15.4 ms** | Instant IDE save-on-scan |
| 1,000-File Monorepo Scan | **37.6 ms** | Painless pre-commit & CI gating |
| Browser Go WASM Playground (`tricut.wasm`) | **27–66 ms** | Native Go engine inside Chrome |

</details>

---

## Comparison

| Capability | Traditional SAST / Linters | MCP Point Scanners | **Tricut** |
| :--- | :---: | :---: | :---: |
| 17+ Global, 2026 CLI & Chinese AI Ecosystems | Partial | MCP only | **Native** |
| 5-Tier Attack Graph & Exact Min-Cut (`11.5 µs`) | ❌ | ❌ | **✅ (20:1 compression)** |
| 4-Hop De-Obfuscation & Reflection → Graph Elevation | Partial | ❌ | **✅ (5 languages)** |
| Runtime IFC Anti-Smuggling & Slow-Drip Reassembly | ❌ | ❌ | **✅ (`RT-022/023`)** |
| Canary Traps, Zero-Secret Broker & Intent Guard | ❌ | ❌ | **✅ (`RT-019/020/021`)** |
| OS Sandbox + HITL Approvals + Zero-CGO Fleet Hub | ❌ | ❌ | **✅ (Built-in)** |
| Browser WASM Playground & Minimal Footprint | ❌ | Node/Python | **✅ (2 Go deps · 0 CDN)** |

---

## Command Reference

Start with these **9 core commands**:

| Pillar | Command | Purpose |
| :--- | :--- | :--- |
| **Scan & Graph** | `tricut scan` | Zero-execution audit (`--repo` / `--host` / `--staged` / `--since`); JSON, SARIF, HTML, Mermaid, DOT, AI-BOM |
| **Scan & Graph** | `tricut up` | Single-port 6-theme web console (`--demo`): fullscreen graph, heatmap, compliance, live shield & hub |
| **Scan & Graph** | `tricut explain` | Offline bilingual lookup for rule CVEs, OWASP ASI, MITRE ATLAS™ & remediations |
| **Vet & Harden** | `tricut vet` | Pre-install `SAFE / REVIEW / BLOCK` gate for local skills or remote HTTP MCP servers |
| **Vet & Harden** | `tricut fix` / `restore` | 22 deterministic autofixers (incl. `--min-cut`) with diff preview & byte-exact snapshot rollback |
| **Vet & Harden** | `tricut lock` / `verify` | Ed25519-signed SHA-256 + capability lockfile catching silent MCP rug-pulls |
| **Defend Live** | `tricut proxy` / `wrap` | Zero-trust stdio/HTTP MCP firewall (IFC, slow-drip, canary, zero-secret broker, intent, HITL, receipts) |
| **Defend Live** | `tricut run` | Launch any MCP server inside Seatbelt / `bwrap` / Docker + Layer-7 `tricut proxy` |
| **Defend Live** | `tricut redteam` | Run 80 zero-risk in-memory attacks across static, runtime & hub defenses (`80/80`) |

<details>
<summary><strong>All 24 extended enterprise, governance &amp; CI/CD commands</strong></summary>

| Command | Purpose |
| :--- | :--- |
| `tricut canary` | Mint, list & test `0600` decoy honey-tokens (`TRICUT-RT-019`) |
| `tricut probe` | Live read-only MCP inspector (`tools/list`, `resources/list`, SHA-256 fingerprints) |
| `tricut watch` | Continuous MCP rug-pull & config drift daemon with Slack/Feishu/DingTalk/WeCom webhooks |
| `tricut top` | Zero-dep ANSI terminal dashboard for runtime telemetry & HITL queue |
| `tricut pr-comment` | Sticky GitHub PR / GitLab MR review comments with score deltas & Mermaid graphs |
| `tricut hub` | Zero-CGO enterprise fleet hub (ACID WAL, multi-tenant RBAC, signed `pull-policy`, `/metrics`) |
| `tricut llm-proxy` | Transparent OpenAI / Anthropic / DeepSeek / Ollama / A2A gateway with SSE DLP & circuit breaker |
| `tricut bundle` | Export air-gapped `.tar.gz` auditor package with SHA-256 `manifest.json` |
| `tricut attest` / `verify-attest` | Ed25519 In-Toto v1 / SLSA DSSE posture attestations for release gates |
| `tricut compliance` | Evidence-backed 7-framework audit (NIST AI RMF, ISO 42001, EU AI Act, SOC 2, TC260, OWASP ASI, ATLAS™) |
| `tricut policy-gen` | Synthesize & simulate (`--simulate`) least-privilege MCP & OS sandbox allowlists |
| `tricut bom` | CycloneDX 1.6 AI-BOM with real npm/PyPI/Go/Cargo PURLs & attack-graph dependencies |
| `tricut hook` | Native `PreToolUse` & Git pre-commit guardrails (`<5 ms`) |
| `tricut audit-verify` | Verify SHA-256 hash chains & Ed25519 receipts; export ArcSight CEF & OTel OTLP/JSON |
| `tricut doctor` | 1-second workstation, PATH, proxy & custom root CA (`TRICUT_CA_BUNDLE`) check |
| `tricut sandbox` | Generate standalone Seatbelt, Bubblewrap, or hardened read-only Docker profiles |
| `tricut mcp-server` | Run Tricut itself as a read-only stdio MCP server |
| `tricut diff` | Compare against a JSON or SARIF baseline to gate PRs strictly on new regressions |
| `tricut batch` | Concurrently audit multiple repos and render an HTML health leaderboard |
| `tricut history` | Track security score & Trifecta chain reduction across Git commits |
| `tricut rules` | List, validate (`--strict`), hot-update (`rules update`), sign, or scaffold (`rules new`) YAML rules |
| `tricut suppress` | Manage time-bounded rule suppressions in `.tricut.yaml` (`list`/`add`/`remove`/`prune`) |
| `tricut completion` | Native shell completions for `bash`, `zsh`, `fish`, and `powershell` |
| `tricut init` | Generate initial `.tricut.yaml` policy and `tricut.lock.json` |

</details>

---

## Documentation

| Topic | English | 简体中文 |
| :--- | :--- | :--- |
| **Live Go WASM Playground** | [s3096.github.io/tricut/playground](https://s3096.github.io/tricut/playground/) | [在线试玩](https://s3096.github.io/tricut/playground/) |
| **Architecture & Threat Model** | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | [docs/ARCHITECTURE_CN.md](docs/ARCHITECTURE_CN.md) |
| **50-Repo MCP Security Audit** | [docs/STATE_OF_MCP_SECURITY.md](docs/STATE_OF_MCP_SECURITY.md) | [docs/STATE_OF_MCP_SECURITY_CN.md](docs/STATE_OF_MCP_SECURITY_CN.md) |
| **Benchmarks & Methodology** | [docs/BENCHMARK_REPORT.md](docs/BENCHMARK_REPORT.md) | [docs/BENCHMARK_REPORT_CN.md](docs/BENCHMARK_REPORT_CN.md) |
| **YAML Rule DSL (5-Min Guide)** | [docs/RULE_DSL.md](docs/RULE_DSL.md) | [docs/RULE_DSL_CN.md](docs/RULE_DSL_CN.md) |
| **Live Defense Playbook** | [docs/PLAYBOOK.md](docs/PLAYBOOK.md) | [docs/PLAYBOOK_CN.md](docs/PLAYBOOK_CN.md) |
| **VS Code / Cursor Extension** | [editors/vscode/README.md](editors/vscode/README.md) | [editors/vscode/README_CN.md](editors/vscode/README_CN.md) |
| **Security Policy & Guarantees** | [SECURITY.md](SECURITY.md) | [SECURITY_CN.md](SECURITY_CN.md) |
| **Contributing & Good First Issues** | [CONTRIBUTING.md](CONTRIBUTING.md) · [Issues](docs/GOOD_FIRST_ISSUES.md) | [CONTRIBUTING_CN.md](CONTRIBUTING_CN.md) · [任务清单](docs/GOOD_FIRST_ISSUES_CN.md) |
| **Changelog** | [CHANGELOG.md](CHANGELOG.md) | [CHANGELOG.md](CHANGELOG.md) |

---

## Security Commitments

- **Zero Arbitrary Execution** — Static scans never spawn MCP servers, run hooks, or evaluate `!!js` tags; file reads cap at 2 MiB and skip binaries.
- **Offline by Default** — Zero telemetry, zero phone-home, zero external CDNs. Network access occurs only with explicit flags (`--probe-mcp`, `--check-osv`, `--llm-judge`, `rules update`).
- **Never Reads Private Keys** — `--host` checks `~/.ssh`, `~/.aws`, and `~/.kube` strictly via `os.Stat` metadata.
- **Minimal Supply Chain** — Only 2 direct Go dependencies (`spf13/cobra`, `gopkg.in/yaml.v3`), zero CGO, loopback-only CSRF + Origin-hardened web consoles.

---

## License

[Apache License 2.0](LICENSE) — built with zero runtime bloat so the tool guarding your AI agents never becomes your next supply-chain risk.
