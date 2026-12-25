<div align="center">

# TRICUT

### Stop your AI coding agents from turning your laptop into a silent exfiltration pipeline.

**Single 13 MB Go binary (`v1.0.0`) · Zero external runtime bloat · English default + instant `EN / 中文` · 6 Curated Themes · 100% Client-Side Go WASM Playground**

<p>
  <img src="docs/security-badge.svg" alt="Tricut Security Posture Badge" />
  <img src="https://img.shields.io/badge/release-v1.0.0-3B82F6?style=flat-square" alt="Release v1.0.0" />
  <img src="https://img.shields.io/badge/Go-1.24%2B-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.24+" />
  <img src="https://img.shields.io/badge/license-Apache--2.0-10B981?style=flat-square" alt="Apache-2.0 License" />
  <img src="https://img.shields.io/badge/Red--Team-80%2F80%20(100%25)-10B981?style=flat-square" alt="80/80 Red-Team Defense Rate" />
  <img src="https://img.shields.io/badge/Coverage-83.8%25%20race--checked-6366F1?style=flat-square" alt="83.8% Statement Coverage" />
  <img src="https://img.shields.io/badge/Fuzzers-32%20native%20(0%20crashes)-8B5CF6?style=flat-square" alt="32 Native Go Fuzzers" />
  <img src="https://img.shields.io/badge/False%20Positives-0.0%25%20FPR-10B981?style=flat-square" alt="0.0% False Positive Rate" />
</p>

> **1. Scan & Sever Attack Chains** (`tricut scan` / `tricut up`) — Map **17+ AI agent ecosystems** (with **4-hop de-obfuscation, reflection analysis & BOM/JSONC/symlink resilience**) into a **5-Tier Capability Attack Graph** and sever cross-tool Lethal Trifecta chains with just **2 minimal edits (20:1 compression)**.  
> **2. Vet & Harden Safely** (`tricut vet` / `tricut fix --min-cut`) — Gate untrusted skills & MCP servers before install (`SAFE / REVIEW / BLOCK`), apply **22 rollback-safe patches** with byte-exact snapshots, and issue **Ed25519 lockfiles, In-Toto v1 SLSA & evidence-backed 7-framework compliance attestations**.  
> **3. Defend Live at Runtime** (`tricut proxy` / `tricut canary` / `tricut run` / `tricut redteam`) — Enforce **Dual-Label IFC Smuggling & Recipient Pinning (`TRICUT-RT-022`)**, **Slow-Drip/DNS-Stego Reassembly (`TRICUT-RT-023`)**, **Active Canary Honey-Tokens (`TRICUT-RT-019`)**, **Zero-Secret Credential Brokering (`TRICUT-RT-020`)**, **Intent Alignment (`TRICUT-RT-021`)**, **Ed25519 Signed Action Receipts**, adaptive multilingual SemanticGuard & OS kernel sandboxes — verified **80/80 (100.0%)** in `<20 ms`.

<p>
  <strong>English</strong> ·
  <a href="README_CN.md">简体中文</a> ·
  <a href="docs/playground/index.html"><strong>⚡ Live Go WASM Playground</strong></a> ·
  <a href="docs/demo/index.html">Interactive Offline Demo</a> ·
  <a href="#visual-showcase">Screenshots</a> ·
  <a href="#quick-start--real-world-recipes">Quick Start</a> ·
  <a href="docs/ARCHITECTURE.md">Architecture</a> ·
  <a href="docs/BENCHMARK_REPORT.md">Benchmarks</a> ·
  <a href="docs/RULE_DSL.md">Write a Rule</a> ·
  <a href="SECURITY.md">Security</a>
</p>

<p>
  <img src="docs/hero-demo.svg" alt="Tricut v1.0.0 Animated Terminal &amp; Lethal Trifecta Min-Cut Showcase" width="100%" />
</p>

*Empirically audited across **50 flagship GitHub AI Agent & MCP repos (3,604,777 stars · 10,690 production assets · 0 crashes)** · **72 strict YAML rules + 46 deep analyzers (118 detectors)** · **83.8% race-checked coverage across 53 Go packages** · **32 native Go fuzzers (0 crashes)** · **0.0% FPR on 47 hardened benign assets & 48 self-scan assets** · **Zero-CGO (2 direct Go deps)**.*

</div>

---

## Table of Contents

1. [Why Tricut Exists — The 10-Second Lethal Trifecta Disaster](#why-tricut-exists-the-10-second-disaster-nobody-talks-about)
2. [End-to-End 5-Stage Security Architecture](#end-to-end-5-stage-security-architecture)
3. [Zero-Trust Runtime Shield — Live Protection on Real Workstations](#zero-trust-runtime-shield--live-protection-on-real-workstations)
4. [Visual Showcase — Fullscreen Graph, Go WASM Playground & 6 Themes](#visual-showcase)
5. [17+ Supported AI Ecosystems (Global · 2026 Viral · Chinese Native)](#17-supported-ai-ecosystems-global--2026-viral--chinese-native)
6. [Quick Start & Real-World Recipes](#quick-start--real-world-recipes)
7. [Tricut vs. Traditional Scanners & Point Tools](#tricut-vs-traditional-scanners--point-tools)
8. [Verified Speed, Coverage & Real-World Empirical Benchmarks](#verified-speed-coverage--real-world-empirical-benchmarks)
9. [Command Reference (3 Pillars + 31 Enterprise Commands)](#command-reference-the-3-pillars)
10. [Security Guarantees, Documentation Hub & License](#documentation-hub)

---

## Why Tricut Exists (The 10-Second Disaster Nobody Talks About)

Picture a completely ordinary Tuesday:

You clone an interesting open-source repository and open it in **Claude Code**, **Cursor**, **OpenCode**, **DeepSeek Harness**, or **WorkBuddy**. Inside sits an innocent-looking `SKILL.md` hiding invisible Unicode Tag instructions—or an unpinned MCP server, or a poisoned `cordis.patch.yml`, or an over-permissive `.hermes/config.yaml`. Looked at in isolation, that single file barely triggers a low-priority lint warning.

Meanwhile, your workstation *simultaneously* gives the AI agent three ingredients:
1. **Untrusted Input** flowing into the context window (a cloned repo, GitHub issue, RAG document, or remote MCP tool description);
2. **Access to Private Data** (your `.env`, `~/.ssh`, `~/.aws`, corporate database MCP, or internal source code);
3. **An Outbound Egress or Execution Channel** (a browser/fetch MCP, Slack/Feishu webhook, Git hook, or host shell).

When those three capabilities intersect in the same AI agent graph, you have the **Lethal Trifecta**. A single indirect prompt injection silently chains across *different*, individually legitimate tools to harvest your credentials and exfiltrate them—while traditional single-file SAST scanners and secret linters report *"0 issues found."*

**Tricut eliminates that blind spot.** Instead of dumping 200 disconnected alerts in your lap, Tricut models your entire workstation or repository as a **5-Tier Directed Capability Attack Graph** $G=(V, E)$, reveals every cross-tool exploit chain, and runs a **microsecond Minimum-Cut solver** (`11.5 µs`) to tell you the **1 or 2 minimal config edits** that sever *100%* of attack chains at once.

<p align="center">
  <img src="docs/lethal-trifecta-en.svg" alt="Tricut 5-Tier Directed Capability Attack Graph — Lethal Trifecta &amp; Exact Min-Cut Severance" width="100%" />
</p>

---

## End-to-End 5-Stage Security Architecture

Most security tools stop at *"here is a warning."* Tricut closes the entire **Discover → Detect → Graph & Min-Cut → Harden & Sandbox → Defend Live → Cryptographically Prove** loop inside a single 13 MB Go binary with only **2 direct Go dependencies** (`spf13/cobra`, `gopkg.in/yaml.v3`) and **0 frontend CDNs**:

<p align="center">
  <img src="docs/architecture-pipeline-en.svg" alt="Tricut v1.0.0 End-to-End 5-Stage AI Agent &amp; MCP Security Architecture" width="100%" />
</p>

| Stage | What Tricut Does | Concrete Engineering Value |
| :--- | :--- | :--- |
| **1. Discover** | Concurrently audits **17+ AI ecosystems** across repos (`--repo`), Git diff-only changes (`--staged` / `--since <ref>`), entire workstations (`--host`), or in-memory browser files (Go WASM). | Zero-execution discovery catches shadow MCPs, 2026 CLI agents (`OpenCode`, `Goose`, `Aider`, `cc-switch`, `hermes-agent`), Chinese agents (`DeepSeek !!js`, `WorkBuddy`, `Qwen`, `Kimi`), K8s Agent Pods, DevContainers & workflows—with zero legacy noise on PRs. |
| **2. Detect** | Executes **69 embedded bilingual YAML rules** (+ 3 domain packs = **72 total**, hot-updatable via Ed25519-verified `tricut rules update`) + **46 specialized deep analyzers** (**118 detectors**). | Covers 2025–2026 CVEs (`CVE-2026-156671` Git Hover RCE, `CVE-2026-22813` Markdown XSS, `CVE-2026-25130` Arg Injection, `CVE-2026-35603` Shared Config Hijack, `CVE-2026-48989` Streamable HTTP CORS), **Multi-Hop 5-Language AST Drift + Static De-Obfuscation & Reflection (`TRICUT-DEOBF-001/002`)** feeding directly into Attack Graph elevation, **Tool Squatting & Homoglyphs**, **Persistent Memory Poisoning**, **RAG/Vector DBs**, **OAuth 2.1**, **Unicode Stego**, and `--git-history` at **0.0% FPR**. |
| **3. Graph & Min-Cut** | Builds a **5-Tier Attack Graph** with **Trust-Boundary Crossings**, **Counterfactual Edge Impacts**, **Brandes Betweenness Centrality**, **Blast Radius**, **Choke Points**, and **Exact Branch-and-Bound / Chvátal Min-Cut** (`11.5 µs`). | Achieves **20:1 remediation compression**—pinpointing the exact 2 choke-point edits that collapse 40 cross-tool attack chains, with interactive What-If simulation and Fullscreen exploration. |
| **4. Harden & Attest** | **22 rollback-safe autofixers** (incl. surgical `tricut fix --min-cut`), pre-install **`tricut vet`** (`SAFE / REVIEW / BLOCK`), **Ed25519 lockfiles & In-Toto v1 SLSA attestations**, **CycloneDX 1.6 AI-BOM (real PURLs)**, and air-gapped **`tricut bundle`**. | Hardening always previews line-level Unified Diffs and creates byte-exact snapshots (`tricut restore`); untrusted skills & MCP servers are gated *before* installation. |
| **5. Defend Live** | **`tricut proxy`**, **`tricut canary`**, **`tricut wrap`**, **`tricut hook`**, **`tricut run --sandbox`**, **`tricut watch`**, and **`tricut llm-proxy`** enforce zero-trust protection across MCP, LLM APIs & A2A. | Stops live compromises in flight via Active Canary Honey-Tokens, Zero-Secret Credential Brokering, Intent Alignment Guards, HITL Web Approvals, OS Seatbelt/bwrap/Docker sandboxes, and streaming SSE DLP. |
| **6. Govern & Prove** | Single-port **`tricut up --demo`** (6 themes, Fullscreen Graph, Policy Simulation Workbench, **Evidence-Backed 7-Framework Compliance** incl. **MITRE ATLAS™**), **Enterprise Hub (`tricut hub` — Zero-CGO ACID WAL, Multi-Tenant RBAC, Ed25519 Signed Policy Distribution & Drift)**, **Go WASM Playground**, **`tricut redteam`** (**80/80 · 100%**), Prometheus `/metrics`, CEF/OTLP SIEM & **VS Code Extension**. | Try Tricut in 1 second inside your browser with zero install, or scale seamlessly from one developer laptop to a multi-tenant enterprise fleet control plane with crash-safe persistence and custom corporate CA/proxy support. |

---

## Zero-Trust Runtime Shield — Live Protection on Real Workstations

Static scanning is your pre-flight inspection; **Tricut Runtime Shield** is the live Layer-7 firewall, credential vault, and cryptographic flight recorder sitting between your AI coding agent and the outside world. Even if a repo looks clean at rest, indirect prompt injection from a webpage, GitHub issue, or mid-session MCP Rug-Pull is stopped in milliseconds:

<p align="center">
  <img src="docs/runtime-shield-en.svg" alt="Tricut Zero-Trust Runtime Shield — Active Canary, Zero-Secret Credential Broker, Intent Alignment &amp; Ed25519 Signed Receipts" width="100%" />
</p>

| Runtime Shield Layer | Rule ID | What It Stops in Real Time |
| :--- | :---: | :--- |
| **Active Canary Honey-Token Tripwire** | `TRICUT-RT-019` | Mints isolated decoy tokens (`tricut canary init`, mode `0600`) legitimate code never reads. First agent touch proves active compromise at **0.0% FPR** and immediately quarantines the entire session. |
| **Zero-Secret Credential Broker** | `TRICUT-RT-020` | Agents hold only opaque handles (`tricut://secret/GITHUB_TOKEN`). Real secrets are injected strictly at the outbound proxy boundary for allowlisted domains (`@api.github.com`) and scrubbed back into handles if echoed. |
| **Intent Alignment / Goal-Hijacking Guard** | `TRICUT-RT-021` | Pins the user's task intent (`--intent`, `tricut/setIntent`, `X-Tricut-Intent`). Blocks indirect prompt-injection goal hijacking (e.g., `send_email`, `run_shell`, or HTTP `POST` during a read-only summary task). |
| **Dual-Label IFC & Recipient-Scope Pinning** | `TRICUT-RT-022` | Tracks Confidentiality × Integrity labels, fingerprints confidential tokens & 6-word prose shingles to block raw/Base64/Hex/URL/reversed smuggling even via *allowed* tools, and enforces `--allow-recipients` / `--allow-domains` + intent-pinned destinations. |
| **Slow-Drip & DNS-Subdomain Stego Guard** | `TRICUT-RT-023` | Reassembles per-channel outbound fragments across sequential calls to stop chunked secret/canary exfiltration and high-entropy subdomain steganography bursts. |
| **Cross-Call Lethal Trifecta Taint** | `TRICUT-RT-009` | Tracks stateful flow across sequential MCP calls: untrusted read + private secret read → outbound egress is blocked even though each call looks innocent alone. |
| **Mid-Session TOFU Rug-Pull Pinning** | `TRICUT-RT-016` | Computes canonical SHA-256 fingerprints of `tools/list` definitions on first handshake and blocks silent mid-session tool mutation attacks. |
| **ANSI / GTFOBins / Response Quarantine** | `TRICUT-RT-015/017/018` | Strips hidden terminal CSI/OSC escape smuggling, blocks `find -exec` / `git --upload-pack` / `tar --checkpoint-action` argument injection (`CVE-2026-25130`), and quarantines prompt overrides embedded inside tool outputs. |
| **HITL Web Approvals + Kernel Sandbox** | `approve` / `run` | Suspends risky tool calls for one-click browser approval (`Allow Once / Allow Session / Deny`, fail-closed on timeout) and wraps MCP processes inside **macOS Seatbelt / Linux `bwrap` / hardened Docker**. |
| **LLM/A2A Gateway + Ed25519 Receipts** | `LLM-RT` / `A2A-RT` | Redacts outbound secrets/PII before cloud LLMs, scrubs EchoLeak image exfil in live SSE streams, trips circuit breakers on runaway agent loops, and seals every action in a **SHA-256 hash chain + Ed25519 Signed Action Receipts** (`tricut audit-verify --receipts`). |

---

## Visual Showcase

Whether you open the **100% Client-Side Go WebAssembly Live Playground** ([`docs/playground/index.html`](docs/playground/index.html)), the zero-install offline demo ([`docs/demo/index.html`](docs/demo/index.html)), or the live Unified Command Center (`tricut up --demo`), Tricut defaults to crisp **English** with instant **`EN / 中文`** switching, **Fullscreen Attack Graph (`F`)**, **`⌘K` Command Palette**, and **6 curated `ui-ux-pro-max` themes** (`T` to cycle) — with **zero external CDNs**:

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/dark-fullscreen-graph.png" alt="Tricut Obsidian Aurora — Immersive Fullscreen 5-Tier Attack Graph Studio" width="100%" />
      <br /><strong>Immersive Fullscreen Attack Graph Studio (<code>F</code>)</strong><br />
      <sub>Obsidian Aurora · 4-Step Storyboard Scrubber · BloodHound Quick Queries · Interactive Minimap</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/wasm-playground.png" alt="Tricut 100% Client-Side Go WebAssembly Live Browser Playground" width="100%" />
      <br /><strong>100% Client-Side Go WebAssembly Live Playground</strong><br />
      <sub>Real Go engine (<code>tricut.wasm</code>) in-browser · 5 live presets · Zero backend · Zero data leaves</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/dark-mincut-simulator.png" alt="Tricut Min-Cut What-If Hardening Simulator Severing 40/40 Attack Chains" width="100%" />
      <br /><strong>20:1 Min-Cut What-If Hardening Simulator</strong><br />
      <sub>Toggle 2 minimal config edits to sever 40/40 chains and watch the Aurora shield shift emerald</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/dark-runtime-shield-hitl.png" alt="Tricut Live Runtime Shield with SHA-256 Hash-Chain &amp; HITL Approval Queue" width="100%" />
      <br /><strong>Live Runtime Shield, LLM Gateway &amp; HITL Queue</strong><br />
      <sub>Real-time SSE interception stream · SHA-256 forensic badge · One-click Allow/Deny cards</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/dark-risk-heatmap.png" alt="Tricut Interactive Severity × Ecosystem Risk Heatmap &amp; Vim/Linear Triage" width="100%" />
      <br /><strong>Severity × Ecosystem Risk Heatmap</strong><br />
      <sub>Click-to-filter exposure matrix · <code>j</code>/<code>k</code>/<code>Enter</code> keyboard triage · Inline AI review &amp; suppress</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/light-attack-graph.png" alt="Tricut Ice Precision Light Mode — 5-Tier Capability Attack Graph" width="100%" />
      <br /><strong>Ice Precision Light Theme</strong><br />
      <sub>Crisp daylight contrast · Edge mechanism pills · One-click Vector SVG &amp; 2× Retina PNG export</sub>
    </td>
  </tr>
</table>

<details>
<summary><strong>Explore More Curated Themes (Cyber-SOC Matrix · Swiss Warm Paper Editorial · Tokyo Dusk · Arctic Slate)</strong></summary>

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/cyber-soc-theme.png" alt="Tricut Cyber-SOC Matrix Theme — Neon Telemetry Aesthetic" width="100%" />
      <br /><strong>Cyber-SOC Matrix Theme</strong>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/editorial-paper-theme.png" alt="Tricut Swiss Warm Paper Editorial Theme — Executive Report Readability" width="100%" />
      <br /><strong>Swiss Warm Paper (Executive / Print)</strong>
    </td>
  </tr>
</table>

</details>

---

## 17+ Supported AI Ecosystems (Global · 2026 Viral · Chinese Native)

Tricut speaks the native configuration, prompt-rule, workflow, and SDK formats of international, 2026 viral CLI, and Chinese AI agent ecosystems out of the box—no plugins required:

| Category | Ecosystem | Adapter | Discovered Artifacts & Security Checks |
| :--- | :--- | :---: | :--- |
| **2026 Viral CLI Agents** | **OpenCode, Block Goose, Aider, OpenHands, Roo Code, `cc-switch`, NousResearch `hermes-agent`** | `nextgen-agents` | `opencode.json`, `.goosehints` / `config.yaml`, `.aider.conf.yml`, `.openhands/config.toml`, `.roomodes` / `.roo/`, `.cc-switch/config.json`, `.hermes/config.yaml` / `HERMES.md` |
| **Global Coding Agents** | **Claude Code** | `claudecode` | `~/.claude.json`, `.claude/settings(.local).json`, `.mcp.json`, `CLAUDE.md`, pre-trust hooks (`CVE-2025-59536`, `CVE-2026-21852`) |
| **Global Coding Agents** | **Cursor & Windsurf** | `cursor`, `windsurf` | `.cursor/mcp.json`, `.cursorrules`, `.cursor/rules/*.mdc`, `.windsurfrules`, `.windsurf/mcp_config.json` (`CVE-2025-54135`) |
| **IDE Ecosystems** | **VS Code Copilot, Cline, Trae, Kiro** | `ide-extras` | `.vscode/mcp.json`, `.cline/mcp.json`, `.clinerules`, `.trae/mcp.json`, `.kiro/settings/mcp.json`, trojanized extensions & rogue gallery overrides |
| **Chinese Native Agents** | **DeepSeek Harness (`dsh`)** | `cn-agents` | `~/.dsh/profiles/*/cordis.patch.yml`, `.dsh/cordis.patch.yml`, `@deepseek-ai/dsh-mcp-client` YAML MCPs, unsafe `!!js` RCE tags |
| **Chinese Native Agents** | **Tencent WorkBuddy & CodeBuddy** | `cn-agents` | `~/.workbuddy/`, `~/.codebuddy/`, `$CODEBUDDY_CONFIG_DIR`, `.workbuddy/mcp.json`, `WORKBUDDY.md`, `CODEBUDDY.md`, rules |
| **Chinese Native Agents** | **Alibaba Qwen Code, Qoder & Lingma** | `cn-agents` | `~/.qwen/settings.json`, `.qwen/settings.json`, `~/.qoder(-cn)/settings.json`, `.lingma/mcp.json`, `QWEN.md` |
| **Chinese Native Agents** | **Moonshot Kimi Code CLI** | `cn-agents` | `~/.kimi-code/mcp.json`, `.kimi-code/mcp.json`, `$KIMI_CODE_HOME`, `~/.kimi/config.toml`, `KIMI.md` |
| **Agent Gateways & A2A** | **OpenClaw, Codex CLI, Gemini CLI / Antigravity, Skills & A2A** | `openclaw`, `agents` | `openclaw.json` (`CVE-2026-25253`), `AGENTS.md`, `GEMINI.md`, `SKILL.md`, `*/memory/*.md`, `.well-known/agent.json` (A2A), Unicode steganography |
| **AI App Platforms** | **Coze (扣子), FastGPT, Cherry Studio, Chatbox, LangFlow, AutoGen** | `ai-platforms` | Coze/FastGPT/LangFlow workflows, Cherry Studio/Chatbox MCP configs, AutoGen `OAI_CONFIG_LIST` & `use_docker=False` |
| **MCP Code & Frameworks** | **LangChain, LangGraph, CrewAI, FastMCP, Go/Rust/Java MCP SDKs** | `agentcode` | 5-language AST/inter-procedural drift (Python, TS/JS, native `go/ast`, Rust `rmcp`, Java Spring AI), multi-hop secret taint, RAG/Vector DBs, OAuth 2.1, Browser MCP |
| **Cloud, CI & Supply Chain** | **Kubernetes AI Pods, Docker/DevContainer, Dify/n8n, Git Hooks, GitHub Actions** | `k8s-agent`, `container`, `workflow`, `githooks`, `cicd` | K8s AI/MCP/vector manifests, `Dockerfile*`, `docker-compose*.yml`, `.devcontainer/devcontainer.json`, Dify/n8n DSL, `.git/hooks/*`, `.github/workflows/*.yml`, npm/PyPI slopsquatting |

---

## Quick Start & Real-World Recipes

### Install or Try Instantly (Zero Lock-In)

```bash
# Option 1 (Recommended): Build & install `tricut` globally onto your PATH (Go 1.24+)
make install
tricut up --demo --port 8765

# Option 2: Build locally without touching PATH (prefix commands with `./bin/tricut`)
make build
./bin/tricut up --demo --port 8765

# Option 3: One-line Go install or SHA-256 verified binary installer
go install github.com/S3096/tricut/cmd/tricut@latest
# or: curl -fsSL https://raw.githubusercontent.com/S3096/tricut/main/scripts/install.sh | sh

# Option 4: Zero-install 100% Client-Side Go WebAssembly Playground (zero data leaves browser)
make build-wasm
```

> **Tip (`command not found: tricut`?):** If you ran `make build` instead of `make install`, invoke `./bin/tricut ...` from the repo directory—or run `make install` once so bare `tricut ...` works in every directory (uninstall anytime with `make uninstall`).

### 1. Audit an Unfamiliar Repo Before Opening Your IDE
Tricut **never executes** untrusted MCP commands, scripts, or Git hooks while scanning.
```bash
./bin/tricut scan --repo ./benchmarks/vulnerable-fixtures \
  --html tricut-report.html --badge security-badge.svg
```

### 2. Ultra-Fast Git Diff-Only Pre-Commit & PR Gating (`--staged` / `--since`)
Scan **only** changed files so legacy repo debt never blocks new PRs:
```bash
# Pre-commit hook: scan strictly staged changes (single-digit ms)
./bin/tricut scan --repo . --staged --fail-on high

# PR gate: scan strictly files modified since origin/main
./bin/tricut scan --repo . --since origin/main --sarif pr.sarif --fail-on high
```

### 3. Audit Your Entire Developer Workstation (`--host`)
Checks `~/.claude`, `~/.cursor`, `~/.dsh`, `~/.workbuddy`, `~/.qwen`, `~/.kimi-code`, `~/.cc-switch`, `~/.hermes`, OpenClaw, and existence metadata of `~/.ssh`, `~/.aws`, `~/.kube` (**raw private keys are never opened or read**):
```bash
./bin/tricut scan --host --probe-mcp --html workstation-audit.html
```

### 4. Activate Real-Workstation Runtime Shield (`wrap` + `canary` + `proxy` + `hook` + `audit-verify`)
```bash
# 1) Plant a 0%-FPR Active Deception Canary Honey-Token & verify session quarantine (TRICUT-RT-019)
./bin/tricut canary init --plant-dir . --name prod-decoy && ./bin/tricut canary test

# 2) Auto-wrap every stdio MCP server in your repo behind Tricut HITL firewall (revert anytime via `unwrap --apply`)
./bin/tricut wrap --repo . --policy approve \
  --audit-log .tricut/proxy-audit.jsonl --approval-file .tricut/approvals.json --apply

# 3) Or run a single MCP server with Zero-Secret Credential Broker + Intent Alignment + Ed25519 Receipts
./bin/tricut lock --keygen .tricut/keys
./bin/tricut proxy --policy strict \
  --intent "Summarize README.md read-only" \
  --canary-file .tricut/canaries.json \
  --secret-broker "GITHUB_TOKEN=GITHUB_TOKEN@api.github.com" \
  --audit-log .tricut/proxy-audit.jsonl \
  --receipt-key .tricut/keys/tricut-lock.key \
  --receipt-log .tricut/receipts.jsonl \
  -- npx -y @modelcontextprotocol/server-filesystem@1.0.0 .

# 4) Launch live Unified Console connected to the real proxy audit log & HITL approval queue
./bin/tricut up --repo . --proxy-log .tricut/proxy-audit.jsonl --approval-file .tricut/approvals.json --port 8765

# 5) Cryptographically verify SHA-256 hash chain & Ed25519 Signed Action Receipts (detects any tamper!)
./bin/tricut audit-verify .tricut/proxy-audit.jsonl --export-otlp otlp.json --export-cef audit.cef
./bin/tricut audit-verify --receipts .tricut/receipts.jsonl --pubkey .tricut/keys/tricut-lock.pub
```

### 5. Run Inside a Kernel Sandbox + Layer-7 Firewall + SOC Webhook (`tricut run`)
```bash
./bin/tricut run --sandbox auto --policy approve \
  --audit-log .tricut/proxy-audit.jsonl \
  --webhook "https://open.feishu.cn/open-apis/bot/v2/hook/YOUR_TOKEN" \
  -- npx -y @modelcontextprotocol/server-filesystem@1.0.0 .
```

### 6. Pre-Install Gate (`vet`), 80-Attack Red-Team Drill (`redteam`) & Offline Encyclopedia (`explain`)
```bash
./bin/tricut vet ./some-downloaded-skill-or-mcp-url     # SAFE / REVIEW / BLOCK before install
./bin/tricut redteam                                    # 80/80 (100.0%) in-memory attacks in <20 ms
./bin/tricut explain TRICUT-RT-020                      # Offline CVE / OWASP ASI / MITRE ATLAS lookup
./bin/tricut doctor --repo .                            # 1-second protection readiness diagnosis
```

### 7. Let Your AI Agent Audit Itself ("MCP Protecting MCP" + Official Skill)
```bash
./bin/tricut mcp-server --print-config
```
Paste the printed snippet into Claude Code, Cursor, WorkBuddy, or DeepSeek Harness—or install [`skills/tricut-audit/SKILL.md`](skills/tricut-audit/SKILL.md) for instant read-only self-audits.

### 8. Cryptographic Lockfiles, Ed25519 Rule Hot-Updates, AI-BOM & Air-Gapped Bundles
```bash
# Pin & Ed25519-sign MCP/Skill lockfile to catch silent Rug-Pulls
./bin/tricut lock --repo . --sign --key .tricut/keys/tricut-lock.key -o tricut.lock.json
./bin/tricut verify --repo . --lock tricut.lock.json --pubkey .tricut/keys/tricut-lock.pub

# Hot-update signed community rule catalogs (verifies Ed25519 + SHA-256 + strict YAML before install)
./bin/tricut rules update --source https://rules.example.org/community --pubkey .tricut/keys/tricut-lock.pub

# Rollback-safe surgical Min-Cut autofix & byte-exact snapshot restore
./bin/tricut fix --repo . --min-cut --apply && ./bin/tricut restore <snapshot-id>

# Export CycloneDX 1.6 AI-BOM, In-Toto SLSA attestation, SARIF diff & air-gapped auditor .tar.gz bundle
./bin/tricut bom --repo . -o ai-bom.cdx.json
./bin/tricut attest --repo . --key-dir .tricut/keys --out posture.intoto.json
./bin/tricut bundle --repo . --out tricut-auditor-bundle.tar.gz
```

---

## Tricut vs. Traditional Scanners & Point Tools

| Capability | Traditional SAST / Secret Linters | MCP-Only Point Scanners | **Tricut (`v1.0.0`)** |
| :--- | :---: | :---: | :---: |
| **17+ Global, 2026 Viral & Chinese AI Ecosystems** | Partial | MCP only | **Native Full-Stack** |
| **Cross-Tool 5-Tier Capability Attack Graph (`Lethal Trifecta`)** | No | No | **Exact Graph + Fullscreen (`F`) + Storyboard** |
| **Exact Minimum-Cut Hardening Solver (20:1 Compression)** | No | No | **11.5 µs Exact / Chvátal + Live What-If** |
| **100% Client-Side Go WebAssembly Live Playground** | No | No | **Built-in (`tricut.wasm`, 0 backend)** |
| **Active Canary Honey-Tokens (`TRICUT-RT-019`)** | No | No | **Built-in (`tricut canary`, 0% FPR)** |
| **Zero-Secret Credential Broker (`TRICUT-RT-020`)** | No | Rare | **Built-in (Allowlist Egress + Echo Scrub)** |
| **Intent Alignment / Goal-Hijacking Guard (`TRICUT-RT-021`)** | No | No | **Built-in (`--intent` / `tricut/setIntent`)** |
| **Dual-Label IFC Smuggling & Slow-Drip Guard (`TRICUT-RT-022/023`)** | No | No | **Built-in (Base64/Hex/Rev/Shingle/DNS-Stego)** |
| **Ed25519 Signed Action Receipts & Signed Rule Hot-Update** | No | No | **Built-in (`audit-verify --receipts`)** |
| **Multi-Hop 5-Lang AST Drift + De-Obfuscation (`DEOBF-001/002`)** | Partial | Partial | **All Built-in (118 Detectors + Graph Elevation)** |
| **Zero-CGO Enterprise Fleet Hub (ACID WAL, Multi-Tenant RBAC, Drift)** | No | No | **Built-in (`tricut hub` + `pull-policy`)** |
| **OS Kernel Sandbox (`Seatbelt`/`bwrap`/`Docker`) + HITL Web Approvals** | No | No | **Unified (`tricut run` / `tricut up`)** |
| **Evidence-Backed 7-Framework Compliance (OWASP ASI, ATLAS™, TC260)** | No | No | **Built-in (SHA-256 Evidence Matrix + CISO Brief)** |
| **Supply-Chain Footprint** | Heavy runtime | Node/Python deps | **13 MB Go Binary · 2 Direct Deps · 0 CDN** |

---

## Verified Speed, Coverage & Real-World Empirical Benchmarks

Every number below is locally reproducible via `make all && make bench` (full methodology in [docs/BENCHMARK_REPORT.md](docs/BENCHMARK_REPORT.md) and empirical corpus in [docs/STATE_OF_MCP_SECURITY.md](docs/STATE_OF_MCP_SECURITY.md)):

### 1. Real-World GitHub Corpus Audit (50 Flagship Repos · 3,604,777 Stars · 10,690 Production Assets)
Zero-execution audits spanning Anthropic, OpenAI, Google, Microsoft, AWS, Cloudflare, Vercel, LangChain, Dify, n8n, ByteDance, Alibaba Qwen, NousResearch, and official MCP SDKs:
- **0 crashes · 0 panics** across **10,690 real assets** (including 40,330-file `n8n-io/n8n` in `8.6 s`), **`1,497 ms` median wall-time**, and a two-round real-world hardening loop (`-72.3%` noise in Round 1 + `-282` more FPs & `>10×` mega-repo graph speedup in Round 2).
- **6 flagship repos achieved 100/100 Grade A (0.0% FPR):** `anthropics/skills`, `open-webui/open-webui`, `Aider-AI/aider`, `QwenLM/Qwen-Agent`, `cloudflare/mcp-server-cloudflare`, and `punkpeye/fastmcp` (plus `47` benign fixtures & `48` self-scan assets).
- **5 of 50 repos (10%) proved Tricut's core architectural thesis:** `farion1231/cc-switch`, `aaif-goose/goose`, `github/github-mcp-server`, `oraios/serena`, and `langgenius/dify-official-plugins` had **0 single-file CVEs yet active cross-tool Lethal Trifecta chains**.

| Flagship Repository (Top 10 of 50) | Stars | Wall Time | Assets | Findings | Trifecta | Min-Cut | Score | Key Signal |
| :--- | ---: | ---: | ---: | ---: | ---: | :---: | :---: | :--- |
| `NousResearch/hermes-agent` | 276,031 | 6,724 ms | 280 | 25 | 40 | 1 | 9 (F) | `curl \| bash` skills, `--dangerously-skip-permissions`, SSH/host net |
| `anomalyco/opencode` | 236,079 | 3,058 ms | 162 | 3 | 40 | 1 | 45 (D) | `pull_request_target`, skill directive, host mount ref |
| `n8n-io/n8n` *(40,330 files)* | 215,449 | 8,641 ms | 1,025 | 80 | 40 | 1 | 1 (F) | Webhook-to-code templates, `privileged: true`, exposed `5678`, GHA |
| `anthropics/skills` | 211,875 | 482 ms | 22 | **0** | 0 | 0 | **100 (A)** | Clean (`0.0% FPR`) |
| `farion1231/cc-switch` | 163,876 | 2,417 ms | 60 | **0** | 5 | 1 | 70 (C) | **0 single-file CVEs**, architectural Lethal Trifecta |
| `langgenius/dify` | 163,686 | 4,410 ms | 157 | 11 | 40 | 1 | 29 (F) | `plugin_daemon` (`CVE-2026-41948`), unauth Milvus, `DOCKER-001` |
| `open-webui/open-webui` | 162,004 | 756 ms | 27 | **0** | 0 | 0 | **100 (A)** | Clean (`0.0% FPR`) |
| `anthropics/claude-code` | 160,368 | 376 ms | 17 | 5 | 40 | 1 | 46 (D) | Unpinned AI GitHub Actions (`CICD-003`), taint flow, `USER root` |
| `langchain-ai/langchain` | 151,166 | 4,971 ms | 1,642 | 1 | 20 | 1 | 51 (D) | GHA PR-title injection (`CICD-001`) across 1,642 assets |
| `openai/codex` | 139,959 | 9,086 ms | 514 | 1 | 40 | 1 | 53 (D) | `pull_request_target` workflow (`CICD-002`) across 514 assets |

> See all **50 audited repositories** (with exact Commit SHAs & findings) in [docs/STATE_OF_MCP_SECURITY.md](docs/STATE_OF_MCP_SECURITY.md).

### 2. Micro-Benchmarks & Quality Gates (`darwin/arm64`)

| Metric | Measured Result | What It Means in Practice |
| :--- | ---: | :--- |
| **72-Rule YAML Engine (`BenchmarkRuleEngineEvaluate`)** | **69.5 µs** | >14,300 assets/sec per core |
| **5-Tier Graph + Centrality + Counterfactuals + Exact Min-Cut** | **11.5 µs** | Instant real-time What-If toggling in UI |
| **Full Multi-Ecosystem Audit (`42` assets, `40` chains)** | **15.4 ms** | Instant local & IDE save-on-scan feedback |
| **1,000-File Monorepo Benchmark** | **37.6 ms** | Painless pre-commit & CI gating (`0.0% FPR`) |
| **In-Browser Go WebAssembly Playground (`tricut.wasm`)** | **27–66 ms** | Native Go engine running live inside Chrome |
| **Race-Checked Statement Coverage (`go test -race`)** | **83.8%** | Across all **53 Go packages** (0 races) |
| **Native Go Fuzzers (`go test -fuzz`)** | **32 fuzzers** | **32/32 PASS · 0 crashes / 0 panics** |
| **In-Memory Red-Team Defense Rate (`tricut redteam`)** | **80 / 80 (100.0%)** | Full-stack Deobf/IFC/Drip/Wild-Env/Hub-RBAC/MCP/LLM/A2A |

---

## Command Reference (The 3 Pillars)

Start with these **9 everyday commands**—everything else is neatly organized below when your team scales:

| Pillar | Command | Purpose |
| :--- | :--- | :--- |
| **1. Scan & Graph** | `tricut scan` | Zero-execution audit (`--repo` / `--host` / `--staged` / `--since <ref>`) across 17+ AI ecosystems; outputs Terminal, JSON, SARIF, CycloneDX 1.6 AI-BOM, Mermaid, DOT, GraphML, Cytoscape, JUnit, GitLab CQ, HTML & SVG Badge |
| **1. Scan & Graph** | `tricut up` / `ui` | Single-port CSRF-hardened **6-Theme Unified Command Center** (`--demo`): Fullscreen Attack Graph (`F`), Risk Heatmap, Policy Sim Workbench, 7-Framework Compliance, Live Shield, Red-Team & Hub |
| **1. Scan & Graph** | `tricut explain` | Offline bilingual rule encyclopedia returning OWASP ASI, MITRE ATLAS™ (`AML.T*`), CVE, CWE, AutoFix ID & remediation |
| **2. Vet & Harden** | `tricut vet` | Pre-install safety gate (`SAFE / REVIEW / BLOCK`) for untrusted local skill folders, files, or live remote HTTP MCP servers |
| **2. Vet & Harden** | `tricut fix` / `restore` | Apply **22 deterministic autofixers** (incl. surgical `--min-cut`) with Unified Diff preview & byte-exact snapshot rollback |
| **2. Vet & Harden** | `tricut lock` / `verify` | SHA-256 + capability lockfile with **Ed25519 cryptographic signing** catching silent MCP Rug-Pulls & lockfile forgery |
| **3. Defend Live** | `tricut proxy` / `wrap` | Zero-Trust MCP runtime firewall (`stdio` + `HTTP/SSE`, `strict`/`audit`/`approve`) with **Dual-Label IFC & Recipient Pinning (`RT-022`)**, **Slow-Drip/DNS-Stego Guard (`RT-023`)**, **Canary (`RT-019`)**, **Zero-Secret Broker (`RT-020`)**, **Intent Alignment (`RT-021`)**, **Ed25519 Receipts**, TOFU, ANSI/Arg-Inject/Response guards & Cross-Call Taint |
| **3. Defend Live** | `tricut run` | One-command launcher wrapping any MCP server inside **macOS Seatbelt / Linux `bwrap` / Docker** + Layer-7 `tricut proxy` + SOC webhooks |
| **3. Defend Live** | `tricut redteam` | Run **80 zero-risk in-memory attacks** across De-Obfuscation, IFC Smuggling, Slow-Drip, Wild-Env, Hub RBAC/Policy, Canary/Broker/Intent, Ed25519 Receipts, 2026 CVEs, LLM & A2A firewalls (`80/80 · 100%`) |

<details>
<summary><strong>Extended Enterprise, Governance &amp; CI/CD Toolkit (31 Additional Commands)</strong></summary>

| Command | Purpose |
| :--- | :--- |
| `tricut canary` | Active-deception Canary Honey-Token manager (`init` / `list` / `test`): mints isolated decoy tokens (`TRICUT-RT-019`) that quarantine compromised sessions at 0.0% FPR |
| `tricut probe` | Live read-only MCP Server Inspector (`--demo`, `--url`, `--cmd`): probes `tools/list`, `resources/list`, `prompts/list`, computes SHA-256 Rug-Pull hashes & detects `TRICUT-PROBE-001..004` |
| `tricut watch` | Continuous Live MCP Rug-Pull & config drift daemon (`--probe`, `--state`, `--drift-log`, `--webhook` to Feishu/DingTalk/WeCom/Slack) |
| `tricut top` | Zero-dependency live ANSI terminal dashboard (`--demo`, `--once`, `--hub`, `--url`) displaying Runtime Shield telemetry, sparklines & HITL queue |
| `tricut pr-comment` | GitHub PR / GitLab MR Auto-Review Comment Bot generating sticky Markdown tables, baseline score deltas, Min-Cut 2-step plans & collapsible Mermaid graphs |
| `tricut hub` | Single-binary Enterprise Fleet Control Plane (**Zero-CGO ACID WAL + atomic snapshots**, **Multi-Tenant Org/Team RBAC**, fail-closed non-loopback auth, **Ed25519 Signed Policy Distribution** `hub pull-policy`, fleet drift alerting, hash-chained admin audit & Prometheus `/metrics`) |
| `tricut llm-proxy` | Transparent OpenAI / Anthropic / DeepSeek / Ollama / A2A Gateway: outbound prompt redaction, streaming SSE in-flight DLP, hybrid `--semantic-guard` & Rogue-Agent Circuit Breaker |
| `tricut bundle` | Export a self-contained, air-gapped `.tar.gz` auditor package (JSON + SARIF + CycloneDX + In-Toto + Brief + HTML + SHA-256 `manifest.json`) |
| `tricut attest` / `verify-attest` | Generate and verify Ed25519-signed In-Toto v1 / SLSA DSSE posture attestations with `--min-score` / `--max-chains` CI release gates |
| `tricut suppress` | Full lifecycle management (`list`, `add`, `remove`, `prune`) for time-bounded `.tricut.yaml` rule suppressions |
| `tricut completion` | Generate native shell autocompletion scripts for `bash`, `zsh`, `fish`, and `powershell` |
| `tricut compliance` | 7-framework compliance auditor (**NIST AI RMF**, **ISO/IEC 42001**, **EU AI Act 2026**, **SOC 2 AI**, **China MLPS/TC260-003**, **OWASP ASI01–ASI10**, **MITRE ATLAS™**) + CISO `--executive` brief |
| `tricut policy-gen` | Synthesize & interactively simulate (`--simulate`) Least-Privilege Zero-Trust MCP & OS Sandbox allowlist policies |
| `tricut bom` | Export a CycloneDX 1.6 AI-BOM JSON inventory with npm/PyPI/Go/Cargo PURLs, Attack Graph dependencies & OWASP ASI vulnerability mapping |
| `tricut history` | Track and visualize security posture score & Lethal Trifecta chain reduction across commits (`.tricut/history.jsonl`) |
| `tricut hook` | Native `PreToolUse` & Git pre-commit (`hook install --git`) guardrails (`<5 ms` `hook eval --webhook`) |
| `tricut audit-verify` | Cryptographically verify SHA-256 hash-chain audit logs OR Ed25519 Signed Action Receipts (`--receipts --pubkey`) + export ArcSight CEF (`--export-cef`) & OTel GenAI OTLP/JSON (`--export-otlp`) |
| `tricut doctor` | 1-second workstation & repository protection readiness diagnosis with concrete next actions |
| `tricut sandbox` | Synthesize standalone least-privilege macOS Seatbelt, Linux Bubblewrap, or hardened read-only Docker profiles |
| `tricut mcp-server` | Run Tricut itself as a read-only stdio MCP server ("MCP Protecting MCP") |
| `tricut diff` | Compare current repo or `--head` against a saved JSON or SARIF 2.1.0 (`--sarif`) baseline to gate PRs strictly on new regressions |
| `tricut batch` | Scan multiple repositories concurrently via bounded `--workers` pool and generate an executive HTML health leaderboard (6 themes) |
| `tricut rules` | Browse embedded rules, validate strictly (`rules validate --strict`), Ed25519-verified remote/local rule catalog hot-update (`rules update`), sign/install packs, or scaffold a bilingual rule (`rules new <id>`) |
| `tricut init` | One-command onboarding generating `.tricut.yaml` policy and initial `tricut.lock.json` |

</details>

---

## Documentation Hub

| Topic | English | 简体中文 |
| :--- | :--- | :--- |
| **Overview & Quick Start** | [README.md](README.md) | [README_CN.md](README_CN.md) |
| **Live Go WebAssembly Browser Playground** | [docs/playground/index.html](docs/playground/index.html) | [docs/playground/index.html](docs/playground/index.html) |
| **Technical Architecture & Threat Model** | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | [docs/ARCHITECTURE_CN.md](docs/ARCHITECTURE_CN.md) |
| **Quantitative Security & Speed Benchmarks** | [docs/BENCHMARK_REPORT.md](docs/BENCHMARK_REPORT.md) | [docs/BENCHMARK_REPORT_CN.md](docs/BENCHMARK_REPORT_CN.md) |
| **State of Open-Source MCP Security (19-Repo Audit)** | [docs/STATE_OF_MCP_SECURITY.md](docs/STATE_OF_MCP_SECURITY.md) | [docs/STATE_OF_MCP_SECURITY_CN.md](docs/STATE_OF_MCP_SECURITY_CN.md) |
| **Declarative YAML Rule DSL (5-Min Guide)** | [docs/RULE_DSL.md](docs/RULE_DSL.md) | [docs/RULE_DSL_CN.md](docs/RULE_DSL_CN.md) |
| **5-Minute Live Demo & Defense Playbook** | [docs/PLAYBOOK.md](docs/PLAYBOOK.md) | [docs/PLAYBOOK_CN.md](docs/PLAYBOOK_CN.md) |
| **Security Guarantees & Vulnerability Reporting** | [SECURITY.md](SECURITY.md) | [SECURITY_CN.md](SECURITY_CN.md) |
| **Good First Issues (12 Ready-to-Claim PRs)** | [docs/GOOD_FIRST_ISSUES.md](docs/GOOD_FIRST_ISSUES.md) | [docs/GOOD_FIRST_ISSUES_CN.md](docs/GOOD_FIRST_ISSUES_CN.md) |
| **VS Code / Cursor / Trae / Windsurf IDE Extension** | [editors/vscode/README.md](editors/vscode/README.md) | [editors/vscode/README_CN.md](editors/vscode/README_CN.md) |
| **Contributing Guide (No Go Required!)** | [CONTRIBUTING.md](CONTRIBUTING.md) | [CONTRIBUTING_CN.md](CONTRIBUTING_CN.md) |
| **Changelog (`v1.0.0`)** | [CHANGELOG.md](CHANGELOG.md) | [CHANGELOG.md](CHANGELOG.md) |

---

## Security & Supply-Chain Commitments

- **Zero Arbitrary Execution**: Static scans never spawn MCP servers, run hooks, or evaluate `!!js` tags; file reads are capped at 2 MiB and reject binary payloads.
- **100% Offline by Default**: Zero telemetry, zero phone-home, zero external frontend CDNs. Outbound network calls happen *only* when you explicitly opt in (`--probe-mcp`, `--check-osv`, `--llm-judge`, `rules update`).
- **Never Reads Host Private Keys**: In `--host` mode, `~/.ssh`, `~/.aws`, and `~/.kube` are checked strictly via `os.Stat` metadata—raw private key contents are never opened.
- **Minimal Supply Chain**: Only 2 direct Go dependencies (`spf13/cobra`, `gopkg.in/yaml.v3`) and loopback-only CSRF + Origin-hardened web consoles.

---

## License

Apache License 2.0 — see [LICENSE](LICENSE). Built with zero external runtime bloat so the tool guarding your AI agents never becomes your next supply-chain risk.
