<div align="center">

# Tricut

**Find and stop secret leaks and hijacked tool calls in Claude Code, Cursor, and MCP.**

Single zero-CGO Go binary (`v1.2.1`) · 2 direct dependencies · 0 telemetry · 0 CDN

<p>
  <a href="https://github.com/S3096/tricut/actions/workflows/ci.yml"><img src="https://github.com/S3096/tricut/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <a href="https://github.com/S3096/tricut/releases/tag/v1.2.1"><img src="https://img.shields.io/badge/release-v1.2.1-3B82F6?style=flat-square" alt="Release v1.2.1" /></a>
  <a href="https://www.npmjs.com/package/tricut"><img src="https://img.shields.io/npm/v/tricut?style=flat-square&color=CB3837&logo=npm&logoColor=white" alt="npm tricut" /></a>
  <img src="https://img.shields.io/badge/Go-1.24%2B-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.24+" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-10B981?style=flat-square" alt="Apache-2.0 License" /></a>
  <a href="https://s3096.github.io/tricut/playground/"><img src="https://img.shields.io/badge/WASM-Live%20Playground-8B5CF6?style=flat-square" alt="Live WASM Playground" /></a>
  <a href="https://s3096.github.io/tricut/radar/"><img src="https://img.shields.io/badge/MCP%20Radar-50%20Repos%20Audited-F59E0B?style=flat-square" alt="Live 50-Repo MCP Security Radar" /></a>
  <a href="https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.S3096/tricut"><img src="https://img.shields.io/badge/Official%20MCP%20Registry-active-10B981?style=flat-square" alt="Official MCP Registry" /></a>
  <a href="https://glama.ai/mcp/servers/S3096/tricut"><img src="https://img.shields.io/badge/Glama-MCP%20Server-0EA5E9?style=flat-square" alt="Glama MCP Server" /></a>
  <a href="https://www.tensorblock.co/mcp/servers/github-s3096-tricut-c4615aed"><img src="https://mcp-index.tensorblock.co/v1/servers/github-s3096-tricut-c4615aed/badge.svg" alt="Indexed on TensorBlock MCP Index" /></a>
</p>

<p>
  <strong>English</strong> ·
  <a href="README_CN.md">简体中文</a> ·
  <a href="https://s3096.github.io/tricut/playground/"><strong>Live WASM Playground</strong></a> ·
  <a href="https://s3096.github.io/tricut/radar/"><strong>Live MCP Radar</strong></a> ·
  <a href="https://s3096.github.io/tricut/">Interactive Demo</a> ·
  <a href="#what-is-tricut">What It Does</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#core-features">Features</a> ·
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

**Tricut** is an offline-first, single-binary Go security tool that protects your AI agent setup in five ways:

- **Audit before you open a repo (`tricut scan`)** — Zero-execution scan across **19+ AI ecosystems** (**119 detectors**) that maps cross-tool leak paths into a 5-tier attack graph and calculates the **1–2 smallest config edits** (`11.5 µs` exact Min-Cut) that break every chain.
- **Guard Claude Code & Cursor natively (`tricut hook`)** — One-line atomic installer (`tricut hook install --all --apply`) for Claude Code (`PreToolUse`/`PostToolUse`/`UserPromptSubmit`) and Cursor (`hooks.json v1`) with **zero proxy wrapping**, `<5 ms` latency, and **zero-plaintext SHA-256 cross-turn taint** blocking `.env` leaks, RCE, SSRF, and Lethal Trifecta smuggling (`7/7` self-tests).
- **Vet & fix safely (`tricut vet` / `tricut fix`)** — Gives a `SAFE / REVIEW / BLOCK` verdict on unknown skills or MCP servers before install, applies **22 rollback-safe patches** with diff previews, and signs Ed25519 lockfiles.
- **Firewall live MCP, LLM & A2A traffic (`tricut proxy` / `tricut run`)** — Sits between your AI agent and MCP/LLM tools to block hijacked commands, Base64/chunked secret smuggling, and unauthorized recipients, with decoy canaries, zero-secret credential handles, browser approval popups, and OS sandboxes (**80/80 red-team pass**).
- **Govern fleets & Shadow MCPs (`tricut hub` / `/#hub`)** — Optional zero-CGO control plane built directly into the main console's **Fleet Hub** tab (`tricut up` → `/#hub`) or run standalone (`tricut hub`) with pure-Go ACID WAL, multi-tenant RBAC, Shadow MCP inventory, drift alerts, and Ed25519-signed policy distribution.

<p align="center">
  <img src="docs/lethal-trifecta-en.svg" alt="Lethal Trifecta 5-Tier Attack Graph & Min-Cut Severance" width="100%" />
</p>

---

## Quick Start

> [!TIP]
> **Try without installing:** Paste any `mcp.json` or `SKILL.md` into the **[Browser Go-WASM Playground](https://s3096.github.io/tricut/playground/)** (runs the exact Go engine locally with zero uploads), or browse live security scores across 50 flagship repos on the **[Live MCP Security Radar](https://s3096.github.io/tricut/radar/)**.

### Install

```bash
# 1. Zero-install via npx (macOS / Linux / Windows, SHA-256 verified binary)
npx tricut scan --host

# 2. Homebrew (macOS & Linux)
brew install S3096/tap/tricut

# 3. One-line SHA-256 verified binary installer (macOS & Linux)
curl -fsSL https://raw.githubusercontent.com/S3096/tricut/main/scripts/install.sh | sh

# 4. Docker (multi-arch scratch image, 0 OS CVEs)
docker run --rm -v "$PWD":/repo ghcr.io/s3096/tricut scan --repo /repo

# 5. Go install (Go 1.24+), GitHub Action (`uses: S3096/tricut@v1`), or prebuilt zips
go install github.com/S3096/tricut/cmd/tricut@latest
# Releases (incl. VS Code .vsix): https://github.com/S3096/tricut/releases/tag/v1.2.1
```

### Run in 10 Seconds

```bash
tricut scan --host                    # Read-only audit of your local AI agents & MCP configs
tricut hook install --all --apply     # One-line native hooks for Claude Code & Cursor (zero proxy wrapping)
tricut hook test                      # Verify 7 live hook defenses incl. cross-turn Lethal Trifecta (<20 ms)
tricut up --demo                      # Launch local web console (press F for fullscreen graph, T for themes)
tricut redteam                        # Run 80 zero-risk in-memory attacks (<20 ms)
```

> [!NOTE]
> Prefer not to install globally? Run `make build` and invoke `./bin/tricut` instead (or `make uninstall` anytime).

---

## Screenshots

Defaults to English with instant **`EN / 中文`** switching, **Fullscreen Attack Graph (`F`)**, **`⌘K` Command Palette**, and **6 built-in themes (`T`)** — zero external CDNs.

<p align="center">
  <a href="https://s3096.github.io/tricut/">
    <img src="docs/screenshots/tricut-demo.gif" alt="Tricut Live Go-WASM Demo: 5-Tier Attack Graph, Exact Min-Cut Severance, Live .env vs README.md Firewall Sandbox, and 80/80 Red-Team Suite" width="100%" />
  </a>
  <br />
  <sub><strong>15-second live Go-WASM walkthrough:</strong> 40 Lethal Trifecta chains → 2-edit Min-Cut severance (Score 1 → 46) → real JSON-RPC <code>.env</code> <code>BLOCKED</code> vs <code>README.md</code> <code>ALLOWED</code> → 80/80 in-browser Red-Team suite (<a href="https://s3096.github.io/tricut/">try it live</a>).</sub>
</p>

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
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/redteam-wasm-sandbox.png" alt="Live Go WASM Red-Team Firewall Sandbox" width="100%" />
      <br /><strong>Live Go-WASM Red-Team Firewall Sandbox</strong><br />
      <sub>Mutate live JSON-RPC payloads · watch real Go WASM block/allow/redact</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/radar-dashboard.png" alt="Weekly Live MCP Security Radar across 50 Flagship Repos" width="100%" />
      <br /><strong>Live 50-Repo MCP Security Radar &amp; Comparator</strong><br />
      <sub>3.6M+ stars audited · 2-repo side-by-side compare · URL deep links</sub>
    </td>
  </tr>
</table>

<details>
<summary><strong>More views &amp; themes</strong> (Radar Drawer · Risk Heatmap · Light Mode · Cyber-SOC · Swiss Warm Paper)</summary>

<br />

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/radar-drawer.png" alt="Live MCP Security Radar Repo Inspection Drawer" width="100%" />
      <br /><strong>Radar Findings &amp; Repro Drawer</strong>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/dark-risk-heatmap.png" alt="Severity by Ecosystem Risk Heatmap" width="100%" />
      <br /><strong>Severity × Ecosystem Heatmap</strong>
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

## Core Features

Tricut closes the entire **Discover → Detect → Graph & Min-Cut → Vet & Harden → Defend Live → Govern & Prove** loop inside one zero-CGO Go binary.

<p align="center">
  <img src="docs/architecture-pipeline-en.svg" alt="Tricut End-to-End 5-Stage Security Architecture" width="100%" />
</p>

### 1. Multi-Ecosystem Static Audit & 4-Hop De-Obfuscation (`tricut scan`)

- **Zero-execution discovery across 19+ AI ecosystems**: Scans local repos (`--repo`), entire workstations (`--host`), or Git changes (`--staged` / `--since <ref>`) across Claude Code, Cursor, Windsurf, Zed Editor, Continue.dev, OpenCode, Codex, Gemini CLI, Hermes, `cc-switch`, DeepSeek Harness, WorkBuddy, Qwen, Kimi, K8s AI Pods, DevContainers, Dify/n8n workflows, Git hooks, and GitHub Actions without ever executing untrusted code.
- **119 detectors (73 bilingual YAML rules — 70 embedded core + 3 industry packs — and 46 deep analyzers)**: Detects 2025–2026 agent CVEs (`CVE-2025-54135`, `CVE-2025-59536`, `CVE-2026-25130`, `CVE-2026-25253`, `CVE-2026-35603`, `CVE-2026-41948`), Zed/Continue.dev auto-approve (`TRICUT-AGENT-018`), indirect prompt injection, invisible Unicode steganography, RAG/vector DB exposure, OAuth 2.1 token passthrough, browser MCP cookie theft, tool squatting, and persistent memory poisoning.
- **4-hop static de-obfuscation & reflection (`TRICUT-DEOBF-001/002`)**: Unfolds single-assignment constant folding, Base64/Hex/CharCode/reversed strings, and dynamic reflection (`__import__`/`getattr`, `globalThis`/`Function`, Java `Class.forName`) across Python, TS/JS, Go, Rust, and Java — elevating hidden sinks straight into attack-graph edges.
- **Wild-environment resilience**: Handles UTF-8 BOM, CRLF, and JSONC comments/trailing commas; surfaces explicit `Warnings` on broken configs or symlink cycles (no silent false-negatives); supports `TRICUT_CA_BUNDLE` corporate root CAs and PR diff-only gating so legacy debt never blocks new PRs.

### 2. 5-Tier Capability Attack Graph & 11.5 µs Exact Min-Cut (`tricut scan` / `tricut up`)

- **Compositional risk modeling**: Links *Untrusted Inputs → AI Agent Context → Tools/MCP/Hooks → Private Data → Exfil/RCE Egress* into a directed capability graph (`G = (V, E)`), catching cross-tool **Lethal Trifecta** chains even when every file individually has 0 CVEs.
- **Exact Minimum-Cut hardening (`11.5 µs`)**: Runs Branch-and-Bound / Chvátal hitting-set optimization to compress dozens of overlapping paths (e.g., 40 chains) down to the **1–2 smallest config edits** that sever 100% of paths at once.
- **Interactive graph analytics & 6-theme console (`tricut up`)**: Computes trust-boundary crossings, Brandes betweenness centrality, counterfactual edge impacts, and blast radius; includes **Fullscreen Studio (`F`)**, 4-step storyboard playback, quick subgraph queries, live What-If toggling, and vector SVG / 2× PNG export.

### 3. Pre-Install Vetting, Rollback-Safe Autofix & Supply-Chain Integrity (`vet` / `fix` / `lock`)

- **Pre-install safety gate (`tricut vet`)**: Evaluates untrusted local `SKILL.md` directories, individual files, or live remote HTTP MCP servers before installation and returns a clear `SAFE`, `REVIEW`, or `BLOCK` verdict.
- **22 deterministic autofixers with byte-exact rollback (`tricut fix` / `restore`)**: Previews line-level unified diffs, applies surgical `--min-cut` or full remediations, and saves snapshots so `tricut restore <id>` reverts cleanly anytime.
- **Ed25519 lockfiles, AI-BOM & SLSA attestations (`lock` / `bom` / `attest` / `bundle`)**: Pins SHA-256 hashes and inferred tool capabilities to detect silent MCP rug-pulls, exports CycloneDX 1.6 AI-BOMs (with real npm/PyPI/Go/Cargo PURLs), signs In-Toto v1 SLSA posture attestations, supports Ed25519-verified `tricut rules update`, and packs air-gapped `.tar.gz` auditor bundles.

### 4. Zero-Trust Runtime Firewall & Native IDE Hooks (`hook` / `proxy` / `wrap` / `run` / `llm-proxy`)

Static scanning catches misconfigurations before you start; **Native Hooks & Runtime Shield** sit directly inside your IDE lifecycle and live protocol boundary to stop indirect prompt injections, secret smuggling, and mid-session rug-pulls in milliseconds.

<p align="center">
  <img src="docs/runtime-shield-en.svg" alt="Tricut Zero-Trust Runtime Shield" width="100%" />
</p>

- **One-line native Claude Code & Cursor lifecycle hooks (`tricut hook`)**: Atomically installs into `~/.claude/settings.json` (`PreToolUse`, `PostToolUse`, `UserPromptSubmit`) and `~/.cursor/hooks.json` (`beforeShellExecution`, `beforeMCPExecution`, `beforeReadFile`, `afterMCPExecution`, `failClosed: true`) with `.tricut.bak` backups, full preservation of user-authored hooks, and surgical `uninstall`. Evaluates each hook in `<5 ms` (emitting empty `{}` on allow so native permission dialogs never break) while persisting **zero-plaintext SHA-256 session taint & IFC fingerprints** across hook invocations to block multi-turn Lethal Trifecta and Base64 secret smuggling (`7/7` self-tests via `tricut hook test`).
- **Dual-Label IFC & recipient-scope pinning (`TRICUT-RT-022`)**: Tracks Confidentiality × Integrity labels per session and fingerprints sensitive data across raw, Base64, Hex, URL-encoded, reversed, and 6-word prose shingles — stopping secret smuggling even through *allowed* tools like `send_email` or `http_post`, while enforcing `--allow-recipients` / `--allow-domains`.
- **Slow-drip & DNS-subdomain stego guard (`TRICUT-RT-023`)**: Reassembles chunked exfiltration fragments across sequential calls (per query, JSON field, and subdomain channel) and blocks high-entropy subdomain tunneling bursts.
- **Active Canary Traps (`RT-019`), Zero-Secret Broker (`RT-020`) & Intent Guard (`RT-021`)**: Plants `0600` decoy files (0% FPR session quarantine on first touch), replaces real secrets with `tricut://secret/*` handles injected strictly at allowlisted outbound hosts (with echo scrubbing), and pins user task intent (`--intent`) to block hijacked shell/write/email calls.
- **TOFU Rug-Pull pinning, ANSI/Arg-Injection guards & cross-call taint (`RT-009/015/016/017/018`)**: Fingerprints `tools/list` on handshake to catch mid-session tool mutations, strips terminal escape smuggling, blocks `find -exec` / `git --upload-pack` argument injection (`CVE-2026-25130`), and isolates prompt overrides in tool outputs.
- **HITL web approvals, OS kernel sandboxes, learned `--policy-file` & Ed25519 receipts**: Suspends risky tool calls for 1-click browser approval (`--policy approve`, fail-closed on timeout), enforces poison-resistant learned allowlists & workspace boundaries (`tricut policy-gen --from-audit` -> `--policy-file`, `TRICUT-RT-024`), wraps MCP servers in **macOS Seatbelt / Linux `bwrap` / Windows Job Objects (`winjob`) / Docker** (`tricut run`), redacts cloud LLM SSE streams & breaks runaway loops (`tricut llm-proxy`), and seals every action in SHA-256 hash chains + Ed25519 signed receipts (`tricut audit-verify`).

### 5. Red-Team Arena, Continuous Drift Watch & Diagnostics (`redteam` / `watch` / `doctor`)

- **80-scenario in-memory Red-Team Arena & Live Firewall Sandbox (`tricut redteam` / Web UI)**: Self-verifies static de-obfuscation, IFC smuggling, slow-drip, wild-environment parsing, Hub RBAC/signed policies, canary/broker/intent, LLM & A2A defenses in `<20 ms` (**80/80 pass**), and lets visitors edit/fire custom JSON-RPC, LLM, or A2A frames directly against the compiled Go engine (live Go WASM online or `POST /api/redteam/inspect` locally) with verbatim wire output & SHA-256 audit hashes.
- **Continuous rug-pull daemon & live terminal TUI (`tricut watch` / `probe` / `top`)**: Periodically probes live MCP servers for `tools/list` drift and dispatches alerts to Slack, Feishu, DingTalk, or WeCom, paired with a zero-dependency ANSI live dashboard (`tricut top`).
- **1-second doctor, offline encyclopedia & MCP self-audit (`doctor` / `explain` / `mcp-server`)**: Checks local protection readiness, `$PATH`, corporate proxies & custom Root CAs (`TRICUT_CA_BUNDLE`), looks up rule CVEs / OWASP ASI / MITRE ATLAS™ offline (`tricut explain`), and exposes Tricut itself as a read-only MCP server (`tricut mcp-server`).

### 6. Browser Go WASM Playground, Live Radar, Zero-CGO Hub & Compliance (`tricut hub` / `compliance`)

- **100% client-side Go WebAssembly Playground & Weekly 50-Repo Radar**: Runs the exact same Go scanner and Min-Cut solver (`tricut.wasm`) directly in Chrome/Safari/Firefox ([Live Playground](https://s3096.github.io/tricut/playground/)) with 5 presets and zero uploads, paired with the automated **[Live MCP Security Radar](https://s3096.github.io/tricut/radar/)** benchmarking 50 flagship repos with 2-repo side-by-side comparison and reproducible local scan commands.
- **Zero-CGO Enterprise Fleet Hub (`tricut hub` & unified `/#hub` tab)**: Built right into the main console (`tricut up` → **Fleet Hub** tab, with `/hub` redirecting seamlessly to `/#hub`, node/Shadow MCP detail drawers, live SSE, CSV export, and `/metrics`), or deployed standalone (`tricut hub`) as a central team server ingesting workstation snapshots via `tricut scan --host --push-hub <url>`. Powered by a pure-Go SHA-256 checksummed ACID WAL + atomic `fsync`/`rename` snapshots (no external SQLite/Postgres), multi-tenant Org/Team RBAC (`--rbac-config`), fail-closed non-loopback auth, per-org hash-chained admin audit logs, Ed25519-signed policy distribution (`tricut hub pull-policy`), and fleet drift alerts.
- **Evidence-backed 7-framework compliance (`tricut compliance`)**: Maps real findings and runtime evidence (with SHA-256 attestation digests) across **NIST AI RMF, ISO/IEC 42001, EU AI Act, SOC 2 AI, China MLPS/TC260-003, OWASP ASI01–ASI10, and MITRE ATLAS™**, plus executive CISO briefs and ArcSight CEF / OTel OTLP exports.

---

## Supported Ecosystems (19+)

| Group | Ecosystems |
| :--- | :--- |
| **Global Coding Agents** | Claude Code, Cursor, Windsurf, Zed Editor, Continue.dev, VS Code Copilot, Cline, Trae, Kiro, Codex CLI, Gemini CLI / Antigravity |
| **2026 CLI Agents** | OpenCode, Block Goose, Aider, OpenHands, Roo Code, `cc-switch`, NousResearch `hermes-agent`, OpenClaw |
| **Chinese Native Agents** | DeepSeek Harness (`dsh` / `cordis.patch.yml`), Tencent WorkBuddy & CodeBuddy, Alibaba Qwen Code / Qoder / Lingma, Moonshot Kimi Code CLI |
| **Platforms & MCP SDKs** | Coze, FastGPT, Cherry Studio, Chatbox, Dify, n8n, LangChain, LangGraph, CrewAI, AutoGen, FastMCP, Python / TS / Go / Rust / Java MCP SDKs |
| **Cloud, CI & Protocols** | Kubernetes AI Pods, Docker / DevContainers, GitHub Actions, Git Hooks, A2A (`.well-known/agent.json`), `SKILL.md` & Agent Memory |

<details>
<summary><strong>Exact adapters &amp; discovered config artifacts</strong></summary>

| Adapter | Discovered Files &amp; Checks |
| :--- | :--- |
| `claudecode` | `~/.claude.json`, `.claude/settings(.local).json`, `.mcp.json`, `CLAUDE.md` (`CVE-2025-59536`, `CVE-2026-21852`) |
| `cursor`, `windsurf`, `ide-extras`, `zed`, `continue` | `.cursor/mcp.json`, `.cursorrules`, `.cursor/rules/*.mdc`, `.windsurf/mcp_config.json`, `.zed/settings.json` (`context_servers`), `.continue/config.{yaml,json}`, `.continue/mcpServers/*.yaml`, `.vscode/mcp.json`, `.cline/`, `.trae/`, `.kiro/` (`CVE-2025-54135`) |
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

### 2. One-Line Native Claude Code & Cursor Hooks (`tricut hook`)

```bash
# Preview first (dry-run by default), then atomically install (creates .tricut.bak, preserves user hooks)
tricut hook install --all
tricut hook install --all --apply

# Or install project-local (.claude/ & .cursor/) hooks + fast .git/hooks/pre-commit gate
tricut hook install --all --scope project --apply
tricut hook install --git --apply

# Check active hook coverage & run 7 live self-tests (incl. cross-turn Lethal Trifecta & Base64 IFC)
tricut hook status
tricut hook test

# Surgically remove Tricut-managed hooks anytime without touching your own hooks
tricut hook uninstall --all --apply
```

### 3. Protect a Live Workstation (`canary` + `wrap` + `up`)

```bash
# Plant a 0%-FPR decoy canary and verify session quarantine
tricut canary init --plant-dir . --name prod-decoy && tricut canary test

# Wrap all stdio MCP servers behind Tricut HITL approvals (revert via `tricut unwrap --apply`)
tricut wrap --repo . --policy approve \
  --audit-log .tricut/proxy-audit.jsonl --approval-file .tricut/approvals.json --apply

# Open the live web console connected to the proxy stream & approval queue
tricut up --repo . --proxy-log .tricut/proxy-audit.jsonl --approval-file .tricut/approvals.json
```

### 4. Kernel Sandbox + Zero-Secret Proxy (`run` / `proxy`)

```bash
# Launch an MCP server inside OS sandbox (Seatbelt / bwrap / WinJob / Docker) + Layer-7 firewall
tricut run --sandbox auto --policy approve -- npx -y @modelcontextprotocol/server-filesystem@1.0.0 .

# Learn a poison-resistant least-privilege policy from daily audit traffic & enforce live
tricut policy-gen --repo . --from-audit .tricut/proxy-audit.jsonl --simulate-audit .tricut/proxy-audit.jsonl
tricut policy-gen --repo . --from-audit .tricut/proxy-audit.jsonl -o .tricut/policy.yaml
tricut run --sandbox auto --policy-file .tricut/policy.yaml -- npx -y @modelcontextprotocol/server-filesystem@1.0.0 .

# Or run with Intent Alignment + Zero-Secret Credential Broker + Ed25519 Action Receipts
tricut proxy --policy strict \
  --intent "Summarize README.md read-only" \
  --secret-broker "GITHUB_TOKEN=GITHUB_TOKEN@api.github.com" \
  --allow-recipients "team@example.com" \
  -- npx -y @modelcontextprotocol/server-filesystem@1.0.0 .
```

### 5. Pre-Install Vetting & MCP Self-Audit

```bash
tricut vet ./downloaded-skill-or-mcp-url   # SAFE / REVIEW / BLOCK before install
tricut explain TRICUT-RT-022               # Offline CVE / OWASP ASI / MITRE ATLAS lookup
tricut doctor --repo .                     # 1-second workstation & corporate proxy/CA check
tricut mcp-server --print-config           # Let your AI agent audit itself (read-only MCP)
```

> **MCP Server Listing ([Glama](https://glama.ai/mcp/servers/S3096/tricut)):** Tricut ships a built-in read-only stdio MCP server (`npx -y tricut mcp-server` or `tricut mcp-server`) exposing 4 local auditing tools (`tricut_scan`, `tricut_explain_mincut`, `tricut_verify_lockfile`, `tricut_preview_fix`). On its [Glama MCP Server page](https://glama.ai/mcp/servers/S3096/tricut), you can browse the server's tools, inspect its quality/license score, and test it online using [MCP Inspector](https://glama.ai/mcp/inspector) before installing.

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
tricut scan --host --push-hub http://hub-host:8787 --hub-key "$TRICUT_HUB_KEY"
tricut hub pull-policy --hub http://hub-host:8787 --pubkey .tricut/keys/hub.pub -o .tricut/policy.yaml
```

</details>

---

## Real-World Benchmarks

Zero-execution empirical audit across **50 flagship GitHub AI Agent & MCP repositories** (**3,604,777 stars · 10,690 production assets**), locally reproducible via `make all && make bench`:

- **0 crashes · 0 panics** across 10,690 real assets (including 40,330-file `n8n-io/n8n` in `8.6 s`), **`1,497 ms` median wall-time**.
- **0.0% FPR** on 47 hardened benign fixtures, self-scan (`100/100 Grade A`), and 6 clean flagship repos (`anthropics/skills`, `open-webui`, `aider`, `Qwen-Agent`, `mcp-server-cloudflare`, `fastmcp`).
- **5 of 50 repos (10%)** had **0 single-file CVEs yet active cross-tool Lethal Trifecta chains** (`cc-switch`, `goose`, `github-mcp-server`, `serena`, `dify-official-plugins`).
- **81.5% statement coverage** under `go test -race` across 53 Go packages (Ubuntu, macOS & Windows CI green) · **33 native Go fuzzers (0 crashes)** · **80/80 Red-Team & 7/7 Native Hook pass**.

| Highlighted Repo (of 50) | Stars | Time | Assets | Findings | Trifecta | Min-Cut | Score | Signal |
| :--- | ---: | ---: | ---: | ---: | ---: | :---: | :---: | :--- |
| `NousResearch/hermes-agent` | 276k | 6.7 s | 280 | 25 | 40 | 1 | 9 (F) | `curl \| bash` skills, skip-perms, host net |
| `n8n-io/n8n` *(40,330 files)* | 215k | 8.6 s | 1,025 | 80 | 40 | 1 | 1 (F) | Webhook RCE templates, `privileged: true`, GHA |
| `anthropics/skills` | 212k | 482 ms | 22 | **0** | 0 | 0 | **100 (A)** | Clean (`0.0% FPR`) |
| `farion1231/cc-switch` | 164k | 2.4 s | 60 | **0** | 5 | 1 | 70 (C) | **0 single-file CVEs**, cross-tool Trifecta |
| `langgenius/dify` | 164k | 4.4 s | 157 | 11 | 40 | 1 | 29 (F) | `CVE-2026-41948`, unauth Milvus, `DOCKER-001` |
| `langchain-ai/langchain` | 151k | 5.0 s | 1,642 | 1 | 20 | 1 | 51 (D) | 1 real GHA PR-title injection across 1,642 assets |

> Interactive leaderboard: **[Live 50-Repo MCP Security Radar](https://s3096.github.io/tricut/radar/)** · Full 50-repo table with exact Commit SHAs: **[docs/STATE_OF_MCP_SECURITY.md](docs/STATE_OF_MCP_SECURITY.md)** · Full benchmark suite: **[docs/BENCHMARK_REPORT.md](docs/BENCHMARK_REPORT.md)**.

<details>
<summary><strong>Micro-benchmarks</strong> (<code>darwin/arm64</code>)</summary>

| Metric | Result | Practical Impact |
| :--- | ---: | :--- |
| Declarative YAML Rule Engine (`73` rules) | **69.5 µs** | >14,300 assets/sec per core |
| 5-Tier Graph + Centrality + Exact Min-Cut | **11.5 µs** | Instant live What-If toggling in UI |
| Native Hook Eval (`tricut hook eval`) | **<5 ms** | Invisible latency on Claude Code & Cursor calls |
| Multi-Ecosystem Audit (42 assets, 40 chains) | **15.4 ms** | Instant IDE save-on-scan |
| 1,000-File Monorepo Scan | **37.6 ms** | Painless pre-commit & CI gating |
| Browser Go WASM Playground (`tricut.wasm`) | **27–66 ms** | Native Go engine inside Chrome |

</details>

---

## Comparison

| Capability | Traditional SAST / Linters | MCP Point Scanners | **Tricut** |
| :--- | :---: | :---: | :---: |
| 19+ Global, 2026 CLI & Chinese AI Ecosystems | Partial | MCP only | **Native** |
| 5-Tier Attack Graph & Exact Min-Cut (`11.5 µs`) | ❌ | ❌ | **✅ (20:1 compression)** |
| One-Line Claude Code & Cursor Native Hooks (Cross-Turn Taint) | ❌ | Manual wrappers | **✅ (`<5 ms`, zero-plaintext SHA-256)** |
| 4-Hop De-Obfuscation & Reflection → Graph Elevation | Partial | ❌ | **✅ (5 languages)** |
| Runtime IFC Anti-Smuggling & Slow-Drip Reassembly | ❌ | ❌ | **✅ (`RT-022/023`)** |
| Canary Traps, Zero-Secret Broker & Intent Guard | ❌ | ❌ | **✅ (`RT-019/020/021`)** |
| OS Sandbox + HITL Approvals + Zero-CGO Fleet Hub | ❌ | ❌ | **✅ (Built-in)** |
| Browser WASM Playground & Minimal Footprint | ❌ | Node/Python | **✅ (2 Go deps · 0 CDN)** |

---

## Command Reference

Start with these **10 core commands**:

| Pillar | Command | Purpose |
| :--- | :--- | :--- |
| **Scan & Graph** | `tricut scan` | Zero-execution audit (`--repo` / `--host` / `--staged` / `--since`); JSON, SARIF, HTML, Mermaid, DOT, AI-BOM |
| **Scan & Graph** | `tricut up` | Single-port 6-theme web console (`--demo`): fullscreen graph, heatmap, compliance, live shield & hub |
| **Scan & Graph** | `tricut explain` | Offline bilingual lookup for rule CVEs, OWASP ASI, MITRE ATLAS™ & remediations |
| **Vet & Harden** | `tricut vet` | Pre-install `SAFE / REVIEW / BLOCK` gate for local skills or remote HTTP MCP servers |
| **Vet & Harden** | `tricut fix` / `restore` | 22 deterministic autofixers (incl. `--min-cut`) with diff preview & byte-exact snapshot rollback |
| **Vet & Harden** | `tricut lock` / `verify` | Ed25519-signed SHA-256 + capability lockfile catching silent MCP rug-pulls |
| **Defend Live** | `tricut hook` | One-line native Claude Code & Cursor hooks (`install`/`uninstall`/`status`/`eval`/`test`) with cross-turn taint (`<5 ms`) |
| **Defend Live** | `tricut proxy` / `wrap` | Zero-trust stdio/HTTP MCP firewall (IFC, slow-drip, canary, zero-secret broker, intent, HITL, receipts) |
| **Defend Live** | `tricut run` | Launch any MCP server inside Seatbelt / `bwrap` / Windows `winjob` / Docker + Layer-7 `tricut proxy` |
| **Defend Live** | `tricut redteam` | Run 80 zero-risk in-memory attacks across static, runtime & hub defenses (`80/80`) |

<details>
<summary><strong>All 23 extended enterprise, governance &amp; CI/CD commands</strong></summary>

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
| `tricut policy-gen` | Synthesize (`--from-audit`) & replay-simulate (`--simulate-audit`) least-privilege `--policy-file` allowlists |
| `tricut bom` | CycloneDX 1.6 AI-BOM with real npm/PyPI/Go/Cargo PURLs & attack-graph dependencies |
| `tricut audit-verify` | Verify SHA-256 hash chains & Ed25519 receipts; export ArcSight CEF & OTel OTLP/JSON |
| `tricut doctor` | 1-second workstation, PATH, proxy & custom root CA (`TRICUT_CA_BUNDLE`) check |
| `tricut sandbox` | Generate standalone Seatbelt, Bubblewrap, Windows Job Object (`winjob`), or read-only Docker profiles |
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
| **Live 50-Repo MCP Security Radar** | [s3096.github.io/tricut/radar](https://s3096.github.io/tricut/radar/) | [开源 MCP 安全雷达榜](https://s3096.github.io/tricut/radar/) |
| **Interactive Console & Red-Team Demo** | [s3096.github.io/tricut](https://s3096.github.io/tricut/) | [在线交互控制台](https://s3096.github.io/tricut/) |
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
- **Zero-Plaintext Hook State** — Native IDE hooks persist only SHA-256 secret digests and 6-word shingle hashes inside `0600` TTL-pruned session files; raw credentials and file contents are never written to disk.
- **Minimal Supply Chain** — Only 2 direct Go dependencies (`spf13/cobra`, `gopkg.in/yaml.v3`), zero CGO, loopback-only CSRF + Origin-hardened web consoles.

---

## Contributors

Thanks to everyone helping secure the AI agent & MCP ecosystem — new rules, adapters, and fixes are always welcome ([Contributing Guide](CONTRIBUTING.md) · [Good First Issues](docs/GOOD_FIRST_ISSUES.md)):

<a href="https://github.com/S3096/tricut/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=S3096/tricut" alt="Tricut Contributors" />
</a>

---

## Star History

<a href="https://www.star-history.com/#s3096/tricut&Date">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=s3096/tricut&type=Date&theme=dark" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/svg?repos=s3096/tricut&type=Date" />
   <img alt="Star History Chart" src="https://api.star-history.com/svg?repos=s3096/tricut&type=Date" />
 </picture>
</a>

---

## License

[Apache License 2.0](LICENSE) — built with zero runtime bloat so the tool guarding your AI agents never becomes your next supply-chain risk.
