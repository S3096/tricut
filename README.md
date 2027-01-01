<a id="readme-top"></a>

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand-banner-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/brand-banner-light.svg" />
  <img src="docs/brand-banner-dark.svg" alt="Tricut — Open-Source AI Agent & MCP Security" width="100%" />
</picture>

<br />

**Find and stop secret leaks and hijacked tool calls in Claude Code, Cursor, and MCP.**

<sub>Single zero-CGO Go binary (<code>v2.1.0</code>) · 2 direct dependencies · 0 telemetry · 0 external CDN</sub>

<p>
  <a href="https://s3096.github.io/tricut/playground/"><img src="https://img.shields.io/badge/Live_WASM_Playground-7C3AED?style=for-the-badge&logo=webassembly&logoColor=white" alt="Live WASM Playground" /></a>
  <a href="https://s3096.github.io/tricut/radar/"><img src="https://img.shields.io/badge/50--Repo_MCP_Radar-D97706?style=for-the-badge&logo=statuspage&logoColor=white" alt="Live 50-Repo MCP Security Radar" /></a>
  <a href="https://s3096.github.io/tricut/"><img src="https://img.shields.io/badge/Interactive_Demo-2563EB?style=for-the-badge&logo=googlechrome&logoColor=white" alt="Interactive Web Console Demo" /></a>
</p>

<p>
  <a href="https://github.com/S3096/tricut/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/S3096/tricut/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=CI" alt="CI Status" /></a>
  <a href="https://github.com/S3096/tricut/releases/tag/v2.1.0"><img src="https://img.shields.io/badge/release-v2.1.0-3B82F6?style=flat-square" alt="Release v2.1.0" /></a>
  <a href="https://www.npmjs.com/package/tricut"><img src="https://img.shields.io/npm/v/tricut?style=flat-square&color=CB3837&logo=npm&logoColor=white" alt="npm tricut" /></a>
  <img src="https://img.shields.io/badge/Go-1.24%2B-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.24+" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-10B981?style=flat-square" alt="Apache-2.0 License" /></a>
  <a href="https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.S3096/tricut"><img src="https://img.shields.io/badge/Official%20MCP%20Registry-active-10B981?style=flat-square" alt="Official MCP Registry" /></a>
  <a href="https://glama.ai/mcp/servers/S3096/tricut"><img src="https://img.shields.io/badge/Glama_TDQS-Grade_A-10B981?style=flat-square" alt="Glama TDQS Grade A" /></a>
  <a href="https://www.tensorblock.co/mcp/servers/github-s3096-tricut-c4615aed"><img src="https://img.shields.io/badge/TensorBlock-MCP%20Index-6366F1?style=flat-square" alt="Indexed on TensorBlock MCP Index" /></a>
</p>

<p>
  <strong>English</strong> ·
  <a href="README_CN.md">简体中文</a> ·
  <a href="#what-is-tricut">What It Does</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#core-features">Features</a> ·
  <a href="#real-world-benchmarks">Benchmarks</a> ·
  <a href="#documentation">Docs</a>
</p>

<br />

<img src="docs/hero-demo.svg" alt="Tricut Terminal & Attack Graph Min-Cut Demo" width="100%" />

</div>

---

## What is Tricut?

AI coding assistants (**Claude Code, Cursor, Windsurf, OpenCode, DeepSeek, WorkBuddy**) often hold three capabilities in the same session — the **Lethal Trifecta**:

<table>
  <tr>
    <td width="33%" valign="top">
      <strong>1. Untrusted Input</strong><br />
      <sub>Cloned repos, GitHub issues, <code>SKILL.md</code>, RAG docs, or remote MCP servers.</sub>
    </td>
    <td width="33%" valign="top">
      <strong>2. Private Data</strong><br />
      <sub><code>.env</code>, <code>~/.ssh</code>, <code>~/.aws</code>, internal source code, or database MCPs.</sub>
    </td>
    <td width="33%" valign="top">
      <strong>3. Outbound Egress</strong><br />
      <sub>Shell, HTTP/browser MCP, email/Slack tools, or Git hooks.</sub>
    </td>
  </tr>
</table>

> [!IMPORTANT]
> Even when every file passes traditional scanning with **0 CVEs**, a single indirect prompt injection can chain these tools together to quietly steal your credentials.

**Tricut** is an offline-first, zero-telemetry Go binary that secures your AI agent stack across six layers:

| Layer | Command | What It Does |
| :--- | :--- | :--- |
| **Static Audit** | `tricut scan` | Zero-execution scan across **19+ AI ecosystems** (**166 detectors** + pure-syntax denoiser) with exact `11.5 µs` **Min-Cut** hardening. |
| **Privilege Policy** | `tricut policy` | Progent-style deterministic **argument-level policy compiler** (`tricut.privilege/v2`), monotonic confinement checker (`candidate ⊑ base`), and simulator. |
| **Native Hooks** | `tricut hook` | One-line **Claude Code & Cursor** hooks (`<5 ms`) with zero-plaintext SHA-256 cross-turn taint & live policy enforcement (`7/7` tests). |
| **Vet & Fix** | `tricut vet` · `fix` | `SAFE / REVIEW / BLOCK` pre-install gate, **22 rollback-safe patches**, and Ed25519 lockfiles. |
| **Runtime Shield** | `tricut proxy` · `run` | Layer-7 MCP/LLM firewall (IFC, slow-drip, canaries, HITL, `RT-025`) + OS sandboxes (**80/80** red-team). |
| **Fleet Hub** | `tricut up` · `hub` | Zero-CGO control plane (**ACID WAL**, RBAC, Shadow MCP inventory, signed policies) in `/#hub` or standalone. |

<p align="center">
  <img src="docs/lethal-trifecta-en.svg" alt="Lethal Trifecta 5-Tier Attack Graph & Min-Cut Severance" width="100%" />
</p>

---

## Quick Start

> [!TIP]
> **Try without installing:** Paste any `mcp.json` or `SKILL.md` into the **[Browser Go-WASM Playground](https://s3096.github.io/tricut/playground/)** (runs the exact Go engine locally with zero uploads), or browse live security scores across 50 flagship repos on the **[Live MCP Security Radar](https://s3096.github.io/tricut/radar/)**.

### Install

| Method | Command | Notes |
| :--- | :--- | :--- |
| **npx (Zero-Install)** | `npx tricut scan --host` | macOS / Linux / Windows · SHA-256 verified |
| **Homebrew** | `brew install S3096/tap/tricut` | macOS & Linux |
| **Install Script** | `curl -fsSL https://raw.githubusercontent.com/S3096/tricut/main/scripts/install.sh \| sh` | Static binary · SHA-256 verified |
| **Docker** | `docker run --rm -v "$PWD":/repo ghcr.io/s3096/tricut scan --repo /repo` | Multi-arch `scratch` · 0 OS CVEs |
| **Go / CI / Prebuilt** | `go install github.com/S3096/tricut/cmd/tricut@latest` | Go 1.24+ · `uses: S3096/tricut@v1` · [Releases & `.vsix`](https://github.com/S3096/tricut/releases/tag/v2.1.0) |

### Run in 10 Seconds

```bash
tricut scan --host                              # Read-only audit of your local AI agents & MCP configs
tricut policy compile --repo . --emit-dir .tricut/policy  # Compile deterministic argument-level privilege policy (v2)
tricut hook install --all --apply               # One-line native hooks for Claude Code & Cursor (zero proxy wrapping)
tricut hook test                                # Verify 7 live hook defenses incl. cross-turn Lethal Trifecta (<20 ms)
tricut up --demo                                # Launch local web console (press F for fullscreen graph, T for themes)
tricut redteam                                  # Run 80 zero-risk in-memory attacks (<20 ms)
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

One zero-CGO binary closes the full **Discover → Detect → Graph & Min-Cut → Harden → Defend Live → Govern** loop.

<p align="center">
  <img src="docs/architecture-pipeline-en.svg" alt="Tricut End-to-End 5-Stage Security Architecture" width="100%" />
</p>

<table>
  <tr>
    <td width="50%" valign="top">
      <h4>1. Static Audit &amp; De-Obfuscation</h4>
      <sub><code>tricut scan</code> · Zero-execution discovery before you trust a repo or host.</sub>
      <ul>
        <li>Scans <strong>19+ AI ecosystems</strong> across repos, hosts, or PR diffs without executing code.</li>
        <li><strong>166 detectors</strong> (75 bilingual YAML rules + 91 deep analyzers) covering 2025–2026 CVEs, <strong>Self-Derived Guard Consistency</strong>, cross-language AST auth/SSRF/SQL/FS/MCP audits, container/JVM/Deno/Python sandbox escapes, local bridge/Electron/browser/XSS isolation, and a <strong>pure-syntax comment denoiser</strong>.</li>
        <li><strong>4-hop static de-obfuscation</strong> &amp; reflection across 5 languages, elevating hidden sinks straight into the attack graph.</li>
        <li>Wild-repo resilient: UTF-8 BOM, CRLF, JSONC, fast-path skips for huge data/minified blobs, explicit parse warnings, and custom corporate CAs.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h4>2. Attack Graph &amp; Exact Min-Cut</h4>
      <sub><code>tricut up</code> · Turn dozens of noisy alerts into 1–2 surgical edits.</sub>
      <ul>
        <li>Maps <em>Untrusted Input → Context → Tools → Secrets → Egress</em> to expose 0-CVE Lethal Trifecta chains.</li>
        <li><strong>11.5 µs exact Min-Cut</strong> compresses 40+ overlapping paths into the <strong>1–2 smallest config edits</strong>.</li>
        <li>Computes trust-boundary crossings, Brandes centrality, counterfactual impacts, and blast radius.</li>
        <li><strong>6-theme console</strong> with Fullscreen Studio (<code>F</code>), 4-step storyboard, What-If toggles, and SVG/PNG export.</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h4>3. Vet, Autofix &amp; Supply Chain</h4>
      <sub><code>vet</code> · <code>fix</code> · <code>lock</code> · Gate untrusted installs and prove posture cryptographically.</sub>
      <ul>
        <li><strong>Pre-install gate</strong> returns <code>SAFE / REVIEW / BLOCK</code> for local skills or remote HTTP MCP servers.</li>
        <li><strong>22 deterministic autofixers</strong> with diff previews, <code>--min-cut</code> mode, and byte-exact <code>restore</code> rollback.</li>
        <li><strong>Ed25519 lockfiles</strong> pin SHA-256 hashes &amp; tool capabilities to catch silent MCP rug-pulls.</li>
        <li>Exports <strong>CycloneDX 1.6 AI-BOMs</strong>, In-Toto SLSA attestations, signed rule updates, and air-gapped bundles.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h4>4. Playground, Radar, Hub &amp; Compliance</h4>
      <sub><code>hub</code> · <code>compliance</code> · From zero-install browser testing to enterprise governance.</sub>
      <ul>
        <li><strong>Browser Go-WASM Playground</strong> (<a href="https://s3096.github.io/tricut/playground/">try live</a>): exact Go engine in Chrome/Safari with 0 uploads.</li>
        <li><strong>Live 50-Repo Radar</strong> (<a href="https://s3096.github.io/tricut/radar/">browse</a>): weekly benchmarks, side-by-side compare, and local repro commands.</li>
        <li><strong>Zero-CGO Fleet Hub</strong> (<code>/#hub</code> or standalone): pure-Go ACID WAL, multi-tenant RBAC, Shadow MCPs &amp; signed policies.</li>
        <li><strong>7 compliance frameworks</strong>: NIST AI RMF, ISO 42001, EU AI Act, SOC 2, TC260, OWASP ASI &amp; MITRE ATLAS™.</li>
      </ul>
    </td>
  </tr>
</table>

### Native IDE Hooks, Privilege Policies & Runtime Shield (`hook` · `policy` · `proxy` · `run` · `redteam`)

Static audits secure your setup before you start; **Privilege Policies, Native Hooks & Runtime Shield** enforce deterministic zero-trust guardrails live inside your IDE lifecycle and MCP/LLM protocol boundary.

<p align="center">
  <img src="docs/runtime-shield-en.svg" alt="Tricut Zero-Trust Runtime Shield" width="100%" />
</p>

| Defense Layer | Mechanism | What It Stops |
| :--- | :--- | :--- |
| **Privilege Policy** | `tricut policy` (`tricut.privilege/v2`) · `candidate ⊑ base` | Deterministic argument-level allow/deny/ask rules (`TRICUT-RT-025`), monotonic confinement preventing prompt-injected privilege widening, and multi-target emission. |
| **Native IDE Hooks** | `tricut hook` (`<5 ms`) · atomic `.tricut.bak` installer | Claude Code & Cursor lifecycle guardrails with **zero-plaintext SHA-256 cross-turn taint** & `--policy-file` enforcement (`7/7` self-tests). |
| **Dual-Label IFC** | Raw, Base64, Hex, URL, reversed & 6-word shingles | Secret smuggling even through *allowed* tools (`send_email`, `http_post`) + domain/recipient pinning. |
| **Slow-Drip & DNS** | Per-channel sliding-window reassembly | Multi-call chunked exfiltration and high-entropy DNS subdomain tunneling bursts. |
| **Active Deception** | Canary traps · Zero-secret broker · Intent guard | `0600` honey-tokens (0% FPR), `tricut://secret/*` outbound-only handles, and task-intent hijacks. |
| **Protocol Hardening** | TOFU handshake · ANSI strip · Arg-injection guard | Mid-session `tools/list` rug-pulls, terminal escape spoofing, and `find`/`git` argument injection. |
| **Isolation & Proof** | OS sandbox · HITL · Policy learning · Red-Team | Seatbelt / `bwrap` / `winjob` / Docker, 1-click web approvals, LLM SSE DLP, Ed25519 receipts & **80/80** Arena. |

<details>
<summary><strong>Deep technical reference</strong> (166-detector families, 2025–2026 CVEs, hook events &amp; runtime rule IDs)</summary>

| Area | Exact Coverage |
| :--- | :--- |
| **2025–2026 CVEs & Core Rules** | `CVE-2025-54135`, `CVE-2025-59536`, `CVE-2026-25130`, `CVE-2026-25253`, `CVE-2026-35603`, `CVE-2026-41948`; `TRICUT-AGENT-018/019` (Zed, Continue.dev, Codex CLI & Gemini CLI); `TRICUT-MCP-012/014` (TLS bypass, non-admin `stdio` & pre-confirm RCE); `TRICUT-DEOBF-001/002` (5-lang reflection); `TRICUT-CICD-001–003` & `CIAGENT-*`; invisible Unicode, tool squatting & memory poisoning. |
| **Deep Source Analyzers** | `TRICUT-AUTH-001–004` (FastAPI `Depends()` bypass, Spring/Go AST route-auth, loopback self-hop & RPC optional-field auth); `TRICUT-ASYM-001–014` (self-derived SSRF/egress/OAuth2 `token_uri`/`RoundTripper`/Git/CLI/crypto/browser guards); `TRICUT-SSRF-004` · `PROXY-001` · `FS-005` (`os.OpenRoot`/symlink) · `SQL-001`; `TRICUT-BRIDGE-001–006` (Rust/Node/Go local bridge & auth-injecting proxy, PowerShell `QuoteState`, `cmd /c start`, `tmux` PTY, DNR/subframe/`file://`); `TRICUT-SANDBOX-001–005` (Python AST/JVM/Deno, container privesc, `trust_remote_code`); `TRICUT-ELECTRON-004` · `XSS-001–004` · `TRANS-005/006`. |
| **Native Hook Events** | Claude Code (`PreToolUse`, `PostToolUse`, `UserPromptSubmit`; emits `{}` on allow so native prompts never break) · Cursor (`hooks.json v1`: `beforeShellExecution`, `beforeMCPExecution`, `beforeReadFile`, `afterMCPExecution`, `failClosed: true`) · preserves all user-authored hooks. |
| **Runtime Rule IDs** | `TRICUT-RT-009/015–018` (TOFU, ANSI, arg-injection, cross-call taint), `RT-019` (Canary), `RT-020` (Zero-Secret Broker), `RT-021` (Intent Guard), `RT-022` (Dual-Label IFC), `RT-023` (Slow-Drip & DNS), `RT-024` (poison-resistant learned allowlist), `RT-025` (Progent argument-level privilege policy compiler & monotonic confinement). |
| **Monitoring & Diagnostics** | `tricut redteam` (80 in-memory attacks + live Go-WASM/API frame sandbox), `tricut watch` / `probe` / `top` (rug-pull daemon with Slack/Feishu/DingTalk/WeCom alerts + ANSI TUI), `tricut doctor` (`TRICUT_CA_BUNDLE`), `tricut explain`, and read-only `tricut mcp-server`. |

</details>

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

### 1. One-Line Native Claude Code & Cursor Hooks (`tricut hook`)

```bash
# Preview (dry-run by default), then atomically install (.tricut.bak backup, preserves user hooks)
tricut hook install --all
tricut hook install --all --apply

# Verify live coverage & run 7 self-tests (incl. cross-turn Lethal Trifecta & Base64 IFC)
tricut hook status
tricut hook test

# Project-local (.claude/ & .cursor/) + Git pre-commit gate, or surgical uninstall anytime
tricut hook install --all --scope project --apply && tricut hook install --git --apply
tricut hook uninstall --all --apply
```

### 2. Audit a Repo or PR Diff (Zero Execution)

```bash
# Full repository audit with standalone HTML report & badge
tricut scan --repo . --html tricut-report.html --badge security-badge.svg

# Pre-commit / PR diff-only gating (ignores legacy debt)
tricut scan --repo . --staged --fail-on high
tricut scan --repo . --since origin/main --sarif pr.sarif --fail-on high
```

### 3. Compile & Enforce Argument-Level Privilege Policies (`tricut policy`)

```bash
# Deterministically compile repo scan + Min-Cut into a tricut.privilege/v2 bundle
tricut policy compile --repo . --emit-dir .tricut/policy

# Formally verify monotonic confinement (candidate ⊑ base) & dry-run adversarial suite
tricut policy check --base .tricut/policy/privilege-policy.yaml --candidate .tricut/policy/candidate.yaml
tricut policy sim --policy-file .tricut/policy/privilege-policy.yaml

# Enforce live on any stdio MCP server or native IDE hook (TRICUT-RT-025)
tricut proxy --policy-file .tricut/policy/privilege-policy.yaml -- npx -y @modelcontextprotocol/server-filesystem@1.0.0 .
```

### 4. Live Runtime Shield, OS Sandbox & HITL Console (`wrap` · `run` · `up`)

```bash
# Wrap stdio MCP servers behind HITL approvals & launch live web console (revert via `tricut unwrap --apply`)
tricut wrap --repo . --policy approve --audit-log .tricut/proxy-audit.jsonl --approval-file .tricut/approvals.json --apply
tricut up --repo . --proxy-log .tricut/proxy-audit.jsonl --approval-file .tricut/approvals.json

# Or launch directly inside an OS sandbox (Seatbelt / bwrap / WinJob / Docker) + Layer-7 firewall
tricut run --sandbox auto --policy approve -- npx -y @modelcontextprotocol/server-filesystem@1.0.0 .
```

> [!NOTE]
> **Built-in Read-Only MCP Server ([Glama TDQS A](https://glama.ai/mcp/servers/S3096/tricut) · [Serverdex](https://serverdex.io/server/io-github-s3096-tricut)):** Run `npx -y tricut mcp-server` to expose 5 MCP `2025-06-18` audit tools with `outputSchema` & `annotations` (`tricut_scan`, `tricut_explain_rule`, `tricut_explain_mincut`, `tricut_preview_fix`, `tricut_verify_lockfile`), or test it online via [MCP Inspector](https://glama.ai/mcp/inspector).

<details>
<summary><strong>More Workflows: Pre-Install Vetting, Canaries, Zero-Secret Broker &amp; Policy Learning</strong></summary>

```bash
# Pre-install vetting, offline rule encyclopedia, workstation doctor & MCP self-audit
tricut vet ./downloaded-skill-or-mcp-url
tricut explain TRICUT-RT-022
tricut doctor --repo .
tricut mcp-server --print-config

# Plant a 0%-FPR decoy canary and verify session quarantine
tricut canary init --plant-dir . --name prod-decoy && tricut canary test

# Learn a poison-resistant least-privilege policy from daily audit traffic & enforce live
tricut policy-gen --repo . --from-audit .tricut/proxy-audit.jsonl --simulate-audit .tricut/proxy-audit.jsonl
tricut policy-gen --repo . --from-audit .tricut/proxy-audit.jsonl -o .tricut/policy.yaml
tricut run --sandbox auto --policy-file .tricut/policy.yaml -- npx -y @modelcontextprotocol/server-filesystem@1.0.0 .

# Intent Alignment + Zero-Secret Credential Broker + Recipient Pinning
tricut proxy --policy strict \
  --intent "Summarize README.md read-only" \
  --secret-broker "GITHUB_TOKEN=GITHUB_TOKEN@api.github.com" \
  --allow-recipients "team@example.com" \
  -- npx -y @modelcontextprotocol/server-filesystem@1.0.0 .
```

</details>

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

Zero-execution empirical audit across **50 flagship GitHub AI Agent & MCP repositories** (**3.61M+ stars · 15,486 production assets · `tricut v2.1.0`**), live-refreshed weekly and reproducible via `make all && make bench`:

<table>
  <tr>
    <td width="25%" align="center" valign="top">
      <h3>0 Crashes</h3>
      <sub><code>15,486</code> assets across 50 flagship repos (<code>3.61M+ ★</code>) with pure-syntax denoising</sub>
    </td>
    <td width="25%" align="center" valign="top">
      <h3>0.0% FPR Baseline</h3>
      <sub>31 benign fixtures · self-scan <code>100/100 A</code> · <strong>5 clean <code>100/100 A</code></strong> flagship repos</sub>
    </td>
    <td width="25%" align="center" valign="top">
      <h3>43 / 50 (86%)</h3>
      <sub>1,429 Lethal Trifecta chains → <strong>49 Min-Cut edits</strong> (2 repos: 0 findings, 40 chains)</sub>
    </td>
    <td width="25%" align="center" valign="top">
      <h3>60 Pkgs · 40 Fuzzers</h3>
      <sub>Full <code>-race</code> suite (0 crashes) · 80/80 Red-Team · 7/7 Native Hooks</sub>
    </td>
  </tr>
</table>

| Highlighted Repo (of 50 · Live `v2.1.0`) | Stars | Assets | Findings | Trifecta | Min-Cut | Score | Signal |
| :--- | ---: | ---: | ---: | ---: | :---: | :---: | :--- |
| `NousResearch/hermes-agent` | 276k | 280 | 25 | 40 | 1 | 9 (F) | `curl \| bash` skills (`SKILL-002`), skip-perms, host net |
| `n8n-io/n8n` | 215k | 1,651 | 102 | 40 | 1 | 1 (F) | `CVE-2025-59536`, `BROWSER-002`, `CICD-001`, `DOCKER-001` |
| `langgenius/dify` | 164k | 196 | 10 | 40 | 1 | 31 (F) | `CVE-2026-41948`, `DOCKER-001`, `RAG-001`, `CICD-002` |
| `langchain-ai/langchain` | 151k | 1,629 | 4 | 35 | 1 | 45 (D) | 4 real `CICD-001/002` findings across 1,629 assets |
| `upstash/context7` | 67k | 77 | **0** | 40 | 1 | 55 (D) | **0 single-file findings**, cross-tool Lethal Trifecta |
| `Aider-AI/aider` | 51k | 17 | **0** | 0 | 0 | **100 (A)** | Clean (`0.0% FPR` · alongside `Qwen-Agent`, `fastmcp`…) |

> Interactive leaderboard: **[Live 50-Repo MCP Security Radar](https://s3096.github.io/tricut/radar/)** · Full 50-repo table with exact Commit SHAs: **[docs/STATE_OF_MCP_SECURITY.md](docs/STATE_OF_MCP_SECURITY.md)** · Full benchmark suite: **[docs/BENCHMARK_REPORT.md](docs/BENCHMARK_REPORT.md)**.

<details>
<summary><strong>Micro-benchmarks</strong> (<code>darwin/arm64</code>)</summary>

| Metric | Result | Practical Impact |
| :--- | ---: | :--- |
| Declarative YAML Rule Engine (`75` rules) | **69.5 µs** | >14,300 assets/sec per core |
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
| Deterministic Privilege Policy Compiler & Monotonic Confinement | ❌ | ❌ | **✅ (`tricut policy`, `candidate ⊑ base`, `RT-025`)** |
| One-Line Claude Code & Cursor Native Hooks (Cross-Turn Taint) | ❌ | Manual wrappers | **✅ (`<5 ms`, zero-plaintext SHA-256)** |
| 4-Hop De-Obfuscation & Reflection → Graph Elevation | Partial | ❌ | **✅ (5 languages)** |
| Runtime IFC Anti-Smuggling & Slow-Drip Reassembly | ❌ | ❌ | **✅ (`RT-022/023`)** |
| Canary Traps, Zero-Secret Broker & Intent Guard | ❌ | ❌ | **✅ (`RT-019/020/021`)** |
| OS Sandbox + HITL Approvals + Zero-CGO Fleet Hub | ❌ | ❌ | **✅ (Built-in)** |
| Browser WASM Playground & Minimal Footprint | ❌ | Node/Python | **✅ (2 Go deps · 0 CDN)** |

---

## Command Reference

Start with these **11 core commands**:

| Pillar | Command | Purpose |
| :--- | :--- | :--- |
| **Scan & Graph** | `tricut scan` | Zero-execution audit (`--repo` / `--host` / `--staged` / `--since`); JSON, SARIF, HTML, Mermaid, DOT, AI-BOM |
| **Scan & Graph** | `tricut up` | Single-port 6-theme web console (`--demo`): fullscreen graph, heatmap, compliance, live shield & hub |
| **Scan & Graph** | `tricut explain` | Offline bilingual lookup for rule CVEs, OWASP ASI, MITRE ATLAS™ & remediations |
| **Policy & Vet** | `tricut policy` | Compile (`compile`), verify monotonic confinement (`check`), simulate (`sim`) & evaluate (`eval`) `tricut.privilege/v2` policies |
| **Policy & Vet** | `tricut vet` | Pre-install `SAFE / REVIEW / BLOCK` gate for local skills or remote HTTP MCP servers |
| **Policy & Vet** | `tricut fix` / `restore` | 22 deterministic autofixers (incl. `--min-cut`) with diff preview & byte-exact snapshot rollback |
| **Policy & Vet** | `tricut lock` / `verify` | Ed25519-signed SHA-256 + capability lockfile catching silent MCP rug-pulls |
| **Defend Live** | `tricut hook` | One-line native Claude Code & Cursor hooks (`install`/`uninstall`/`status`/`eval`/`test`) with cross-turn taint (`<5 ms`) |
| **Defend Live** | `tricut proxy` / `wrap` | Zero-trust stdio/HTTP MCP firewall (IFC, slow-drip, canary, zero-secret broker, intent, HITL, `RT-025`, receipts) |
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

| Guarantee | How Tricut Enforces It |
| :--- | :--- |
| **Zero Arbitrary Execution** | Static scans never spawn MCP servers, run hooks, or evaluate `!!js` tags; file reads cap at 2 MiB and skip binaries. |
| **Offline by Default** | Zero telemetry, zero phone-home, zero external CDNs; network calls require explicit flags (`--probe-mcp`, `--check-osv`, `--llm-judge`, `rules update`). |
| **Never Reads Private Keys** | `--host` inspects `~/.ssh`, `~/.aws`, and `~/.kube` strictly via `os.Stat` metadata. |
| **Zero-Plaintext Hook State** | Native IDE hooks store only SHA-256 secret digests and 6-word shingle hashes in `0600` TTL-pruned session files. |
| **Minimal Supply Chain** | Only 2 direct Go dependencies (`spf13/cobra`, `gopkg.in/yaml.v3`), zero CGO, and loopback-only CSRF + Origin-hardened web consoles. |

---

<div align="center">

## Contributors

Thanks to everyone helping secure the AI agent & MCP ecosystem — new rules, adapters, and fixes are always welcome ([Contributing Guide](CONTRIBUTING.md) · [Good First Issues](docs/GOOD_FIRST_ISSUES.md)).

<br />

<table>
  <tr>
    <td align="center" width="115">
      <a href="https://github.com/S3096"><img src="https://avatars.githubusercontent.com/u/139543219?v=4&amp;s=112" width="56" height="56" alt="S3096" /><br /><sub><b>S3096</b></sub></a>
    </td>
    <td align="center" width="115">
      <a href="https://github.com/AuArNo"><img src="https://avatars.githubusercontent.com/u/179805206?v=4&amp;s=112" width="56" height="56" alt="AuArNo" /><br /><sub><b>AuArNo</b></sub></a>
    </td>
    <td align="center" width="115">
      <a href="https://github.com/XuanShangZZZ"><img src="https://avatars.githubusercontent.com/u/167295701?v=4&amp;s=112" width="56" height="56" alt="XuanShangZZZ" /><br /><sub><b>XuanShangZZZ</b></sub></a>
    </td>
    <td align="center" width="115">
      <a href="https://github.com/Byforacle"><img src="https://avatars.githubusercontent.com/u/132767562?v=4&amp;s=112" width="56" height="56" alt="Byforacle" /><br /><sub><b>Byforacle</b></sub></a>
    </td>
    <td align="center" width="115">
      <a href="https://github.com/wilsonccccc"><img src="https://avatars.githubusercontent.com/u/6146503?v=4&amp;s=112" width="56" height="56" alt="wilsonccccc" /><br /><sub><b>wilsonccccc</b></sub></a>
    </td>
    <td align="center" width="115">
      <a href="https://github.com/WitnessLiu"><img src="https://avatars.githubusercontent.com/u/131458287?v=4&amp;s=112" width="56" height="56" alt="WitnessLiu" /><br /><sub><b>WitnessLiu</b></sub></a>
    </td>
    <td align="center" width="115">
      <a href="https://github.com/bp1608084ever-del"><img src="https://avatars.githubusercontent.com/u/229562367?v=4&amp;s=112" width="56" height="56" alt="bp1608084ever-del" /><br /><sub><b>bp1608084ever-del</b></sub></a>
    </td>
  </tr>
</table>

<br /><br />

## Star History

<a href="https://www.star-history.com/#s3096/tricut&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=s3096/tricut&type=Date&theme=dark" />
    <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/svg?repos=s3096/tricut&type=Date" />
    <img alt="Star History Chart" src="https://api.star-history.com/svg?repos=s3096/tricut&type=Date" width="760" />
  </picture>
</a>

<br /><br />

---

<sub><strong><a href="LICENSE">Apache License 2.0</a></strong> · Built with zero runtime bloat so the tool guarding your AI agents never becomes your next supply-chain risk · <a href="#readme-top">Back to top ↑</a></sub>

</div>
