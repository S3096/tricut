<a id="readme-top"></a>

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand-banner-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/brand-banner-light.svg" />
  <img src="docs/brand-banner-dark.svg" alt="Tricut — Open-Source AI Agent & MCP Security" width="100%" />
</picture>

<br />

### Stop secret leaks and hijacked tool calls in Claude Code, Cursor, and MCP.

<sub>Zero-CGO Go binary (<code>v2.1.0</code>) · 2 Go dependencies · Offline by default · 0 telemetry</sub>

<p>
  <a href="https://s3096.github.io/tricut/playground/"><img src="https://img.shields.io/badge/Try_WASM_Playground-7C3AED?style=for-the-badge&logo=webassembly&logoColor=white" alt="Try WASM Playground" /></a>
  <a href="https://s3096.github.io/tricut/radar/"><img src="https://img.shields.io/badge/50--Repo_Security_Radar-D97706?style=for-the-badge&logo=statuspage&logoColor=white" alt="50-Repo Security Radar" /></a>
  <a href="https://s3096.github.io/tricut/"><img src="https://img.shields.io/badge/Interactive_Console-2563EB?style=for-the-badge&logo=googlechrome&logoColor=white" alt="Interactive Console" /></a>
</p>

<p>
  <a href="https://github.com/S3096/tricut/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/S3096/tricut/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=CI" alt="CI Status" /></a>
  <a href="https://github.com/S3096/tricut/releases/tag/v2.1.0"><img src="https://img.shields.io/badge/release-v2.1.0-3B82F6?style=flat-square" alt="Release v2.1.0" /></a>
  <a href="https://www.npmjs.com/package/tricut"><img src="https://img.shields.io/npm/v/tricut?style=flat-square&color=CB3837&logo=npm&logoColor=white" alt="npm tricut" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-10B981?style=flat-square" alt="Apache-2.0 License" /></a>
  <a href="https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.S3096/tricut"><img src="https://img.shields.io/badge/MCP_Registry-active-10B981?style=flat-square" alt="Official MCP Registry" /></a>
  <a href="https://glama.ai/mcp/servers/S3096/tricut"><img src="https://img.shields.io/badge/Glama_TDQS-Grade_A-10B981?style=flat-square" alt="Glama TDQS Grade A" /></a>
</p>

<p>
  <strong>English</strong> ·
  <a href="README_CN.md">简体中文</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#see-it-in-action">Demo</a> ·
  <a href="#how-tricut-works">How It Works</a> ·
  <a href="#real-world-benchmarks">Benchmarks</a> ·
  <a href="#documentation">Docs</a>
</p>

<br />

<img src="docs/hero-demo.svg" alt="Tricut Terminal & Attack Graph Min-Cut Demo" width="100%" />

</div>

---

## Why Tricut?

AI coding assistants (**Claude Code, Cursor, Windsurf, Codex, OpenCode, DeepSeek**) often combine three capabilities in one session — the **Lethal Trifecta**:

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
> Even when every file passes traditional scanning with **0 CVEs**, one indirect prompt injection can chain these tools together to quietly steal your credentials.

<p align="center">
  <img src="docs/lethal-trifecta-en.svg" alt="Lethal Trifecta 5-Tier Attack Graph & Min-Cut Severance" width="100%" />
</p>

**Tricut breaks that chain end-to-end in a single offline Go binary:**
- **Find hidden paths** across 19+ AI ecosystems (`166` detectors) and compute the **1–2 smallest Min-Cut fixes** in `11.5 µs`.
- **Compile strict policies** (`tricut policy`) into argument-level allow/deny rules that prompt injection can never widen.
- **Enforce live** via native Claude Code & Cursor hooks (`<5 ms`), Layer-7 MCP/LLM firewalls, and OS sandboxes (`80/80` red-team).

---

## Quick Start

### Install

| Method | Command |
| :--- | :--- |
| **Homebrew** *(macOS & Linux)* | `brew install S3096/tap/tricut` |
| **npx** *(Zero-install · SHA-256 verified)* | `npx tricut scan --host` |
| **Install Script** *(Static binary)* | `curl -fsSL https://raw.githubusercontent.com/S3096/tricut/main/scripts/install.sh \| sh` |
| **Docker** *(Multi-arch `scratch` · 0 OS CVEs)* | `docker run --rm -v "$PWD":/repo ghcr.io/s3096/tricut scan --repo /repo` |

<sub>Also available via `go install github.com/S3096/tricut/cmd/tricut@latest` (Go 1.24+), GitHub Action `uses: S3096/tricut@v1`, and [Prebuilt Releases & `.vsix`](https://github.com/S3096/tricut/releases/tag/v2.1.0).</sub>

### Try in 10 Seconds

```bash
tricut scan --host                    # 1. Read-only audit of your local AI agents & MCP configs
tricut hook install --all --apply     # 2. Protect Claude Code & Cursor with <5ms native hooks
tricut up --demo                      # 3. Explore the 5-tier attack graph & Min-Cut simulator
```

> [!TIP]
> **No install required:** Paste any `mcp.json` or `SKILL.md` into the **[Browser Go-WASM Playground](https://s3096.github.io/tricut/playground/)** (runs locally in your browser with zero uploads), or browse scores across 50 flagship repos on the **[Live MCP Security Radar](https://s3096.github.io/tricut/radar/)**.

---

## See It in Action

Bilingual **`EN / 中文`** web console with **Fullscreen Attack Graph (`F`)**, **`⌘K` Command Palette**, and **6 themes (`T`)** — zero external CDNs.

<p align="center">
  <a href="https://s3096.github.io/tricut/">
    <img src="docs/screenshots/tricut-demo.gif" alt="Tricut 15-Second Live Go-WASM Demo" width="100%" />
  </a>
  <br />
  <sub><strong>15-second walkthrough:</strong> 40 Lethal Trifecta chains → 2-edit Min-Cut fix → live <code>.env</code> <code>BLOCKED</code> vs <code>README.md</code> <code>ALLOWED</code> → 80/80 in-browser Red-Team (<a href="https://s3096.github.io/tricut/">try live</a>).</sub>
</p>

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/dark-fullscreen-graph.png" alt="Fullscreen 5-Tier Attack Graph Studio" width="100%" />
      <br /><strong>Fullscreen Attack Graph (<code>F</code>)</strong><br />
      <sub>4-step attack playback · subgraphs · minimap</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/wasm-playground.png" alt="Browser Go WebAssembly Playground" width="100%" />
      <br /><strong>Browser Go-WASM Playground</strong><br />
      <sub>Exact Go engine (<code>tricut.wasm</code>) · 0 backend uploads</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/dark-mincut-simulator.png" alt="Min-Cut What-If Hardening Simulator" width="100%" />
      <br /><strong>Min-Cut What-If Simulator</strong><br />
      <sub>Toggle 2 config edits to cut 40/40 cross-tool chains</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/radar-dashboard.png" alt="Live 50-Repo MCP Security Radar" width="100%" />
      <br /><strong>Live 50-Repo MCP Security Radar</strong><br />
      <sub>3.61M+ stars audited · side-by-side compare · deep links</sub>
    </td>
  </tr>
</table>

<details>
<summary><strong>More screenshots &amp; themes</strong> (Runtime HITL · Red-Team Sandbox · Radar Drawer · Risk Heatmap · Cyber-SOC · Warm Paper)</summary>

<br />

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/dark-runtime-shield-hitl.png" alt="Runtime Shield & HITL Approvals" width="100%" />
      <br /><strong>Runtime Shield &amp; HITL Approvals</strong>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/redteam-wasm-sandbox.png" alt="Live Go-WASM Red-Team Firewall Sandbox" width="100%" />
      <br /><strong>Live Go-WASM Red-Team Firewall Sandbox</strong>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/radar-drawer.png" alt="Radar Findings & Repro Drawer" width="100%" />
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
      <br /><strong>Cyber-SOC Matrix Theme</strong>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/editorial-paper-theme.png" alt="Swiss Warm Paper Theme" width="100%" />
      <br /><strong>Swiss Warm Paper (Print / Executive)</strong>
    </td>
  </tr>
</table>

</details>

---

## How Tricut Works

One zero-CGO binary closes the full **Discover → Audit & Min-Cut → Compile Policy → Guard Live → Govern** loop.

<p align="center">
  <img src="docs/architecture-pipeline-en.svg" alt="Tricut End-to-End 5-Stage Security Architecture" width="100%" />
</p>

<table>
  <tr>
    <td width="50%" valign="top">
      <h4>1. Static Audit &amp; Exact Min-Cut</h4>
      <sub><code>tricut scan</code> · <code>tricut up</code></sub>
      <ul>
        <li><strong>Zero-execution scans</strong> across 19+ AI ecosystems (repos, hosts, or PR diffs).</li>
        <li><strong>166 detectors</strong> (75 YAML + 91 deep analyzers) with a pure-syntax comment denoiser.</li>
        <li><strong>4-hop de-obfuscation</strong> across 5 languages elevates hidden sinks into the attack graph.</li>
        <li><strong>11.5 µs exact Min-Cut</strong> compresses 40+ overlapping paths into 1–2 minimal edits.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h4>2. Privilege Policy Compiler</h4>
      <sub><code>tricut policy</code> · <code>TRICUT-RT-025</code></sub>
      <ul>
        <li>Compiles scan + Min-Cut output into deterministic <code>tricut.privilege/v2</code> argument rules.</li>
        <li><strong>Monotonic confinement</strong> (<code>candidate ⊑ base</code>) proves injections can never widen access.</li>
        <li>Built-in adversarial simulator (<code>policy sim</code>) and single-call evaluator (<code>policy eval</code>).</li>
        <li>Enforces live across <code>tricut proxy</code>, native IDE hooks, and Browser WASM.</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h4>3. Native IDE Hooks &amp; Runtime Shield</h4>
      <sub><code>hook</code> · <code>proxy</code> · <code>run</code> · <code>redteam</code></sub>
      <ul>
        <li><strong>One-line Claude Code &amp; Cursor hooks</strong> (<code>&lt;5 ms</code>) with zero-plaintext SHA-256 cross-turn taint.</li>
        <li><strong>Dual-Label IFC &amp; Slow-Drip</strong> catch Base64/Hex/chunked smuggling even via allowed tools.</li>
        <li><strong>Active deception</strong>: 0%-FPR canary traps, zero-secret broker, and task-intent guardrails.</li>
        <li><strong>OS sandboxes + HITL</strong>: Seatbelt, <code>bwrap</code>, <code>winjob</code>, Docker, web approvals &amp; 80/80 red-team.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h4>4. Supply Chain, WASM &amp; Fleet Hub</h4>
      <sub><code>vet</code> · <code>fix</code> · <code>lock</code> · <code>hub</code></sub>
      <ul>
        <li><strong>Pre-install gate</strong> (<code>SAFE / REVIEW / BLOCK</code>) for skills, repos, and remote MCP servers.</li>
        <li><strong>22 rollback-safe autofixers</strong> plus Ed25519 lockfiles catching silent MCP rug-pulls.</li>
        <li><strong>Zero-CGO Fleet Hub</strong>: pure-Go ACID WAL, multi-tenant RBAC, and signed policy rollout.</li>
        <li>Exports <strong>SARIF 2.1.0</strong>, <strong>CycloneDX 1.6 AI-BOM</strong>, SLSA attestations &amp; 7 compliance mappings.</li>
      </ul>
    </td>
  </tr>
</table>

<p align="center">
  <img src="docs/runtime-shield-en.svg" alt="Tricut Zero-Trust Runtime Shield" width="100%" />
</p>

<details>
<summary><strong>Full technical coverage</strong> (166-detector families, 2025–2026 CVEs, hook events &amp; runtime rule IDs)</summary>

| Area | Coverage |
| :--- | :--- |
| **2025–2026 CVEs & YAML Rules** | `CVE-2025-54135`, `CVE-2025-59536`, `CVE-2026-25130`, `CVE-2026-25253`, `CVE-2026-35603`, `CVE-2026-41948`; `TRICUT-AGENT-018/019` (Zed, Continue.dev, Codex, Gemini); `TRICUT-MCP-012/014`; `TRICUT-DEOBF-001/002`; `TRICUT-CICD-001–003` & `CIAGENT-*`; invisible Unicode, tool squatting & memory poisoning. |
| **Deep Source Analyzers (91)** | `TRICUT-AUTH-001–004` (FastAPI `Depends()` bypass, Spring/Go AST route auth, loopback self-hop & RPC role bypass); `TRICUT-ASYM-001–014` (self-derived SSRF, Go OAuth2 `token_uri`/`RoundTripper`, Git/CLI/crypto/browser guards); `TRICUT-SSRF-004` · `PROXY-001` · `FS-005` (`os.OpenRoot`/symlink) · `SQL-001`; `TRICUT-BRIDGE-001–006` (local bridges, PowerShell `QuoteState`, `cmd /c start`, `tmux` PTY, DNR/subframe/`file://`); `TRICUT-SANDBOX-001–005` (Python AST/JVM/Deno, container privesc, `trust_remote_code`); `TRICUT-ELECTRON-004` · `XSS-001–004` · `TRANS-005/006`. |
| **Native Hook Events** | Claude Code (`PreToolUse`, `PostToolUse`, `UserPromptSubmit`; returns `{}` on allow) · Cursor (`hooks.json v1`: `beforeShellExecution`, `beforeMCPExecution`, `beforeReadFile`, `afterMCPExecution`, `failClosed: true`) · preserves existing user hooks with `.tricut.bak` backup. |
| **Runtime Rule IDs** | `TRICUT-RT-009/015–018` (TOFU, ANSI, arg-injection, cross-call taint), `RT-019` (Canary), `RT-020` (Zero-Secret Broker), `RT-021` (Intent Guard), `RT-022` (Dual-Label IFC), `RT-023` (Slow-Drip & DNS), `RT-024` (poison-resistant learned allowlist), `RT-025` (Progent argument-level privilege policy compiler). |

</details>

---

## Common Workflows

#### 1. Protect Claude Code & Cursor (`tricut hook`)

```bash
tricut hook install --all --apply     # Atomic install with .tricut.bak backup (preserves user hooks)
tricut hook test                      # Verify 7 live defenses incl. cross-turn Lethal Trifecta (<20 ms)
tricut hook uninstall --all --apply   # Cleanly revert anytime
```

#### 2. Audit a Repo or Gate PR Diffs (`tricut scan`)

```bash
tricut scan --repo . --html tricut-report.html --badge security-badge.svg
tricut scan --repo . --since origin/main --sarif pr.sarif --fail-on high   # Diff-only PR gate
```

#### 3. Compile & Enforce Privilege Policies (`tricut policy`)

```bash
tricut policy compile --repo . --emit-dir .tricut/policy
tricut policy check --base .tricut/policy/privilege-policy.yaml --candidate .tricut/policy/candidate.yaml
tricut policy sim --policy-file .tricut/policy/privilege-policy.yaml
tricut proxy --policy-file .tricut/policy/privilege-policy.yaml -- npx -y @modelcontextprotocol/server-filesystem@1.0.0 .
```

#### 4. Wrap MCP Servers Behind HITL & OS Sandboxes (`wrap` · `run` · `up`)

```bash
tricut run --sandbox auto --policy approve -- npx -y @modelcontextprotocol/server-filesystem@1.0.0 .
tricut wrap --repo . --policy approve --audit-log .tricut/proxy-audit.jsonl --approval-file .tricut/approvals.json --apply
tricut up --repo . --proxy-log .tricut/proxy-audit.jsonl --approval-file .tricut/approvals.json
```

> [!NOTE]
> **Built-in Read-Only MCP Server ([Glama TDQS A](https://glama.ai/mcp/servers/S3096/tricut) · [Serverdex](https://serverdex.io/server/io-github-s3096-tricut) · [TensorBlock](https://www.tensorblock.co/mcp/servers/github-s3096-tricut-c4615aed)):** Run `npx -y tricut mcp-server` to expose 5 MCP `2025-06-18` self-audit tools (`tricut_scan`, `tricut_explain_rule`, `tricut_explain_mincut`, `tricut_preview_fix`, `tricut_verify_lockfile`), or test online via [MCP Inspector](https://glama.ai/mcp/inspector).

<details>
<summary><strong>More recipes</strong> (Pre-install vetting · Canaries · Zero-secret broker · Min-Cut autofix · Ed25519 lockfiles · Fleet Hub)</summary>

```bash
# Vet untrusted skills/MCP URLs, inspect rules & verify workstation setup
tricut vet ./downloaded-skill-or-mcp-url
tricut explain TRICUT-RT-025
tricut doctor --repo .

# Plant a 0%-FPR decoy canary & verify session quarantine
tricut canary init --plant-dir . --name prod-decoy && tricut canary test

# Intent Alignment + Zero-Secret Broker + Recipient Pinning
tricut proxy --policy strict \
  --intent "Summarize README.md read-only" \
  --secret-broker "GITHUB_TOKEN=GITHUB_TOKEN@api.github.com" \
  --allow-recipients "team@example.com" \
  -- npx -y @modelcontextprotocol/server-filesystem@1.0.0 .

# Surgical Min-Cut autofix (rollback anytime via `tricut restore <id>`)
tricut fix --repo . --min-cut --apply

# Ed25519 lockfile, CycloneDX 1.6 AI-BOM, SLSA attestation & air-gapped bundle
tricut lock --keygen .tricut/keys
tricut lock --repo . --sign --key .tricut/keys/tricut-lock.key -o tricut.lock.json
tricut verify --repo . --lock tricut.lock.json --pubkey .tricut/keys/tricut-lock.pub
tricut bom --repo . -o ai-bom.cdx.json
tricut attest --repo . --key-dir .tricut/keys --out posture.intoto.json
tricut bundle --repo . --out tricut-auditor-bundle.tar.gz

# Zero-CGO Enterprise Fleet Control Plane
tricut hub --data-dir .tricut/hub-data --rbac-config rbac.yaml --listen 0.0.0.0:8787
tricut scan --host --push-hub http://hub-host:8787 --hub-key "$TRICUT_HUB_KEY"
```

</details>

---

## Real-World Benchmarks

Live zero-execution audit across **50 flagship GitHub AI Agent & MCP repositories** (**3.61M+ stars · 15,486 assets · `tricut v2.1.0`**), refreshed weekly and reproducible via `make all && make bench`.

<table>
  <tr>
    <td width="25%" align="center" valign="top">
      <h3>0 Crashes</h3>
      <sub>15,486 assets across 50 flagship repos</sub>
    </td>
    <td width="25%" align="center" valign="top">
      <h3>0.0% FPR</h3>
      <sub>31 benign fixtures · 5 clean <code>100/100 A</code> repos</sub>
    </td>
    <td width="25%" align="center" valign="top">
      <h3>43 / 50 (86%)</h3>
      <sub>1,429 Trifecta chains → 49 Min-Cut edits</sub>
    </td>
    <td width="25%" align="center" valign="top">
      <h3>60 Pkgs · 40 Fuzzers</h3>
      <sub>Full <code>-race</code> · 80/80 Red-Team · 7/7 Hooks</sub>
    </td>
  </tr>
</table>

| Highlighted Repo (Live `v2.1.0`) | Stars | Assets | Findings | Trifecta | Min-Cut | Score | Key Signal |
| :--- | ---: | ---: | ---: | ---: | :---: | :---: | :--- |
| `NousResearch/hermes-agent` | 276k | 280 | 25 | 40 | 1 | 9 (F) | `curl \| bash` skills, skip-perms, host net |
| `n8n-io/n8n` | 215k | 1,651 | 102 | 40 | 1 | 1 (F) | `CVE-2025-59536`, `BROWSER-002`, `CICD-001`, `DOCKER-001` |
| `langgenius/dify` | 164k | 196 | 10 | 40 | 1 | 31 (F) | `CVE-2026-41948`, `DOCKER-001`, `RAG-001`, `CICD-002` |
| `langchain-ai/langchain` | 151k | 1,629 | 4 | 35 | 1 | 45 (D) | 4 real `CICD-001/002` issues across 1,629 assets |
| `upstash/context7` | 67k | 77 | **0** | 40 | 1 | 55 (D) | **0 single-file findings**, cross-tool Lethal Trifecta |
| `Aider-AI/aider` | 51k | 17 | **0** | 0 | 0 | **100 (A)** | Clean (`0.0% FPR` · alongside `Qwen-Agent`, `fastmcp`…) |

> Browse all 50 repos live: **[MCP Security Radar](https://s3096.github.io/tricut/radar/)** · Commit-pinned table: **[STATE_OF_MCP_SECURITY.md](docs/STATE_OF_MCP_SECURITY.md)** · Methodology: **[BENCHMARK_REPORT.md](docs/BENCHMARK_REPORT.md)**.

<details>
<summary><strong>Micro-benchmarks</strong> (<code>darwin/arm64</code>)</summary>

| Workload | Latency | Takeaway |
| :--- | ---: | :--- |
| YAML Rule Engine (75 rules) | **69.5 µs** | >14,300 assets/sec per core |
| 5-Tier Graph + Exact Min-Cut | **11.5 µs** | Instant What-If toggling in UI |
| Native Hook Eval (`tricut hook eval`) | **<5 ms** | Invisible latency in Claude Code & Cursor |
| Multi-Ecosystem Audit (42 assets, 40 chains) | **15.4 ms** | Instant IDE save-on-scan |
| 1,000-File Monorepo Scan | **37.6 ms** | Painless pre-commit & CI gating |
| Browser Go-WASM Playground (`tricut.wasm`) | **27–66 ms** | Native Go engine inside Chrome/Safari |

</details>

---

## How Tricut Compares

| Capability | Traditional SAST | MCP Point Scanners | **Tricut** |
| :--- | :---: | :---: | :---: |
| 19+ Global, CLI & Chinese AI Ecosystems | Partial | MCP only | **Native** |
| 5-Tier Attack Graph & Exact Min-Cut (`11.5 µs`) | ❌ | ❌ | **✅ (20:1 cut)** |
| Privilege Policy Compiler & Monotonic Confinement | ❌ | ❌ | **✅ (`tricut policy`, `RT-025`)** |
| Native Claude Code & Cursor Hooks (`<5 ms`) | ❌ | Manual wrappers | **✅ (Zero-plaintext taint)** |
| 4-Hop De-Obfuscation + Live IFC & Slow-Drip | Partial | ❌ | **✅ (`RT-022/023`)** |
| OS Sandbox, HITL Approvals & Zero-CGO Fleet Hub | ❌ | ❌ | **✅ (Built-in)** |
| Browser WASM Playground & Supply-Chain Footprint | ❌ | Node/Python | **✅ (2 Go deps · 0 CDN)** |

---

## Supported Ecosystems (19+)

| Category | Ecosystems |
| :--- | :--- |
| **Coding Agents & IDEs** | Claude Code, Cursor, Windsurf, Zed, Continue.dev, VS Code Copilot, Cline, Trae, Kiro, Codex CLI, Gemini CLI / Antigravity |
| **CLI & Local Agents** | OpenCode, Goose, Aider, OpenHands, Roo Code, `cc-switch`, `hermes-agent`, OpenClaw |
| **Chinese AI Agents** | DeepSeek Harness (`dsh`), Tencent WorkBuddy & CodeBuddy, Alibaba Qwen Code / Qoder / Lingma, Kimi Code CLI |
| **Platforms & Protocols** | Coze, FastGPT, Cherry Studio, Dify, n8n, LangChain, CrewAI, AutoGen, FastMCP, Python/TS/Go/Rust/Java MCP SDKs, K8s, Docker, GitHub Actions, A2A |

<details>
<summary><strong>Discovered config files &amp; adapters</strong></summary>

| Adapter | Discovered Artifacts |
| :--- | :--- |
| `claudecode` | `~/.claude.json`, `.claude/settings(.local).json`, `.mcp.json`, `CLAUDE.md` |
| `cursor`, `windsurf`, `zed`, `continue`, `ide-extras` | `.cursor/mcp.json`, `.cursorrules`, `.cursor/rules/*.mdc`, `.windsurf/mcp_config.json`, `.zed/settings.json`, `.continue/config.{yaml,json}`, `.vscode/mcp.json`, `.cline/`, `.trae/`, `.kiro/` |
| `nextgen-agents` | `opencode.json`, `.goosehints`, `.aider.conf.yml`, `.openhands/config.toml`, `.roomodes`, `.cc-switch/config.json`, `.hermes/config.yaml` |
| `cn-agents` | `~/.dsh/profiles/*/cordis.patch.yml`, `~/.workbuddy/`, `~/.codebuddy/`, `~/.qwen/settings.json`, `~/.qoder/`, `~/.kimi-code/mcp.json` |
| `openclaw`, `agents`, `ai-platforms` | `openclaw.json`, `AGENTS.md`, `SKILL.md`, `*/memory/*.md`, `.well-known/agent.json`, Coze/FastGPT/Cherry Studio/AutoGen configs |
| `agentcode` | 5-language AST drift & 4-hop de-obfuscation, RAG/Vector DBs, OAuth 2.1, Electron/Browser MCP |
| `k8s-agent`, `container`, `workflow`, `githooks`, `cicd` | K8s manifests, `Dockerfile*`, `docker-compose*.yml`, `.devcontainer/`, Dify/n8n DSL, `.git/hooks/*`, `.github/workflows/*.yml` |

</details>

---

## Command Reference

| Command | Purpose |
| :--- | :--- |
| `tricut scan` | Zero-execution repo, host, or Git-diff audit (JSON, SARIF, HTML, Mermaid, AI-BOM) |
| `tricut up` | 6-theme local console (`--demo`): fullscreen graph, heatmap, compliance, live shield & hub |
| `tricut policy` | Compile, verify monotonic confinement (`check`), simulate (`sim`), and evaluate (`eval`) `v2` policies |
| `tricut hook` | Native Claude Code & Cursor lifecycle hooks (`install`/`uninstall`/`status`/`test`) |
| `tricut vet` · `fix` · `lock` | Pre-install risk gate, 22 rollback-safe autofixers (`--min-cut`), and Ed25519 rug-pull lockfiles |
| `tricut proxy` · `wrap` · `run` | Layer-7 MCP firewall (IFC, slow-drip, HITL, `RT-025`) + OS kernel sandboxes |
| `tricut redteam` · `explain` | 80 in-memory attacks (`80/80`) and offline bilingual rule encyclopedia |

<details>
<summary><strong>All 23 extended enterprise, governance &amp; CI/CD commands</strong></summary>

| Command | Purpose |
| :--- | :--- |
| `tricut canary` | Mint, list & test `0600` decoy honey-tokens (`TRICUT-RT-019`) |
| `tricut probe` | Read-only live MCP handshake inspector & SHA-256 rug-pull fingerprinter |
| `tricut watch` | Continuous MCP drift daemon with Slack/Feishu/DingTalk/WeCom alerts |
| `tricut top` | Zero-dep ANSI terminal dashboard for runtime telemetry & HITL queue |
| `tricut pr-comment` | Sticky GitHub PR / GitLab MR comments with score deltas & Mermaid graphs |
| `tricut hub` | Zero-CGO fleet hub (ACID WAL, multi-tenant RBAC, signed `pull-policy`, `/metrics`) |
| `tricut llm-proxy` | Transparent OpenAI/Anthropic/DeepSeek/Ollama/A2A gateway with SSE DLP |
| `tricut bundle` | Export air-gapped `.tar.gz` auditor package with SHA-256 manifest |
| `tricut attest` / `verify-attest` | Ed25519 In-Toto v1 / SLSA DSSE posture attestations |
| `tricut compliance` | Evidence-backed 7-framework audit (NIST AI RMF, ISO 42001, EU AI Act, SOC 2, TC260, OWASP ASI, ATLAS™) |
| `tricut policy-gen` | Synthesize & replay-simulate least-privilege allowlists from audit logs |
| `tricut bom` | CycloneDX 1.6 AI-BOM with real npm/PyPI/Go/Cargo PURLs |
| `tricut audit-verify` | Verify SHA-256 hash chains & Ed25519 receipts; export CEF & OTLP/JSON |
| `tricut doctor` | 1-second workstation, PATH, proxy & custom root CA (`TRICUT_CA_BUNDLE`) check |
| `tricut sandbox` | Generate standalone Seatbelt, Bubblewrap, Windows `winjob`, or Docker profiles |
| `tricut mcp-server` | Run Tricut as a read-only stdio MCP server |
| `tricut diff` | Compare JSON/SARIF baselines to gate PRs strictly on new regressions |
| `tricut batch` | Concurrently audit multiple repos and render an HTML leaderboard |
| `tricut history` | Track security score & Trifecta chain trends across Git commits |
| `tricut rules` | List, validate (`--strict`), hot-update (`rules update`), sign, or scaffold YAML rules |
| `tricut suppress` | Manage time-bounded rule suppressions in `.tricut.yaml` |
| `tricut completion` / `init` | Shell completions (`bash`/`zsh`/`fish`/`powershell`) and workspace bootstrap |
| `tricut restore` / `unwrap` | Byte-exact autofix rollback and clean MCP wrapper removal |

</details>

---

## Security Guarantees

- **Zero Arbitrary Execution:** Static scans never spawn MCP servers, run Git hooks, or evaluate `!!js` tags; reads cap at 2 MiB and skip binaries.
- **Offline by Default:** Zero telemetry, zero phone-home, zero external CDNs; network calls require explicit flags (`--probe-mcp`, `--check-osv`, `--llm-judge`, `rules update`).
- **Never Reads Private Keys:** `--host` inspects `~/.ssh`, `~/.aws`, and `~/.kube` strictly via `os.Stat` metadata; native hooks store only SHA-256 digests in `0600` TTL session files.
- **Minimal Supply Chain:** Only 2 direct Go dependencies (`spf13/cobra`, `gopkg.in/yaml.v3`), zero CGO, and loopback-only CSRF + Origin-hardened web consoles.

---

## Documentation

| Topic | English | 简体中文 |
| :--- | :--- | :--- |
| **Architecture & Threat Model** | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | [docs/ARCHITECTURE_CN.md](docs/ARCHITECTURE_CN.md) |
| **50-Repo MCP Security Audit** | [docs/STATE_OF_MCP_SECURITY.md](docs/STATE_OF_MCP_SECURITY.md) | [docs/STATE_OF_MCP_SECURITY_CN.md](docs/STATE_OF_MCP_SECURITY_CN.md) |
| **Benchmarks & Methodology** | [docs/BENCHMARK_REPORT.md](docs/BENCHMARK_REPORT.md) | [docs/BENCHMARK_REPORT_CN.md](docs/BENCHMARK_REPORT_CN.md) |
| **YAML Rule DSL (5-Min Guide)** | [docs/RULE_DSL.md](docs/RULE_DSL.md) | [docs/RULE_DSL_CN.md](docs/RULE_DSL_CN.md) |
| **Live Defense Playbook** | [docs/PLAYBOOK.md](docs/PLAYBOOK.md) | [docs/PLAYBOOK_CN.md](docs/PLAYBOOK_CN.md) |
| **VS Code / Cursor Extension** | [editors/vscode/README.md](editors/vscode/README.md) | [editors/vscode/README_CN.md](editors/vscode/README_CN.md) |
| **Security Policy & Contributing** | [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [Good First Issues](docs/GOOD_FIRST_ISSUES.md) | [SECURITY_CN.md](SECURITY_CN.md) · [CONTRIBUTING_CN.md](CONTRIBUTING_CN.md) · [新手任务](docs/GOOD_FIRST_ISSUES_CN.md) |
| **Changelog** | [CHANGELOG.md](CHANGELOG.md) | [CHANGELOG.md](CHANGELOG.md) |

---

<div align="center">

## Contributors

Thanks to everyone helping secure the AI agent & MCP ecosystem — new rules, adapters, and fixes are always welcome.

<br />

<table>
  <tr>
    <td align="center" width="108">
      <a href="https://github.com/S3096"><img src="https://avatars.githubusercontent.com/u/139543219?v=4&amp;s=112" width="52" height="52" alt="S3096" /><br /><sub><b>S3096</b></sub></a>
    </td>
    <td align="center" width="108">
      <a href="https://github.com/AuArNo"><img src="https://avatars.githubusercontent.com/u/179805206?v=4&amp;s=112" width="52" height="52" alt="AuArNo" /><br /><sub><b>AuArNo</b></sub></a>
    </td>
    <td align="center" width="108">
      <a href="https://github.com/XuanShangZZZ"><img src="https://avatars.githubusercontent.com/u/167295701?v=4&amp;s=112" width="52" height="52" alt="XuanShangZZZ" /><br /><sub><b>XuanShangZZZ</b></sub></a>
    </td>
    <td align="center" width="108">
      <a href="https://github.com/Byforacle"><img src="https://avatars.githubusercontent.com/u/132767562?v=4&amp;s=112" width="52" height="52" alt="Byforacle" /><br /><sub><b>Byforacle</b></sub></a>
    </td>
    <td align="center" width="108">
      <a href="https://github.com/wilsonccccc"><img src="https://avatars.githubusercontent.com/u/6146503?v=4&amp;s=112" width="52" height="52" alt="wilsonccccc" /><br /><sub><b>wilsonccccc</b></sub></a>
    </td>
    <td align="center" width="108">
      <a href="https://github.com/WitnessLiu"><img src="https://avatars.githubusercontent.com/u/131458287?v=4&amp;s=112" width="52" height="52" alt="WitnessLiu" /><br /><sub><b>WitnessLiu</b></sub></a>
    </td>
    <td align="center" width="108">
      <a href="https://github.com/bp1608084ever-del"><img src="https://avatars.githubusercontent.com/u/229562367?v=4&amp;s=112" width="52" height="52" alt="bp1608084ever-del" /><br /><sub><b>bp1608084ever-del</b></sub></a>
    </td>
  </tr>
</table>

<br />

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
