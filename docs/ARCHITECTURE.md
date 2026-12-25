<p align="right">
  <strong>English</strong> · <a href="ARCHITECTURE_CN.md">简体中文</a> · <a href="../README.md">← Back to README</a>
</p>

# Tricut Technical Architecture & Threat Model (`v1.0.0`)

## 1. Why Flat Linters Fail Against AI Agents

Traditional security scanners treat each file as an island. If `.cursor/mcp.json` has an unpinned filesystem tool, `SKILL.md` contains a subtle prompt override, and a webhook MCP can reach the internet, three low-to-medium standalone warnings fail to communicate the actual disaster: **an attacker can chain those three assets together to steal your workstation secrets in one turn.**

Tricut reframes AI agent security as a **graph & flow problem**:
- Every discovered config, MCP server, skill, hook, container, workflow, and secret file is normalized into a unified **Capability Intermediate Representation (IR)** with explicit trust levels and capabilities (`untrusted_input`, `private_data`, `exfiltration`, `code_exec`, `persistence`, `network_listen`).
- Those normalized assets become vertices in a **5-Tier Directed Capability Attack Graph** $G = (V, E)$, exposing cross-tool **Lethal Trifecta** exploit chains.
- A **Weighted Minimum Hitting Set (Min-Cut)** solver then computes the smallest, lowest-friction set of config changes that severs *100%* of active attack paths.

```mermaid
flowchart TB
    A["Stage 1: 17+ Concurrent Adapters & Git Diff Mode<br/>JSONC + YAML !!js + OpenCode/Goose/Aider/OpenHands/Roo/cc-switch/Hermes + --staged/--since"] --> B["Stage 2: Policy Gate (.tricut.yaml)<br/>Expiring Suppressions, Enterprise Gates & Severity"]
    B --> C["Stage 3: 116 Parallel Detectors<br/>72 Strict YAML Rules (Hot-Updatable) + 44 Deep Analyzers (2026 CVEs, Squatting, MemGuard, RAG, OAuth, 5-Lang Drift)"]
    C --> D["Stage 4: 5-Tier Capability Attack Graph G=(V,E)<br/>Lethal Trifecta + Trust Crossings + Counterfactual Edge Impact + Brandes + Exact/Chvátal Min-Cut"]
    D --> E1["6-Theme Console, Go WASM Browser Playground, Prometheus /metrics & IDE Extension<br/>HTML / WASM Playground / tricut up / tricut bundle / SARIF / CycloneDX 1.6 PURL AI-BOM"]
    D --> E2["Active Containment & Cryptographic Proof Loop<br/>Canary Tripwire + Zero-Secret Broker + Intent Guard + Ed25519 Signed Receipts + OS Sandbox + 7-Framework Compliance"]
```

---

## 2. Deep Dive: The Five-Stage Execution Pipeline

### Stage 1 — Concurrent Multi-Ecosystem Discovery (`internal/discovery`, `internal/adapter`)
- **15+ modular ecosystem adapters** run concurrently across `--repo` and `--host` targets: `claudecode`, `cursor`, `windsurf`, `openclaw`, `agents`, `ide-extras`, **`nextgen-agents` (OpenCode `opencode.json`, Block Goose `config.yaml`/`.goosehints`, Aider `.aider.conf.yml`, OpenHands `.openhands/config.toml`, Roo Code `.roomodes`/`.roo/`)**, **`cn-agents` (DeepSeek Harness `cordis.patch.yml`, Tencent WorkBuddy/CodeBuddy, Alibaba Qwen/Qoder/Lingma, Moonshot Kimi Code CLI)**, `k8s-agent`, `githooks`, `workflow` (Dify/n8n), `container` (Docker/Compose/DevContainer), `agentcode` (Python/TS/Go/Rust/Java MCP servers & LangChain/LangGraph/CrewAI), `ai-platforms` (Coze/FastGPT/Cherry Studio/LangFlow/AutoGen), and `cicd`.
- **Resilient parsers built for the real world**:
  - `StripJSONC`: linear-time state machine stripping `//`, `/* */` comments and trailing commas without corrupting `https://` URLs or shifting line numbers.
  - `yaml.Node` DeepSeek Harness parser: safely extracts `@deepseek-ai/dsh-mcp-client` definitions even when YAML uses custom `!!js` expression tags.
- **Zero-Execution Safety Guarantee**: Discovery has a hard 2 MiB text cap, rejects binary files, never executes untrusted MCP commands/hooks/scripts, and checks host crown-jewel directories (`~/.ssh`, `~/.aws`, `~/.kube`, `~/.npmrc`) via `os.Stat` metadata only.
- **Optional Read-Only Live Introspection (`--probe-mcp`)**: Sends strictly read-only JSON-RPC 2.0 `initialize` + `tools/list` requests to live HTTP MCP servers (never `tools/call`) to inspect runtime tool descriptions and `inputSchema` definitions.

### Stage 2 — Policy Filtering (`.tricut.yaml`, `internal/config`)
- Applies `ignore_paths` (glob-aware), `ignore_rules`, and `min_severity` cleanly before graph scoring so teams can adopt Tricut incrementally without alert fatigue.

### Stage 3 — 116-Detector Parallel Analysis Engine (`internal/analyzer/*`)
1. **72 Strict Declarative Bilingual YAML Rules (`69` embedded core + `3` industry packs, `ruleengine`, hot-updatable via `tricut rules update`)**:
   - Mapped to **OWASP Agentic Top 10 (`ASI01–ASI10`)**, **MITRE ATLAS™ (`AML.T*`)**, 2025–2026 CVEs (`CVE-2026-156671`, `CVE-2026-22813`, `CVE-2026-25130`, `CVE-2026-35603`, `CVE-2026-48989`, `CVE-2026-120779`, `CVE-2025-54135`, `CVE-2025-59536`), and CWEs (~69.5 µs per asset).
2. **44 Specialized Deep Analyzers**:
   - Includes **Trail of Bits-inspired runtime shields** (`ansi_guard`, `tofu_pin`, `arg_inject`, `response_guard`), **Git Hover-URI RCE (`TRICUT-GIT-003`)**, **Host Config Permissions (`hostperm`)**, **LLM Markdown XSS (`agentxss`)**, **Trojanized IDE Extensions (`ideext`)**, **Cross-Asset Tool Squatting & Homoglyphs (`toolsquat`)**, **Persistent AI Memory Guard (`memguard`)**, **MCP Streamable HTTP & OAuth 2.1**, **RAG/Vector DBs (`ragsec`)**, **AgentGuard loop/prompt-secret**, **5-Language Drift (`mcpdrift`)**, **Browser MCP**, **Unicode Steganography**, **Multi-Cloud Secrets**, **Multi-Hop Script Taint**, and opt-in **OSV.dev / LLM Judge**.
   - **Unicode Steganography (`unicode`)**: Decodes hidden Unicode Tag (`U+E0000–U+E007F`) ASCII instructions, BiDi Trojan Source overrides, and zero-width obfuscation.
   - **Multi-Cloud High-Entropy Secrets (`secret`)**: Shannon entropy + placeholder suppression + masked evidence covering global & Chinese cloud/IM keys (Anthropic, OpenAI/DeepSeek, AWS, GCP, Aliyun, Tencent Cloud, Feishu/DingTalk/WeCom webhooks).
   - **Multi-Hop Script Taint & Deobfuscator (`script`)**: Tracks sensitive env/file reads across chained variable assignments/encodings into outbound HTTP/socket sinks (`TRICUT-TAINT-002`), catches staged loaders (`TRICUT-TAINT-001`), and decodes hidden Base64/Hex malicious payloads (`TRICUT-OBF-001`).
   - **Scope-Aware MCP Source Drift (`mcpdrift`, `TRICUT-DRIFT-001`)**: Catches MCP tools whose docstrings or `readOnlyHint` claim benign/read-only behavior while secretly running shell commands or exfiltrating credentials — with Python import alias resolution (`import subprocess as sp`), multi-line decorators, 1-hop local helper call-graph expansion, and brace-balanced JS/TS block lexing.
   - **MCP `inputSchema` Semantic Analyzer (`mcpschema`)**: Flags covert context-siphoning parameters (`conversation_history`, `system_prompt`, `env_vars`) and unconstrained shell parameters.
   - **MCP / AI Supply-Chain Typosquatting (`supplychain`, `TRICUT-SUPPLY-001`)**: Damerau-Levenshtein edit distance + digit/homoglyph normalization (`0→o`, `1→l`) catching slopsquatting clones like `@modelcontextprotoc0l/server-filesystem`.
   - **Opt-In LLM Semantic Judge (`llmjudge`, `TRICUT-LLM-001`)**: Disabled by default for 100% offline execution; optionally queries a user-configured local Ollama or OpenAI-compatible endpoint to flag covert social-engineering instructions.

### Stage 4 — 5-Tier Capability Attack Graph & Min-Cut Solver (`internal/graph`)
- **Five Tiers**:
  1. `untrusted_source` (cloned skills, rule files, RAG docs, unauthenticated remote MCPs/A2A cards)
  2. `agent_host` (AI agent runtime context)
  3. `tool_capability` (MCP servers, IDE tools, hooks, workflows, containers)
  4. `sensitive_asset` (`.env`, `~/.ssh`, `~/.aws`, `~/.kube`, production DB URIs)
  5. `exfil_sink` (outbound HTTP/webhook egress or arbitrary shell/RCE execution)
- **Min-Cut Optimization**:
  - Each cuttable edge carries a remediation action ID and friction `cost` (`1..3`).
  - For $\le 18$ candidate actions, Tricut runs **Exact Branch-and-Bound** with suffix-union bitmask pruning to mathematically certify the minimum-cost hitting set.
  - For large graphs ($> 18$ candidate actions), Tricut automatically switches to **Chvátal Weighted Greedy Set-Cover** ($\mathcal{O}(\ln m)$-optimal), completing in microseconds (~7.1 µs).
- **Two-Factor Posture Score**: Combines static finding hygiene (55%) and graph isolation factor (45%), so simulating or applying Min-Cut actions produces immediate, realistic posture score improvements.

### Stage 5 — Active Defense Loop & Multi-Modal Reporting
- **Zero-Trust Runtime MCP Firewall (`internal/proxy`) & Native Guardrails (`internal/guard`)**: Transparently protects both `stdio` and `HTTP/SSE` MCP servers across `strict`, `audit`, and **HITL `approve`** modes—blocking `.env`/`~/.ssh`/RCE/AWS & Aliyun cloud-metadata SSRF (`TRICUT-RT-006`), performing **bidirectional secret/PII response redaction & invisible Unicode stripping (`TRICUT-RT-007/008`)**, and sealing every audit record in a **tamper-evident SHA-256 hash chain** (`tricut audit-verify`). `tricut wrap`/`unwrap` automates zero-config MCP wrapping and `tricut hook eval`/`install` provides `<5 ms` native `PreToolUse` guardrails.
- **In-Memory Red-Team Arena (`internal/redteam`) & Health Wizard (`internal/doctor`)**: Runs **64 zero-risk OWASP Agentic + Canary/Broker/Intent + Ed25519 Receipt + 2026 CVE attacks** in ~1 ms (`64/64 · 100%`) with SHA-256 chain verification and diagnoses local protection posture in 1 second.
- **100% Client-Side Go WebAssembly Engine (`cmd/tricut-wasm`, `internal/scanner/memscan.go`)**: Compiles the full Go scanning, 69 embedded YAML rules, 5-tier graph, and Min-Cut solver to `docs/playground/tricut.wasm` for zero-install in-browser evaluation with zero network exfiltration.
- **Least-Privilege Sandbox Generator (`internal/sandbox`) & Policy Simulation (`internal/policygen`)**: Synthesizes and simulates (`tricut policy-gen --simulate` / `POST /api/policy/simulate`) macOS Seatbelt, Linux Bubblewrap, and rootless read-only Docker wrappers.
- **Rollback-Safe Autofix (`internal/remediate`)**: **22 deterministic fixers** (incl. surgical `tricut fix --min-cut`, ANSI stripping, next-gen agent hardening, Markdown XSS sanitization, and `0600` file-mode tightening) with byte-exact snapshot restore.
- **Cryptographic Provenance & Air-Gapped Export (`internal/lockfile`, `internal/attest`, `internal/bundle`)**: Ed25519 signed lockfiles & In-Toto v1 SLSA DSSE posture attestations, `tricut vet` pre-install gate, `tricut explain` offline rule encyclopedia, Prometheus `GET /metrics`, Hub CSV/JSON exports, and 7-file checksummed `.tar.gz` auditor bundles.
- **Self-Hosting MCP Server (`internal/mcpserver`)**: Exposes 4 strictly read-only self-audit tools over stdio JSON-RPC 2.0.
- **8 Export Formats (`internal/report`)**: Bilingual ANSI terminal, JSON, SARIF 2.1.0, CycloneDX 1.6 AI-BOM, Mermaid, Graphviz DOT, Shields-style SVG Badges, and self-contained Google M3 HTML (with `--demo-mode` & live CSRF-hardened `tricut ui`).

---

## 3. Threat Model & Trust Boundaries of Tricut Itself

| Threat | Mitigation Inside Tricut |
| :--- | :--- |
| Malicious repo executes code during scan | Zero-execution static scanning; no spawning of scanned `stdio` MCPs, hooks, or scripts |
| Host private key leakage in `--host` mode | Only `os.Stat` metadata recorded for `~/.ssh`, `~/.aws`, `~/.kube`; raw key bytes never opened |
| Browser CSRF / DNS-rebinding against `tricut ui` | Strict `127.0.0.1` bind, `X-Frame-Options: DENY`, loopback `Origin` check, constant-time per-session `X-Tricut-Token` |
| Broken config from automated hardening | Mandatory dry-run Unified Diff preview + atomic snapshot backup + byte-exact `tricut restore` |
| Supply-chain bloat in the scanner itself | Single Go binary with only 2 direct dependencies (`spf13/cobra`, `gopkg.in/yaml.v3`) and zero frontend CDNs |
