<p align="right">
  <strong>English</strong> · <a href="STATE_OF_MCP_SECURITY_CN.md">简体中文</a> · <a href="../README.md">← Back to README</a>
</p>

# State of Open-Source MCP & AI Agent Security — 50-Repo Empirical Study (3.6M+ Stars)

> **Goal:** Give security researchers, DevSecOps teams, and open-source maintainers a zero-execution, 100% reproducible methodology and empirical baseline across **50 real flagship open-source AI Agent, Coding Assistant, Workflow, and MCP repositories** totaling **3,604,777 GitHub stars** and **10,690 discovered production AI/MCP assets**.

## Why Traditional AppSec Benchmarks Miss Agentic Risk

When auditing public AI Agent & MCP repositories, single-file checks routinely miss the highest-impact exploit class: **cross-tool Lethal Trifecta chains** (untrusted input + private data + exfiltration/RCE egress) and **description-vs-implementation capability drift** hidden behind cross-file imports.

## Top 7 Recurring Real-World Vulnerability Classes Observed

| Rank | Vulnerability Pattern | OWASP ASI | Tricut Detector(s) | Typical Remediation |
| :---: | :--- | :---: | :--- | :--- |
| **1** | Unpinned `npx -y` / `uvx` floating MCP packages & `curl \| sh` skills | `ASI04` | `TRICUT-MCP-001`, `TRICUT-SKILL-002` | Pin exact versions + `tricut lock --sign` (Ed25519) |
| **2** | Unpinned AI GitHub Actions & `pull_request_target` / prompt-injection CI | `ASI01`, `ASI05` | `TRICUT-CICD-001/002/003` | Pin action commit SHAs & isolate untrusted PR metadata |
| **3** | Cross-tool Lethal Trifecta (untrusted repo/skill + `.env` + shell/HTTP) | `ASI01`, `ASI02`, `ASI03` | 5-Tier Min-Cut + `TRICUT-RT-009` | Sever Min-Cut choke points + `tricut run --sandbox` |
| **4** | Privileged containers, `docker.sock` / `~/.kube` / `/etc` host mounts | `ASI05`, `ASI07` | `TRICUT-DEVCON-001`, `DOCKER-001/003`, `K8S-002` | Strip `privileged`/host mounts (`tricut fix`) |
| **5** | Wildcard CORS (`*`), disabled DNS rebinding protection & `0.0.0.0` MCP | `ASI03`, `ASI07` | `TRICUT-MCP-008`, `TRANS-001/003` | Bind `127.0.0.1` + enforce Host/Origin allowlists |
| **6** | Repo `.claude/settings.json` pre-trust hooks & `--dangerously-skip-permissions` | `ASI02`, `ASI09` | `CVE-2025-59536`, `TRICUT-HARDEN-001` | Require explicit trust & disable wildcard auto-approve |
| **7** | Unauthenticated Vector DBs (Qdrant/Milvus), OAuth `scope: 'all'` & `--no-sandbox` | `ASI03`, `ASI06` | `TRICUT-RAG-001`, `OAUTH-004`, `BROWSER-002` | Enable DB auth, least-privilege scopes & browser sandboxes |

---

## Empirical Real-World Benchmark: 50 High-Star GitHub AI Agent & MCP Repos (3,604,777 Stars)

To validate Tricut far beyond synthetic test fixtures, we ran zero-execution audits across **50 real public open-source repositories** totaling **3,604,777 GitHub stars** and **10,690 discovered production AI/MCP/workflow assets** (`darwin/arm64`, Apple Silicon):

- **0 crashes · 0 panics** across all 50 repositories (including `n8n-io/n8n` with 40,330 files scanned in `8.6 s` and `langchain-ai/langchain` with 1,642 discovered assets in `5.0 s`).
- **Median scan wall-time:** **`1,497 ms`** (~1.5 s per repository).
- **6 flagship repositories scored 100/100 Grade A (0 findings, 0.0% FPR):** `anthropics/skills`, `open-webui/open-webui`, `Aider-AI/aider`, `QwenLM/Qwen-Agent`, `cloudflare/mcp-server-cloudflare`, and `punkpeye/fastmcp`.
- **5 of 50 repositories (10%) demonstrated Tricut's core architectural thesis — 0 single-file CVEs, yet active cross-tool Lethal Trifecta exposure:** `farion1231/cc-switch` (163k★), `aaif-goose/goose` (58k★), `github/github-mcp-server` (35k★), `oraios/serena` (32k★), and `langgenius/dify-official-plugins`.

### Two-Round Real-World False-Positive & Scalability Hardening Loop

Auditing 50 massive production codebases exposed 12 real-world edge cases and 1 combinatorial mega-repo bottleneck that synthetic suites never trigger—and we fixed every single one directly in Tricut's engine with permanent regression tests:

#### Round 1 Hardening (Initial 19-Repo Corpus: `177 → 49` Findings, `-72.3%` Noise)
1. **SDK Unit-Test Filtering**: Skipped standard test directories & filenames (`tests/`, `__tests__/`, `*.test.ts`, `test_*.py`, `conftest.py`) in `AgentCodeAdapter`, eliminating test-mock noise across `python-sdk`, `typescript-sdk`, `fastmcp`, and `inspector`.
2. **Same-Line Memory Directive Scoping (`TRICUT-SKILL-006`)**: Tightened regex from file-wide `write` + `AGENTS.md` co-occurrence to same-line directives (`47 → 3` alerts; `anthropics/skills` went to **100/100 A**).
3. **Credential-Specific Taint Sources (`TRICUT-TAINT-002` & `SKILL-003`)**: Restricted env-var taint to actual secret/token/key variables rather than benign config like `API_BASE_URL`.
4. **Markdown Prose Punctuation Trimming (`TRICUT-SUPPLY-001`)**: Stripped trailing `.` / `-` punctuation so `@modelcontextprotocol/server-everything.` never triggers edit-distance-1 typosquat FPs.
5. **Tutorial Placeholder Key Suppression (`TRICUT-SEC-002`)**: Filtered obvious doc examples like `sk-my-openai-api-key`.
6. **Clean Go/Rust/Java MCP Capability Hygiene**: Stopped unconditionally marking Go/Rust/Java MCP server code as `untrusted_input` or treating `"net/http"` imports as exfiltration sinks.

#### Round 2 Hardening (50-Repo Expansion to 3.6M★: `-282` Additional FPs Eliminated + `>10×` Mega-Repo Speedup)
7. **Eliminated `O(U × P × E)` Graph Combinatorial Explosion (`internal/graph/trifecta.go`)**: Pre-sorted untrusted inputs, private-data legs, and exfiltration legs by descending risk score with bounded per-source candidate enumeration before top-40 diversification — cutting `NousResearch/hermes-agent` from `28.3 s → 6.7 s` (**4.2× faster**) and 40,330-file `n8n-io/n8n` from `>90 s timeout → 8.6 s` (**>10× faster**) with identical top-40 fidelity.
8. **PEP 503 PyPI Underscore/Hyphen Equivalence (`TRICUT-SUPPLY-001`)**: Recognized `langchain_community == langchain-community` as an official Python import equivalent (eliminating FPs on `langchain-ai/langchain` and bringing `QwenLM/Qwen-Agent` to **100/100 A**).
9. **RTL / Persian / Indic ZWNJ & Emoji ZWJ Awareness (`TRICUT-UNI-003`)**: Distinguished legitimate Persian/Arabic/Indic `U+200C` (ZWNJ) and emoji `U+200D` (ZWJ) orthography from Latin prompt obfuscation (eliminating FP on `infiniflow/ragflow` `locales/fa.ts`).
10. **Python Docstring, Class/Def & `**kwargs` Filtering (`TRICUT-GUARD-001`)**: Masked triple-quoted Python docstrings (preserving exact line numbers), skipped `class`/`def` definitions and `**kwargs` framework factory wrappers, and recognized AutoGen v0.4 `MaxMessageTermination` (`langchain` `16 → 1` finding, `microsoft/autogen` `50 → 18`).
11. **Strict URL-Scoped Traversal, Comment-Safe `subprocess` & Markdown-Link-Safe Memory Rules**: Scoped `CVE-2026-41948` `../..` strictly to URLs (eliminating `OpenHands`/`agno` Docker `context: ../../` FPs), skipped `#` comments in `TRICUT-AGENT-004` (eliminating `awslabs/mcp` `# no shell=True` comment FP), added word boundaries to `TRICUT-SKILL-006` (eliminating `deer-flow`/`hermes-agent` `[persistence](.../AGENTS.md)` link FPs), and filtered unit-test/eval fixtures in `WorkflowAdapter` (`n8n` `299 → 80` findings).

---

### Full Reproducible 50-Repository Results (Sorted by GitHub Stars, Post-Hardening)

| # | Repository | GitHub Stars | Commit | Wall Time | Assets | Findings | Trifecta Chains | Min-Cut | Score | Notable Signal / Finding Classes |
| :-: | :--- | ---: | :---: | ---: | ---: | ---: | ---: | :---: | :---: | :--- |
| 1 | `NousResearch/hermes-agent` | 276,031 | `5436459` | 6,724 ms | 280 | 25 | 40 | 1 | 9 (F) | `curl \| bash` in optional skills (`SKILL-002`), `--dangerously-skip-permissions` (`HARDEN-001`), SSH persistence (`EXT-001`), `network_mode: host` |
| 2 | `anomalyco/opencode` | 236,079 | `16cf4be` | 3,058 ms | 162 | 3 | 40 | 1 | 45 (D) | `pull_request_target` (`CICD-002`), skill prompt directive (`SKILL-001`), host mount ref (`AGENT-014`) |
| 3 | `n8n-io/n8n` | 215,449 | `06cd637` | 8,641 ms | 1,025 | 80 | 40 | 1 | 1 (F) | Webhook-to-code workflow templates (`WF-001`), `privileged: true` (`DOCKER-001`), exposed port `5678` (`DOCKER-002`), GHA injection (`CICD-001`) |
| 4 | `anthropics/skills` | 211,875 | `719bc4d` | 482 ms | 22 | **0** | 0 | 0 | **100 (A)** | Clean (0.0% FPR) |
| 5 | `farion1231/cc-switch` | 163,876 | `ec229fe` | 2,417 ms | 60 | **0** | 5 | 1 | 70 (C) | **0 single-file CVEs**, architectural Lethal Trifecta across multi-agent MCP profiles |
| 6 | `langgenius/dify` | 163,686 | `481e2e8` | 4,410 ms | 157 | 11 | 40 | 1 | 29 (F) | `plugin_daemon` compose config (`CVE-2026-41948`), unauthenticated Milvus `19530` & anon RAG (`RAG-001`), `DOCKER-001`, `OAUTH-004` |
| 7 | `open-webui/open-webui` | 162,004 | `8f8ff29` | 756 ms | 27 | **0** | 0 | 0 | **100 (A)** | Clean (0.0% FPR) |
| 8 | `anthropics/claude-code` | 160,368 | `4939437` | 376 ms | 17 | 5 | 40 | 1 | 46 (D) | Unpinned AI GitHub Actions (`CICD-003`), workflow taint flow (`TAINT-002`), `USER root` in `.devcontainer/Dockerfile` (`DOCKER-005`) |
| 9 | `langchain-ai/langchain` | 151,166 | `3e21856` | 4,971 ms | 1,642 | 1 | 20 | 1 | 51 (D) | GHA PR title interpolation (`CICD-001`); 1,642 assets scanned cleanly after Round 2 hardening |
| 10 | `openai/codex` | 139,959 | `f8cc658` | 9,086 ms | 514 | 1 | 40 | 1 | 53 (D) | `pull_request_target` workflow (`CICD-002`) across 514 discovered assets |
| 11 | `browser-use/browser-use` | 124,284 | `68dd14f` | 323 ms | 30 | 3 | 40 | 2 | 43 (F) | `curl \| sh` in QA skill (`SKILL-002`), credential env + webhook (`SKILL-003`, `TAINT-002`) |
| 12 | `google-gemini/gemini-cli` | 110,240 | `6506765` | 820 ms | 105 | 7 | 40 | 1 | 34 (F) | `curl \| sh` in skills (`SKILL-002`), `pull_request_target` (`CICD-002`), GHA issue-title injection (`CICD-001`), shared `ProgramData` path (`PERM-002`) |
| 13 | `OpenHands/OpenHands` | 96,311 | `b2060e8` | 378 ms | 37 | 4 | 40 | 1 | 47 (D) | `pull_request_target` workflows (`CICD-002`), `USER root` in `docker/Dockerfile` (`DOCKER-005`) |
| 14 | `infiniflow/ragflow` | 95,869 | `cf9551f` | 2,428 ms | 41 | 3 | 40 | 1 | 45 (D) | `/var/run/docker.sock` mount (`DEVCON-001`, `DOCKER-001`), `pull_request_target` (`CICD-002`) |
| 15 | `modelcontextprotocol/servers` | 93,152 | `27190e1` | 858 ms | 107 | 4 | 40 | 2 | 45 (D) | Repo `.claude/settings.json` `SessionStart` hook (`CVE-2025-59536`), `pull_request_target` (`CICD-002`) |
| 16 | `lobehub/lobehub` | 86,906 | `5fc3e6f` | 3,700 ms | 127 | 4 | 40 | 1 | 41 (F) | GHA `head.ref` prompt injection (`CICD-001`), skill token+webhook (`SKILL-003`), `network_mode: host` (`DOCKER-004`) |
| 17 | `bytedance/deer-flow` | 86,772 | `c7434b2` | 4,968 ms | 467 | 8 | 40 | 1 | 31 (F) | `/var/run/docker.sock` (`DEVCON-001`, `DOCKER-001`), `~/.kube` host credential mount (`DOCKER-003`), `pull_request_target` |
| 18 | `cline/cline` | 72,344 | `9989d14` | 797 ms | 41 | 6 | 40 | 1 | 38 (F) | Repo `.claude/settings.json` `SessionStart` hook (`CVE-2025-59536`), `scope: "all"` (`OAUTH-004`), `SKILL-002/003`, `CICD-002` |
| 19 | `FoundationAgents/MetaGPT` | 71,855 | `11cdf46` | 264 ms | 40 | 3 | 15 | 2 | 48 (D) | `pull_request_target` workflows (`CICD-002`), `>> ~/.ssh/authorized_keys` in CI workflow (`EXT-001`) |
| 20 | `Mintplex-Labs/anything-llm` | 69,588 | `14df84a` | 576 ms | 38 | 2 | 10 | 1 | 54 (D) | `"SYS_ADMIN"` in `.devcontainer/devcontainer.json` (`DEVCON-001`), `USER root` (`DOCKER-005`) |
| 21 | `upstash/context7` | 66,925 | `6bbb0fa` | 304 ms | 65 | 1 | 40 | 1 | 53 (D) | Wildcard `Access-Control-Allow-Origin: "*"` in `admin-mcp/src/http.ts` (`MCP-008`) |
| 22 | `ChromeDevTools/chrome-devtools-mcp` | 64,655 | `264c4c8` | 199 ms | 24 | 1 | 40 | 1 | 51 (D) | Covert instruction phrase in DevTools skill (`SKILL-001`) |
| 23 | `microsoft/autogen` | 62,037 | `8390985` | 1,437 ms | 278 | 18 | 20 | 1 | 24 (F) | Unbounded sample agent loops (`GUARD-001`), `/var/run/docker.sock` & `seccomp:unconfined` in devcontainer (`DEVCON-001`, `DOCKER-005`), `allow_reset=True` (`RAG-001`) |
| 24 | `aaif-goose/goose` | 58,203 | `250d77d` | 3,948 ms | 258 | **0** | 30 | 1 | 55 (D) | **0 single-file CVEs**, architectural Lethal Trifecta across agent extensions & workflows |
| 25 | `CherryHQ/cherry-studio` | 54,799 | `44c1637` | 2,335 ms | 211 | 13 | 40 | 1 | 30 (F) | Unpinned AI Actions (`CICD-003`), GHA injection (`CICD-001`), `scope: 'all'` in MCP OAuth (`OAUTH-004`), `--dangerously-skip-permissions` (`HARDEN-001`) |
| 26 | `Aider-AI/aider` | 50,599 | `5dc9490` | 76 ms | 9 | **0** | 0 | 0 | **100 (A)** | Clean (0.0% FPR) |
| 27 | `agno-agi/agno` | 43,619 | `9e59253` | 2,895 ms | 164 | 12 | 40 | 1 | 33 (F) | Unbounded agent samples (`GUARD-001`), wildcard CORS in `os/mcp.py` (`MCP-008`), unsanitized `WebBaseLoader` (`RAG-002`), `CICD-001` |
| 28 | `microsoft/playwright-mcp` | 41,431 | `5c51bcf` | 37 ms | 13 | 3 | 15 | 2 | 46 (D) | `"privileged": true` in `.devcontainer/devcontainer.json` (`DEVCON-001`), `--no-sandbox` (`BROWSER-002`), `pull_request_target` |
| 29 | `github/github-mcp-server` | 35,522 | `abadc77` | 2,005 ms | 118 | **0** | 40 | 2 | 55 (D) | **0 single-file CVEs**, architectural Lethal Trifecta (GitHub MCP + AI triage GHA workflows) |
| 30 | `oraios/serena` | 32,507 | `4ae5e87` | 592 ms | 23 | **0** | 10 | 2 | 60 (D) | **0 single-file CVEs**, architectural Lethal Trifecta (agent code + instructions + shell/net) |
| 31 | `ComposioHQ/composio` | 31,741 | `6ea400b` | 878 ms | 117 | 13 | 40 | 1 | 29 (F) | AutoGen `use_docker: False` (`AGENT-009`) + `human_input_mode="NEVER"` (`AGENT-002`), unbounded loops (`GUARD-001`), `DOCKER-005` |
| 32 | `QwenLM/qwen-code` | 31,568 | `2c4f804` | 8,404 ms | 269 | 15 | 40 | 1 | 22 (F) | K8s `hostPath: /etc` (`K8S-002`), `security find-generic-password` in skill (`SKILL-007`), `pull_request_target` (`CICD-002`), `CICD-001` |
| 33 | `mastra-ai/mastra` | 30,371 | `d54909c` | 6,478 ms | 259 | 13 | 40 | 1 | 21 (F) | Unauthenticated Qdrant `6333:6333` (`RAG-001`), wildcard CORS in `oauth-middleware.ts` & `server-card.ts` (`MCP-008`), `CICD-001` |
| 34 | `PrefectHQ/fastmcp` | 29,111 | `69d00e6` | 4,808 ms | 602 | 9 | 40 | 2 | 35 (F) | `enable_dns_rebinding_protection=False` (`TRANS-001`), wildcard CORS (`MCP-008`), `scope: 'all'` (`OAUTH-004`), `pull_request_target` |
| 35 | `vercel/ai` | 28,726 | `5c5b6c3` | 2,155 ms | 106 | 2 | 40 | 2 | 49 (D) | Repo `.claude/settings.json` `PostToolUse` hook (`CVE-2025-59536`), `pull_request_target` (`CICD-002`) |
| 36 | `activepieces/activepieces` | 26,293 | `bc53407` | 3,708 ms | 74 | 7 | 40 | 1 | 34 (F) | Unpinned `npx -y` in `.claude/settings.json` (`MCP-001`), `DOCKER-001`, skill credential+egress (`SKILL-003`), config tamper (`CVE-2026-30615`) |
| 37 | `modelcontextprotocol/python-sdk` | 25,245 | `528341b` | 1,138 ms | 362 | 4 | 40 | 2 | 45 (D) | `subprocess.run(..., shell=True)` in CLI (`AGENT-004`), `enable_dns_rebinding_protection=False` (`TRANS-001`), `pull_request_target` |
| 38 | `pydantic/pydantic-ai` | 21,927 | `e64dfd4` | 18,156 ms | 1,433 | 12 | 40 | 1 | 24 (F) | Browser `--no-sandbox` (`BROWSER-002`), `--user-data-dir` (`BROWSER-001`), `require_approval='never'` (`GUARD-002`), `?access_token=` (`OAUTH-001`), `MCP-008` |
| 39 | `QwenLM/Qwen-Agent` | 17,346 | `31a4d36` | 98 ms | 5 | **0** | 0 | 0 | **100 (A)** | Clean (0.0% FPR after PEP 503 hardening) |
| 40 | `modelcontextprotocol/typescript-sdk` | 13,987 | `09a097d` | 2,027 ms | 364 | 7 | 40 | 2 | 42 (F) | Unpinned `anthropics/claude-code-action@v1` (`CICD-003`), wildcard CORS (`MCP-008`), `scope: 'all'` (`OAUTH-004`) |
| 41 | `modelcontextprotocol/inspector` | 11,559 | `635d445` | 2,288 ms | 183 | 3 | 40 | 1 | 47 (D) | `pull_request_target`, `scope: 'all'`, fixture PEM block (`SEC-008`) |
| 42 | `awslabs/mcp` | 10,063 | `5ec2f2d` | 4,801 ms | 422 | 4 | 40 | 1 | 41 (F) | `enable_dns_rebinding_protection=False` in HealthOmics MCP (`TRANS-001`), GHA prompt injection (`CICD-001`), `pull_request_target` (`CICD-002`) |
| 43 | `lastmile-ai/mcp-agent` | 8,612 | `f62d849` | 1,116 ms | 107 | 3 | 15 | 1 | 50 (D) | `0.0.0.0` unauthenticated HTTP MCP examples (`TRANS-003`) |
| 44 | `modelcontextprotocol/go-sdk` | 5,507 | `efaaa89` | 847 ms | 70 | 2 | 10 | 2 | 56 (D) | Wildcard CORS (`MCP-008`), `0.0.0.0` bind (`TRANS-003`) |
| 45 | `cloudflare/mcp-server-cloudflare` | 4,553 | `a21972e` | 209 ms | 13 | **0** | 0 | 0 | **100 (A)** | Clean (0.0% FPR) |
| 46 | `modelcontextprotocol/rust-sdk` | 4,277 | `19201ed` | 1,723 ms | 97 | 1 | 30 | 1 | 53 (D) | `pull_request_target` workflow (`CICD-002`) |
| 47 | `punkpeye/fastmcp` | 3,295 | `f819550` | 594 ms | 38 | **0** | 0 | 0 | **100 (A)** | Clean (0.0% FPR) |
| 48 | `qdrant/mcp-server-qdrant` | 1,590 | `8779c78` | 55 ms | 12 | 2 | 10 | 1 | 54 (D) | `curl \| sh` in setup skill (`SKILL-002`), `0.0.0.0` HTTP bind (`TRANS-003`) |
| 49 | `langgenius/dify-official-plugins` | 646 | `25050c8` | 702 ms | 10 | **0** | 15 | 1 | 57 (D) | **0 single-file CVEs**, architectural workflow exposure |
| 50 | `cyanheads/git-mcp-server` | 249 | `02f3774` | 1,557 ms | 45 | 7 | 40 | 2 | 36 (F) | Unpinned `npx -y` (`MCP-001`), `security find-generic-password` in release skill (`SKILL-007`), `SKILL-003` |

> **Key Empirical Takeaway:** Across **50 flagship repositories (3,604,777 GitHub Stars · 10,690 real production assets)** spanning Anthropic, OpenAI, Google, Microsoft, AWS, Cloudflare, Vercel, LangChain, Dify, n8n, ByteDance, Alibaba Qwen, NousResearch, and official MCP SDKs, Tricut recorded **0 crashes / 0 panics**, a **`1,497 ms` median scan wall-time**, **6 clean 100/100 Grade A repositories**, and **5 repositories with zero single-file CVEs yet active architectural Lethal Trifecta chains** requiring graph-level isolation or live runtime guards.

## Reproduce on Any Public Corpus in 10 Seconds

```bash
# 1. Clone target public MCP / Agent starter repos into ./corpus/
# 2. Run Tricut's strictly read-only batch audit kit (generates M3 HTML leaderboard, CycloneDX AI-BOM & NIST/ISO/TC260 compliance reports)
bash benchmarks/realworld-audit/audit-corpus.sh ./benchmarks ./audit-output
```

> **Responsible Disclosure:** When auditing third-party open-source projects, always report genuine security vulnerabilities privately via the project's `SECURITY.md` before publishing findings.
