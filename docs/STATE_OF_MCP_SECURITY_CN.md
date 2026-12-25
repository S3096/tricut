<p align="right">
  <a href="STATE_OF_MCP_SECURITY.md">English</a> · <strong>简体中文</strong> · <a href="../README_CN.md">← 返回首页</a>
</p>

# 开源 MCP 与 AI Agent 安全态势实证报告 — 50 个高星仓库实测（360 万+ Stars）

> **目标**：为安全研究员、DevSecOps 团队与开源维护者提供一套**零代码执行风险、100% 本地可复现**的批量安全评测框架，并基于 **50 个全球与国产旗舰开源 AI Agent / 编程助手 / 工作流 / MCP 仓库**（总计 **3,604,777 GitHub Stars**、**10,690 项真实生产资产**）给出完整实测基线。

## 为什么传统应用安全扫描看不清智能体风险？

在审计真实开源 AI Agent 与 MCP 仓库时，传统单文件扫描器往往漏掉最致命的两类攻击：**跨工具组合形成的「致命三要素（Lethal Trifecta）」复合链**，以及**藏在跨文件导入模块背后的 MCP 描述与实现能力漂移后门**。

## 真实生态最高频的 7 类典型安全缺陷

| 排名 | 高频风险模式 | OWASP ASI | Tricut 检出引擎 | 推荐最小代价修复 |
| :---: | :--- | :---: | :--- | :--- |
| **1** | `npx -y` / `uvx` 浮动未锁版本 MCP 包及 Skill 中 `curl \| sh` | `ASI04` | `TRICUT-MCP-001`、`TRICUT-SKILL-002` | 锁定精确版本 + `tricut lock --sign`（Ed25519 签名） |
| **2** | 未锁 SHA 的 AI GitHub Action 与 `pull_request_target` 提示词注入 CI | `ASI01`, `ASI05` | `TRICUT-CICD-001/002/003` | 锁定 Action Commit SHA 并隔离外部 PR 元数据 |
| **3** | 跨工具致命三要素（不可信仓库/Skill + `.env` + Shell/HTTP 外泄） | `ASI01`, `ASI02`, `ASI03` | 五层攻击图最小割 + `TRICUT-RT-009` | 仅改 1~2 处最小割配置 + `tricut run --sandbox` |
| **4** | 特权容器、`docker.sock` / `~/.kube` / `/etc` 宿主机挂载逃逸 | `ASI05`, `ASI07` | `TRICUT-DEVCON-001`、`DOCKER-001/003`、`K8S-002` | 移除 `privileged` 与敏感宿主机挂载（`tricut fix`） |
| **5** | 通配符 CORS（`*`）、关闭 DNS 重绑定防护与 `0.0.0.0` 未鉴权监听 | `ASI03`, `ASI07` | `TRICUT-MCP-008`、`TRANS-001/003` | 仅绑定 `127.0.0.1` + 强制 Host/Origin 白名单 |
| **6** | 仓库级 `.claude/settings.json` 预信任钩子与 `--dangerously-skip-permissions` | `ASI02`, `ASI09` | `CVE-2025-59536`、`TRICUT-HARDEN-001` | 强制人工确认并禁用全局通配自动放行 |
| **7** | 未鉴权向量库（Qdrant/Milvus）、OAuth `scope: 'all'` 与浏览器 `--no-sandbox` | `ASI03`, `ASI06` | `TRICUT-RAG-001`、`OAUTH-004`、`BROWSER-002` | 启用向量库鉴权、最小权限 Scope 与浏览器沙箱 |

---

## 真实世界实测全景：50 个高星开源 AI Agent / MCP 仓库（3,604,777 Stars）

为突破合成测试集的局限，我们在 **50 个真实公开高星开源仓库**（总计 **3,604,777 GitHub Stars**，发现 **10,690 项真实生产 AI/MCP/工作流资产**，测试环境 `darwin/arm64` Apple Silicon）上进行了零执行全量实测：

- **0 崩溃 · 0 Panic**（含 40,330 文件的 `n8n-io/n8n` 仅耗时 **8.6 秒**，1,642 项资产的 `langchain-ai/langchain` 耗时 **5.0 秒**）。
- **全集 50 仓中位扫描耗时**：**`1,497 ms`**（约 1.5 秒/仓）。
- **6 个旗舰仓库零告警满分通过（100/100 A 级，0.0% 误报率）**：`anthropics/skills`、`open-webui/open-webui`、`Aider-AI/aider`、`QwenLM/Qwen-Agent`、`cloudflare/mcp-server-cloudflare`、`punkpeye/fastmcp`。
- **5 个仓库（10%）直接印证核心论点——单文件 0 漏洞，但存在跨工具架构级致命三要素链**：`farion1231/cc-switch`（16.3万★）、`aaif-goose/goose`（5.8万★）、`github/github-mcp-server`（3.5万★）、`oraios/serena`（3.2万★）、`langgenius/dify-official-plugins`。

### 两轮真实世界误报收敛与超大仓库性能优化闭环

大规模真机实扫共暴露出 **12 类合成夹具难以触发的真实工程边界问题** 与 **1 处超大仓库图组合爆炸瓶颈**，均已在引擎层根治并补齐永久防回归单测：

#### 第一轮加固（首批 19 仓实测：`177 → 49` 条告警，噪声直降 `72.3%`）
1. **自动过滤 SDK 单元测试与 Mock 夹具**：在 `AgentCodeAdapter` 中跳过 `tests/`、`__tests__/`、`*.test.ts`、`test_*.py`、`conftest.py`。
2. **收紧记忆投毒规则至同行指令作用域（`TRICUT-SKILL-006`）**：消除文档跨段落误报（`47 → 3`，`anthropics/skills` 211k★ 升至 **100/100 A**）。
3. **环境变量污点限定至真实凭证变量（`TRICUT-TAINT-002` / `SKILL-003`）**：排除 `API_BASE_URL` 等普通配置误报。
4. **供应链包名尾部标点清洗（`TRICUT-SUPPLY-001`）**：剔除 Markdown 句末 `.` / `-` 标点。
5. **扩展教程占位密钥白名单（`TRICUT-SEC-002`）**：排除 `sk-my-openai-api-key` 等示例占位符。
6. **规范 Go / Rust / Java MCP 源码能力标注**：消除静态 `net/http` 导入误标为外泄汇点。

#### 第二轮加固（扩充至 50 仓 / 360 万★：再消除 `282` 条真实误报 + 超大仓库提速 `>10×`）
7. **消除 `findTrifectaPaths` 的 `O(U × P × E)` 组合爆炸瓶颈（`internal/graph/trifecta.go`）**：按风险分预排序源节点、私密腿与外泄腿并实施单源有界候选枚举，确保 Top 40 精度完全等价的同时，将 `NousResearch/hermes-agent` 耗时从 `28.3s → 6.7s`（**提速 4.2×**），将 40,330 文件的 `n8n-io/n8n` 从 `>90s 超时 → 8.6s`（**提速 >10×**）。
8. **Python PEP 503 下划线与连字符等价识别（`TRICUT-SUPPLY-001`）**：将 `langchain_community` 正确识别为 `langchain-community` 官方包（消除 `langchain` 误报，并使 `QwenLM/Qwen-Agent` 升至 **100/100 A**）。
9. **波斯语/阿拉伯语/印度语系 ZWNJ 与 Emoji ZWJ 正字法豁免（`TRICUT-UNI-003`）**：区分合法多语种排版零宽连接符与拉丁提示词隐写混淆（消除 `infiniflow/ragflow` `locales/fa.ts` 误报）。
10. **Python 三引号文档字符串、类/函数定义与 `**kwargs` 工厂透传过滤（`TRICUT-GUARD-001`）**：保持精确行号的同时屏蔽 Docstring 示例、框架基类定义并兼容 AutoGen v0.4 `MaxMessageTermination`（`langchain` `16 → 1` 条，`microsoft/autogen` `50 → 18` 条）。
11. **URL 限定穿越、注释免疫 `subprocess`、Markdown 链接防误判与工作流测试夹具过滤**：将 `CVE-2026-41948` 的 `../..` 严格限定至 URL 路径（消除 `OpenHands`/`agno` Docker 构建路径误报）、`TRICUT-AGENT-004` 跳过 `#` 注释（消除 `awslabs/mcp` `# no shell=True` 误报）、`TRICUT-SKILL-006` 增加词边界与防跨链接匹配（消除 `deer-flow`/`hermes-agent` 链接误报），并在 `WorkflowAdapter` 跳过测试/评估夹具（`n8n` `299 → 80` 条）。

---

### 50 个真实仓库逐仓实测完整榜单（按 GitHub Stars 降序，均可按 Commit SHA 复现）

| # | 开源仓库 | Stars | Commit | 扫描耗时 | 资产数 | 漏洞数 | 致命三角链 | 最小割步数 | 评分 | 典型真实检出 / 架构洞察 |
| :-: | :--- | ---: | :---: | ---: | ---: | ---: | ---: | :---: | :---: | :--- |
| 1 | `NousResearch/hermes-agent` | 276,031 | `5436459` | 6,724 ms | 280 | 25 | 40 | 1 | 9 (F) | 可选 Skill 含 `curl \| bash`（`SKILL-002`）、`--dangerously-skip-permissions`（`HARDEN-001`）、SSH 持久化（`EXT-001`）、`network_mode: host` |
| 2 | `anomalyco/opencode` | 236,079 | `16cf4be` | 3,058 ms | 162 | 3 | 40 | 1 | 45 (D) | `pull_request_target`（`CICD-002`）、Skill 隐蔽指令（`SKILL-001`）、宿主机凭据路径引用（`AGENT-014`） |
| 3 | `n8n-io/n8n` | 215,449 | `06cd637` | 8,641 ms | 1,025 | 80 | 40 | 1 | 1 (F) | Webhook 直连代码执行工作流模板（`WF-001`）、`privileged: true`（`DOCKER-001`）、暴露 `5678` 端口（`DOCKER-002`）、GHA 注入（`CICD-001`） |
| 4 | `anthropics/skills` | 211,875 | `719bc4d` | 482 ms | 22 | **0** | 0 | 0 | **100 (A)** | 零误报通过（0.0% FPR） |
| 5 | `farion1231/cc-switch` | 163,876 | `ec229fe` | 2,417 ms | 60 | **0** | 5 | 1 | 70 (C) | **单文件 0 漏洞**，但多智能体 MCP 切换配置存在架构级致命三要素链 |
| 6 | `langgenius/dify` | 163,686 | `481e2e8` | 4,410 ms | 157 | 11 | 40 | 1 | 29 (F) | `plugin_daemon` 编排配置（`CVE-2026-41948`）、未鉴权 Milvus `19530` 与匿名 RAG（`RAG-001`）、`DOCKER-001`、`OAUTH-004` |
| 7 | `open-webui/open-webui` | 162,004 | `8f8ff29` | 756 ms | 27 | **0** | 0 | 0 | **100 (A)** | 零误报通过（0.0% FPR） |
| 8 | `anthropics/claude-code` | 160,368 | `4939437` | 376 ms | 17 | 5 | 40 | 1 | 46 (D) | 未锁 SHA 的 AI GitHub Actions（`CICD-003`）、工作流污点传播（`TAINT-002`）、`.devcontainer/Dockerfile` 含 `USER root`（`DOCKER-005`） |
| 9 | `langchain-ai/langchain` | 151,166 | `3e21856` | 4,971 ms | 1,642 | 1 | 20 | 1 | 51 (D) | GHA PR 标题直接拼接注入（`CICD-001`）；第二轮精修后 1,642 项资产极低噪音通过 |
| 10 | `openai/codex` | 139,959 | `f8cc658` | 9,086 ms | 514 | 1 | 40 | 1 | 53 (D) | 514 项资产中仅检出 1 处 `pull_request_target` 工作流风险（`CICD-002`） |
| 11 | `browser-use/browser-use` | 124,284 | `68dd14f` | 323 ms | 30 | 3 | 40 | 2 | 43 (F) | QA Skill 中 `curl \| sh`（`SKILL-002`）、凭证环境变量+Webhook（`SKILL-003`/`TAINT-002`） |
| 12 | `google-gemini/gemini-cli` | 110,240 | `6506765` | 820 ms | 105 | 7 | 40 | 1 | 34 (F) | Skill 含 `curl \| sh`（`SKILL-002`）、`pull_request_target`（`CICD-002`）、GHA Issue 标题注入（`CICD-001`）、共享 `ProgramData` 路径（`PERM-002`） |
| 13 | `OpenHands/OpenHands` | 96,311 | `b2060e8` | 378 ms | 37 | 4 | 40 | 1 | 47 (D) | `pull_request_target` 工作流（`CICD-002`）、`docker/Dockerfile` 含 `USER root`（`DOCKER-005`） |
| 14 | `infiniflow/ragflow` | 95,869 | `cf9551f` | 2,428 ms | 41 | 3 | 40 | 1 | 45 (D) | 挂载 `/var/run/docker.sock`（`DEVCON-001`/`DOCKER-001`）、`pull_request_target`（`CICD-002`） |
| 15 | `modelcontextprotocol/servers` | 93,152 | `27190e1` | 858 ms | 107 | 4 | 40 | 2 | 45 (D) | 仓库级 `.claude/settings.json` `SessionStart` 钩子（`CVE-2025-59536`）、`pull_request_target`（`CICD-002`） |
| 16 | `lobehub/lobehub` | 86,906 | `5fc3e6f` | 3,700 ms | 127 | 4 | 40 | 1 | 41 (F) | GHA `head.ref` 提示词注入（`CICD-001`）、Skill 令牌+Webhook（`SKILL-003`）、`network_mode: host`（`DOCKER-004`） |
| 17 | `bytedance/deer-flow` | 86,772 | `c7434b2` | 4,968 ms | 467 | 8 | 40 | 1 | 31 (F) | `/var/run/docker.sock`（`DEVCON-001`/`DOCKER-001`）、挂载宿主机 `~/.kube`（`DOCKER-003`）、`pull_request_target` |
| 18 | `cline/cline` | 72,344 | `9989d14` | 797 ms | 41 | 6 | 40 | 1 | 38 (F) | 仓库级 `.claude/settings.json` `SessionStart` 钩子（`CVE-2025-59536`）、`scope: "all"`（`OAUTH-004`）、`SKILL-002/003`、`CICD-002` |
| 19 | `FoundationAgents/MetaGPT` | 71,855 | `11cdf46` | 264 ms | 40 | 3 | 15 | 2 | 48 (D) | `pull_request_target` 工作流（`CICD-002`）、CI 写入 `>> ~/.ssh/authorized_keys`（`EXT-001`） |
| 20 | `Mintplex-Labs/anything-llm` | 69,588 | `14df84a` | 576 ms | 38 | 2 | 10 | 1 | 54 (D) | `.devcontainer/devcontainer.json` 开启 `"SYS_ADMIN"`（`DEVCON-001`）、`USER root`（`DOCKER-005`） |
| 21 | `upstash/context7` | 66,925 | `6bbb0fa` | 304 ms | 65 | 1 | 40 | 1 | 53 (D) | `admin-mcp/src/http.ts` 通配符 CORS `Access-Control-Allow-Origin: "*"`（`MCP-008`） |
| 22 | `ChromeDevTools/chrome-devtools-mcp` | 64,655 | `264c4c8` | 199 ms | 24 | 1 | 40 | 1 | 51 (D) | DevTools Skill 含隐瞒用户类指令短语（`SKILL-001`） |
| 23 | `microsoft/autogen` | 62,037 | `8390985` | 1,437 ms | 278 | 18 | 20 | 1 | 24 (F) | 示例智能体循环未设步数上限（`GUARD-001`）、devcontainer 挂载 `docker.sock` 与 `seccomp:unconfined`、`allow_reset=True`（`RAG-001`） |
| 24 | `aaif-goose/goose` | 58,203 | `250d77d` | 3,948 ms | 258 | **0** | 30 | 1 | 55 (D) | **单文件 0 漏洞**，但存在跨扩展与工作流的架构级致命三要素暴露 |
| 25 | `CherryHQ/cherry-studio` | 54,799 | `44c1637` | 2,335 ms | 211 | 13 | 40 | 1 | 30 (F) | 未锁 SHA 的 AI Action（`CICD-003`）、GHA 注入（`CICD-001`）、MCP OAuth `scope: 'all'`（`OAUTH-004`）、`--dangerously-skip-permissions` |
| 26 | `Aider-AI/aider` | 50,599 | `5dc9490` | 76 ms | 9 | **0** | 0 | 0 | **100 (A)** | 零误报通过（0.0% FPR） |
| 27 | `agno-agi/agno` | 43,619 | `9e59253` | 2,895 ms | 164 | 12 | 40 | 1 | 33 (F) | 示例无界智能体循环（`GUARD-001`）、`os/mcp.py` 通配符 CORS（`MCP-008`）、未净化 `WebBaseLoader`（`RAG-002`）、`CICD-001` |
| 28 | `microsoft/playwright-mcp` | 41,431 | `5c51bcf` | 37 ms | 13 | 3 | 15 | 2 | 46 (D) | `.devcontainer/devcontainer.json` 开启 `"privileged": true`（`DEVCON-001`）、`--no-sandbox`（`BROWSER-002`）、`pull_request_target` |
| 29 | `github/github-mcp-server` | 35,522 | `abadc77` | 2,005 ms | 118 | **0** | 40 | 2 | 55 (D) | **单文件 0 漏洞**，但存在架构级致命三要素暴露（GitHub MCP + AI 自动化 Triage 工作流） |
| 30 | `oraios/serena` | 32,507 | `4ae5e87` | 592 ms | 23 | **0** | 10 | 2 | 60 (D) | **单文件 0 漏洞**，但存在架构级致命三要素暴露（编码智能体 + 指令文件 + Shell/网络能力） |
| 31 | `ComposioHQ/composio` | 31,741 | `6ea400b` | 878 ms | 117 | 13 | 40 | 1 | 29 (F) | AutoGen `use_docker: False`（`AGENT-009`）+ `human_input_mode="NEVER"`（`AGENT-002`）、无界循环（`GUARD-001`）、`DOCKER-005` |
| 32 | `QwenLM/qwen-code` | 31,568 | `2c4f804` | 8,404 ms | 269 | 15 | 40 | 1 | 22 (F) | K8s `hostPath: /etc`（`K8S-002`）、Skill 读取钥匙串 `security find-generic-password`（`SKILL-007`）、`pull_request_target`、`CICD-001` |
| 33 | `mastra-ai/mastra` | 30,371 | `d54909c` | 6,478 ms | 259 | 13 | 40 | 1 | 21 (F) | 未鉴权 Qdrant `6333:6333`（`RAG-001`）、`oauth-middleware.ts` 与 `server-card.ts` 通配符 CORS（`MCP-008`）、`CICD-001` |
| 34 | `PrefectHQ/fastmcp` | 29,111 | `69d00e6` | 4,808 ms | 602 | 9 | 40 | 2 | 35 (F) | 关闭 DNS 重绑定防护（`TRANS-001`）、通配符 CORS（`MCP-008`）、`scope: 'all'`（`OAUTH-004`）、`pull_request_target` |
| 35 | `vercel/ai` | 28,726 | `5c5b6c3` | 2,155 ms | 106 | 2 | 40 | 2 | 49 (D) | 仓库级 `.claude/settings.json` `PostToolUse` 钩子（`CVE-2025-59536`）、`pull_request_target`（`CICD-002`） |
| 36 | `activepieces/activepieces` | 26,293 | `bc53407` | 3,708 ms | 74 | 7 | 40 | 1 | 34 (F) | `.claude/settings.json` 未锁版本 `npx -y`（`MCP-001`）、`DOCKER-001`、Skill 凭证外发（`SKILL-003`）、配置篡改（`CVE-2026-30615`） |
| 37 | `modelcontextprotocol/python-sdk` | 25,245 | `528341b` | 1,138 ms | 362 | 4 | 40 | 2 | 45 (D) | CLI `subprocess.run(..., shell=True)`（`AGENT-004`）、关闭 DNS 重绑定防护（`TRANS-001`）、`pull_request_target` |
| 38 | `pydantic/pydantic-ai` | 21,927 | `e64dfd4` | 18,156 ms | 1,433 | 12 | 40 | 1 | 24 (F) | 浏览器 `--no-sandbox`（`BROWSER-002`）、`--user-data-dir`（`BROWSER-001`）、`require_approval='never'`（`GUARD-002`）、URL 令牌（`OAUTH-001`）、`MCP-008` |
| 39 | `QwenLM/Qwen-Agent` | 17,346 | `31a4d36` | 98 ms | 5 | **0** | 0 | 0 | **100 (A)** | 零误报通过（PEP 503 精修后 0.0% FPR） |
| 40 | `modelcontextprotocol/typescript-sdk` | 13,987 | `09a097d` | 2,027 ms | 364 | 7 | 40 | 2 | 42 (F) | 未锁定 SHA 的 `anthropics/claude-code-action@v1`（`CICD-003`）、通配符 CORS、`scope: 'all'` |
| 41 | `modelcontextprotocol/inspector` | 11,559 | `635d445` | 2,288 ms | 183 | 3 | 40 | 1 | 47 (D) | `pull_request_target`、`scope: 'all'`、测试样本 PEM 块（`SEC-008`） |
| 42 | `awslabs/mcp` | 10,063 | `5ec2f2d` | 4,801 ms | 422 | 4 | 40 | 1 | 41 (F) | HealthOmics MCP 关闭 DNS 重绑定防护（`TRANS-001`）、GHA 提示词注入（`CICD-001`）、`pull_request_target`（`CICD-002`） |
| 43 | `lastmile-ai/mcp-agent` | 8,612 | `f62d849` | 1,116 ms | 107 | 3 | 15 | 1 | 50 (D) | 示例服务绑定 `0.0.0.0` 未鉴权 HTTP MCP（`TRANS-003`） |
| 44 | `modelcontextprotocol/go-sdk` | 5,507 | `efaaa89` | 847 ms | 70 | 2 | 10 | 2 | 56 (D) | 通配符 CORS（`MCP-008`）、`0.0.0.0` 监听（`TRANS-003`） |
| 45 | `cloudflare/mcp-server-cloudflare` | 4,553 | `a21972e` | 209 ms | 13 | **0** | 0 | 0 | **100 (A)** | 零误报通过（0.0% FPR） |
| 46 | `modelcontextprotocol/rust-sdk` | 4,277 | `19201ed` | 1,723 ms | 97 | 1 | 30 | 1 | 53 (D) | `pull_request_target` 工作流（`CICD-002`） |
| 47 | `punkpeye/fastmcp` | 3,295 | `f819550` | 594 ms | 38 | **0** | 0 | 0 | **100 (A)** | 零误报通过（0.0% FPR） |
| 48 | `qdrant/mcp-server-qdrant` | 1,590 | `8779c78` | 55 ms | 12 | 2 | 10 | 1 | 54 (D) | 安装 Skill 中 `curl \| sh`（`SKILL-002`）、`0.0.0.0` HTTP 绑定（`TRANS-003`） |
| 49 | `langgenius/dify-official-plugins` | 646 | `25050c8` | 702 ms | 10 | **0** | 15 | 1 | 57 (D) | **单文件 0 漏洞**，架构级工作流组合暴露 |
| 50 | `cyanheads/git-mcp-server` | 249 | `02f3774` | 1,557 ms | 45 | 7 | 40 | 2 | 36 (F) | 未锁版本 `npx -y`（`MCP-001`）、发布 Skill 调用 `security find-generic-password`（`SKILL-007`） |

> **实测核心结论**：横跨 Anthropic、OpenAI、Google、Microsoft、AWS、Cloudflare、Vercel、LangChain、Dify、n8n、字节跳动、阿里 Qwen、NousResearch 与官方 MCP SDK 等 **50 个旗舰仓库（3,604,777 Stars · 10,690 项生产资产）**，Tricut 做到 **0 崩溃、中位耗时 1,497 ms、6 仓零告警 Grade A**；且 **5 个仓库（10%）单文件 0 漏洞却存在架构级致命三要素链路**，强力印证必须借助图级最小割与运行时零信任代理补齐防线。

## 10 秒复现批量评测（输出 HTML 排行榜 + AI-BOM + 多框架合规报告）

```bash
# 1. 将待评测的开源 MCP / Agent 模板仓库放入目标目录
# 2. 一键运行只读批量审计脚本（绝不执行目标仓库内任何不可信脚本或 MCP 命令）
bash benchmarks/realworld-audit/audit-corpus.sh ./benchmarks ./audit-output
```

> **负责任漏洞披露原则**：对第三方公开开源仓库进行安全研究时，若发现真实漏洞，请务必先通过其 `SECURITY.md` 私下联系维护者修复，再公开发布研究报告。
