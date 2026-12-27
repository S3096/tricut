<div align="center">

# Tricut

**帮 Claude Code、Cursor 与 MCP 防住“跨工具泄密”与“运行时劫持”的开源安全工具。**

零 CGO 纯 Go 单二进制（`v1.2.1`）· 仅 2 个直接依赖 · 0 遥测 · 0 外链 CDN

<p>
  <a href="https://github.com/S3096/tricut/actions/workflows/ci.yml"><img src="https://github.com/S3096/tricut/actions/workflows/ci.yml/badge.svg" alt="CI 状态" /></a>
  <a href="https://github.com/S3096/tricut/releases/tag/v1.2.1"><img src="https://img.shields.io/badge/release-v1.2.1-3B82F6?style=flat-square" alt="版本 v1.2.1" /></a>
  <a href="https://www.npmjs.com/package/tricut"><img src="https://img.shields.io/npm/v/tricut?style=flat-square&color=CB3837&logo=npm&logoColor=white" alt="npm tricut" /></a>
  <img src="https://img.shields.io/badge/Go-1.24%2B-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.24+" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-10B981?style=flat-square" alt="Apache-2.0 协议" /></a>
  <a href="https://s3096.github.io/tricut/playground/"><img src="https://img.shields.io/badge/WASM-在线实时靶场-8B5CF6?style=flat-square" alt="浏览器 WASM 在线靶场" /></a>
  <a href="https://s3096.github.io/tricut/radar/"><img src="https://img.shields.io/badge/MCP%20安全雷达-50%20旗舰仓库-F59E0B?style=flat-square" alt="50 大开源仓库 MCP 安全雷达榜" /></a>
  <a href="https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.S3096/tricut"><img src="https://img.shields.io/badge/Official%20MCP%20Registry-active-10B981?style=flat-square" alt="Official MCP Registry 官方收录" /></a>
  <a href="https://glama.ai/mcp/servers/S3096/tricut"><img src="https://img.shields.io/badge/Glama-MCP%20Server-0EA5E9?style=flat-square" alt="Glama MCP Server 收录" /></a>
  <a href="https://www.tensorblock.co/mcp/servers/github-s3096-tricut-c4615aed"><img src="https://mcp-index.tensorblock.co/v1/servers/github-s3096-tricut-c4615aed/badge.svg" alt="Indexed on TensorBlock MCP Index" /></a>
</p>

<p>
  <a href="README.md">English</a> ·
  <strong>简体中文</strong> ·
  <a href="https://s3096.github.io/tricut/playground/"><strong>浏览器 WASM 靶场</strong></a> ·
  <a href="https://s3096.github.io/tricut/radar/"><strong>开源 MCP 安全雷达榜</strong></a> ·
  <a href="https://s3096.github.io/tricut/">在线交互 Demo</a> ·
  <a href="#tricut-是做什么的">项目介绍</a> ·
  <a href="#快速开始">快速开始</a> ·
  <a href="#核心功能详解">核心功能</a> ·
  <a href="#界面截图">界面截图</a> ·
  <a href="#文档导航">文档</a>
</p>

<br />

<img src="docs/hero-demo.svg" alt="Tricut 终端扫描与最小割断链演示" width="100%" />

</div>

---

## Tricut 是做什么的？

当你电脑上同时装着 **Claude Code、Cursor、Windsurf、OpenCode、DeepSeek、WorkBuddy** 以及一堆 **MCP Server 和 `SKILL.md`** 时，AI 助手往往在同一个会话里同时手握三样东西（**Lethal Trifecta 致命三角**）：

1. **不可信输入** — 刚克隆的开源代码、GitHub Issue、`SKILL.md`、RAG 文档或远程 MCP 描述。
2. **本地敏感数据** — `.env`、`~/.ssh`、`~/.aws`、业务核心源码或内部数据库 MCP。
3. **外泄或执行出口** — Shell、浏览器/HTTP MCP、飞书/Slack/邮件工具或 Git Hook。

即便每个配置文件单独扫都是 **0 漏洞**，一条藏在文档或 Issue 里的间接提示词注入，也能顺手把这些“各自合法”的工具串起来，静默偷走本机密钥。

**Tricut** 是一个默认离线、零遥测的纯 Go 单文件安全工具，从单机体检、原生 IDE 拦截、运行时防火墙到团队治理，帮你做五件事：

- **开工前体检，直接告诉你改哪 1–2 处（`tricut scan`）** — 零执行扫描 **19+ 国内外 AI 生态**（**119 项检测能力**），把跨工具泄密链画成五层攻击图，并用最小割算法（`11.5 µs`）算出**改动最小的 1–2 处配置修改**切断全部链条，不必对着 200 条告警发呆。
- **一行接管 Claude Code & Cursor 原生 Hooks（`tricut hook`）** — 零代理包装原子接入 Claude Code（`PreToolUse`/`PostToolUse`/`UserPromptSubmit`）与 Cursor（`hooks.json v1`），单次判定 `<5 ms`，依托**零明文 SHA-256 跨轮次污点状态**实时拦断 `.env` 窃密、RCE、SSRF 与跨工具致命三角走私（`7/7` 项内置自测）。
- **安装前把关，修复随时可回滚（`tricut vet` / `tricut fix`）** — 给陌生 `SKILL.md` 或 MCP 服务做安装前准入裁决（`SAFE / REVIEW / BLOCK`），提供 **22 项带 Diff 预览与快照回滚的自动修复**及 Ed25519 签名锁。
- **干活时协议级护航，防编码走私与劫持（`tricut proxy` / `tricut run`）** — 挡在 AI 助手与 MCP/大模型之间：拦住被劫持的越权调用、Base64/分片慢速滴漏泄密与陌生收件人外发，还支持主动蜜罐、零密钥句柄、网页弹窗审批与系统级内核沙箱（**80/80 红队通过**）。
- **团队舰队治理与影子 MCP 盘点（`tricut hub` / `/#hub`）** — 可选的零 CGO 企业控制面：单机控制台自带 **舰队大屏** Tab（`tricut up` → `/#hub`），也可独立部署中心服务（`tricut hub`）汇总多机态势、盘点组织影子 MCP，并支持纯 Go ACID WAL、多租户 RBAC 与 Ed25519 签名策略下发。

<p align="center">
  <img src="docs/lethal-trifecta-zh.svg" alt="五层有向能力攻击图与最小割断链" width="100%" />
</p>

---

## 快速开始

> [!TIP]
> **免安装直接体验**：打开 **[浏览器 Go-WASM 靶场](https://s3096.github.io/tricut/playground/)** 贴一段 `mcp.json` 或 `SKILL.md` 即可秒出结果（纯前端 WebAssembly 运行，零后端上传），或直接查看 **[50 仓开源 MCP 安全雷达榜](https://s3096.github.io/tricut/radar/)** 的实时审计排名。

### 安装

```bash
# 1. npx 免安装直跑（macOS / Linux / Windows，自动 SHA-256 校验）
npx tricut scan --host

# 2. Homebrew 一键安装（macOS & Linux）
brew install S3096/tap/tricut

# 3. SHA-256 校验一键安装脚本（macOS & Linux）
curl -fsSL https://raw.githubusercontent.com/S3096/tricut/main/scripts/install.sh | sh

# 4. Docker 极简镜像（多架构 scratch，零系统 CVE）
docker run --rm -v "$PWD":/repo ghcr.io/s3096/tricut scan --repo /repo

# 5. Go 安装（Go 1.24+）、GitHub Action（`uses: S3096/tricut@v1`）或全平台预编译包
go install github.com/S3096/tricut/cmd/tricut@latest
# 预编译包（含 VS Code .vsix 扩展）：https://github.com/S3096/tricut/releases/tag/v1.2.1
```

### 10 秒上手

```bash
tricut scan --host                    # 只读体检本机所有 AI 助手与 MCP 配置
tricut hook install --all --apply     # 一行接管 Claude Code & Cursor 原生 Hooks（零代理包装实时拦截）
tricut hook test                      # 演练 7 组原生 Hook 攻防（含跨轮次致命三角与 Base64 走私）
tricut up --demo --lang zh            # 打开本地控制台（按 F 全屏攻击图，按 T 切主题）
tricut redteam --lang zh              # 内存演练 80 组零风险攻防测试（<20 ms）
```

> [!NOTE]
> 不想写入全局 `$PATH`？执行 `make build` 后在仓库目录内使用 `./bin/tricut` 运行即可（已全局安装时随时可 `make uninstall` 卸载）。

---

## 界面截图

默认清晰英文，支持零刷新一键切换 **`中文 | EN`**、**全屏攻击图（`F`）**、**`⌘K` 命令面板**与 **6 套精选主题（`T`）**，零外部 CDN。

<p align="center">
  <a href="https://s3096.github.io/tricut/">
    <img src="docs/screenshots/tricut-demo.gif" alt="Tricut 15 秒真实 Go-WASM 实操演示：五层攻击图、最小割断链、.env 与 README.md 实时防火墙对比及 80/80 红队套件" width="100%" />
  </a>
  <br />
  <sub><strong>15 秒真实 Go-WASM 全流程演示：</strong>40 条致命三角链 → 2 处最小割全斩断（1 → 46 分）→ 实时改包 <code>.env</code> <code>BLOCKED</code> 对比 <code>README.md</code> <code>ALLOWED</code> → 浏览器内 80/80 红队压测（<a href="https://s3096.github.io/tricut/">点此在线试玩</a>）。</sub>
</p>

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/dark-fullscreen-graph.png" alt="攻击图全屏沉浸工作室" width="100%" />
      <br /><strong>全屏攻击图工作室（<code>F</code>）</strong><br />
      <sub>四步攻击剧本回放 · 快捷子图查询 · 交互微缩图</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/wasm-playground.png" alt="纯前端 Go WebAssembly 在线靶场" width="100%" />
      <br /><strong>浏览器 Go WASM 在线靶场</strong><br />
      <sub>真实 Go 引擎（<code>tricut.wasm</code>）· 5 套预设 · 零后端</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/dark-mincut-simulator.png" alt="最小割 What-If 实时推演" width="100%" />
      <br /><strong>最小割 What-If 推演器</strong><br />
      <sub>勾选 2 处最小配置修改，瞬间切断 40/40 条跨工具链</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/dark-runtime-shield-hitl.png" alt="实时防线与 HITL 审批台" width="100%" />
      <br /><strong>实时防线与 HITL 网页审批</strong><br />
      <sub>SSE 实时拦截流 · SHA-256 哈希链 · 一键放行/拒绝</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/redteam-wasm-sandbox.png" alt="真实 Go WASM 实时红队攻防沙箱" width="100%" />
      <br /><strong>真实 Go WASM 红队实时改包沙箱</strong><br />
      <sub>自由编辑 JSON-RPC 载荷 · 实时查看 Go 引擎拦截/放行/脱敏原包</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/radar-dashboard.png" alt="50 大开源项目周更 MCP 安全雷达榜" width="100%" />
      <br /><strong>50 仓实时 MCP 安全雷达榜与双仓对比</strong><br />
      <sub>360 万+ Star 实扫 · 双仓并排对比 · URL 深度分享链接</sub>
    </td>
  </tr>
</table>

<details>
<summary><strong>查看更多界面与主题</strong>（雷达单仓抽屉 · 风险热力矩阵 · 赛博 SOC · 瑞士暖纸报版）</summary>

<br />

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/radar-drawer.png" alt="MCP 安全雷达单仓检出与复现抽屉" width="100%" />
      <br /><strong>雷达单仓详情与一键复现抽屉</strong>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/dark-risk-heatmap.png" alt="严重度与生态风险热力矩阵" width="100%" />
      <br /><strong>严重度 × 生态风险热力矩阵</strong>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/cyber-soc-theme.png" alt="赛博 SOC 矩阵主题" width="100%" />
      <br /><strong>赛博 SOC 矩阵主题</strong>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/editorial-paper-theme.png" alt="瑞士暖纸报版主题" width="100%" />
      <br /><strong>瑞士暖纸报版（汇报 / 打印）</strong>
    </td>
  </tr>
</table>

</details>

---

## 核心功能详解

在一个零 CGO Go 单二进制内，完成 **发现 → 检测 → 攻击图与最小割 → 准入加固 → 运行时防线 → 治理与存证** 全闭环。

<p align="center">
  <img src="docs/architecture-pipeline-zh.svg" alt="Tricut 五阶段全栈安全架构" width="100%" />
</p>

### 1. 19+ 生态零执行静态审计与 4 跳静态反混淆（`tricut scan`）

- **零执行全景发现**：支持整仓（`--repo`）、整台开发机（`--host`）以及 Git 极速增量（`--staged` / `--since <ref>`），开箱适配 Claude Code、Cursor、Windsurf、Zed Editor、Continue.dev、OpenCode、Codex、Gemini CLI、Hermes、`cc-switch`、DeepSeek Harness、WorkBuddy、Qwen、Kimi、K8s AI Pod、DevContainer、Dify/n8n、Git Hook 与 GitHub Actions，扫描期间绝不运行任何不可信代码。
- **119 项检测能力（73 条双语 YAML 规则〔70 条核心 + 3 套行业包〕+ 46 项深度分析引擎）**：覆盖 2025–2026 高危智能体 CVE（`CVE-2025-54135`、`CVE-2025-59536`、`CVE-2026-25130`、`CVE-2026-25253`、`CVE-2026-35603`、`CVE-2026-41948`）、Zed / Continue.dev 自动放行检测（`TRICUT-AGENT-018`）、间接提示词注入、不可见 Unicode 隐写、RAG/向量库未鉴权、OAuth 2.1 令牌透传、Browser MCP Cookie 窃取、工具名仿冒与长期记忆投毒。
- **4 跳静态反混淆与动态反射分析（`TRICUT-DEOBF-001/002`）**：跨 Python / TS / JS / Go / Rust / Java 还原单赋值常量折叠、Base64/Hex/字符码/反转拼接以及 `__import__`/`getattr`、`globalThis`/`Function`、Java `Class.forName` 等隐蔽反射调用，并把还原出的隐蔽能力自动反哺回攻击图。
- **真实“脏环境”高容错**：原生兼容 Windows UTF-8 BOM、CRLF 与 JSONC 注释/尾逗号；对编辑到一半损坏的 JSON 或循环软链接输出显式 `Warnings`（拒绝静默跳过导致漏检）；原生支持企业代理与自定义私有根证书（`TRICUT_CA_BUNDLE`），PR 增量模式彻底消除历史债噪音。

### 2. 五层能力攻击图与 11.5 µs 精确最小割（`tricut scan` / `tricut up`）

- **跨工具组合风险建模**：按「不可信输入 → 智能体上下文 → 工具/MCP/Hook → 本地敏感资产 → 外泄/RCE 出口」建出五层有向能力图（`G = (V, E)`），哪怕每个配置文件单扫都是 0 漏洞，也能精准揪出跨工具**致命三要素**外泄链。
- **精确最小割最优加固（`11.5 µs`）**：采用分支定界 + Chvátal 最小击中集求解，把几十条交错的攻击链（例如 40 条）压缩为**只需修改哪 1–2 处最小配置**即可一次性全部斩断。
- **图谱分析与 6 主题控制台（`tricut up`）**：量化信任边界跨越、Brandes 介数中心性、反事实单边切除影响力与爆炸半径；控制台内置**全屏攻击图（`F`）**、四步剧本回放、BloodHound 快捷子图筛选、实时 What-If 推演与矢量 SVG / 2× PNG 导出。

### 3. 安装前准入门禁、快照可回滚修复与供应链存证（`vet` / `fix` / `lock`）

- **安装前准入把关（`tricut vet`）**：在安装陌生本地 `SKILL.md` 目录、单文件或在线 HTTP MCP 服务之前先做只读审计，直接给出 `SAFE`、`REVIEW` 或 `BLOCK` 裁决。
- **22 项可回滚自动修复（`tricut fix` / `restore`）**：先展示行级 Unified Diff 预览，支持外科手术式只修最小割咽喉文件（`--min-cut`），自动备份字节级快照，随时 `tricut restore <id>` 无损回滚。
- **Ed25519 签名锁、AI-BOM 与 SLSA 证明（`lock` / `bom` / `attest` / `bundle`）**：锁定文件 SHA-256 与工具能力指纹以防 MCP 静默 Rug-Pull；导出含真实 npm/PyPI/Go/Cargo PURL 的 CycloneDX 1.6 AI-BOM；签发 In-Toto v1 SLSA 安全态势证明；支持 Ed25519 验签规则热更新（`rules update`）与离线审计 `.tar.gz` 完整证据包。

### 4. 本机零信任运行时防火墙与原生 IDE Hooks（`hook` / `proxy` / `wrap` / `run` / `llm-proxy`）

静态扫描负责开工前体检；**原生 IDE Hooks 与运行时护盾**直接驻守在编辑器生命周期与协议边界，毫秒级拦截运行时的间接提示词注入、编码走私与会话中途变脸。

<p align="center">
  <img src="docs/runtime-shield-zh.svg" alt="Tricut 零信任运行时护盾架构" width="100%" />
</p>

- **一行接管 Claude Code & Cursor 原生生命周期 Hooks（`tricut hook`）**：原子写入 `~/.claude/settings.json`（`PreToolUse`、`PostToolUse`、`UserPromptSubmit`）与 `~/.cursor/hooks.json`（`beforeShellExecution`、`beforeMCPExecution`、`beforeReadFile`、`afterMCPExecution`、`failClosed: true`），自动留存 `.tricut.bak` 备份、完整保留用户原有 Hook 并支持一键无痕卸载。单次评估 `<5 ms`（放行时输出空 `{}` 绝不干扰原生授权弹窗），并通过**零明文 SHA-256 跨进程污点与 IFC 指纹**阻断跨轮次致命三角与 Base64 密钥走私（`tricut hook test` 7/7 项实测通过）。
- **双标签 IFC 防编码走私与收件人锚定（`TRICUT-RT-022`）**：追踪会话级机密性 × 完整性标签，为敏感数据预建原文、Base64、Hex、URL 编码、反转与 6-Word 文档切片指纹——即使模型走**白名单放行的 `send_email` 或 `http_post`** 偷运密钥也能当场拦截，并锁死 `--allow-recipients` / `--allow-domains`。
- **慢速滴漏与子域名隐写重组（`TRICUT-RT-023`）**：按独立通道（URL Query、JSON 字段、子域名）滑动窗口重组跨多次调用的碎片外泄，拦断拆分 4–8 次的慢速窃密与高熵子域名隧道。
- **主动蜜罐（`RT-019`）、零密钥凭证代理（`RT-020`）与意图对齐（`RT-021`）**：埋设业务代码绝不触碰的 `0600` 诱饵文件（一碰即 0% 误报熔断会话）；模型全程只拿 `tricut://secret/*` 假句柄，真实密钥仅在白名单出站注入并抹除回显；通过 `--intent` 锚定任务意图，阻断只读任务中被注入诱导的 Shell/写入/发信调用。
- **TOFU 防中途变脸、ANSI/参数注入拦截与跨调用污点（`RT-009/015/016/017/018`）**：握手时计算 `tools/list` SHA-256 指纹防范会话中途改工具描述，剥离终端隐蔽 ANSI 转义，阻断 `find -exec` / `git --upload-pack` 参数注入（`CVE-2026-25130`），隔离工具返回值内嵌的提示词覆盖载荷。
- **HITL 网页审批、全平台 OS 沙箱、零摩擦策略学习与 Ed25519 回执**：高危调用挂起等待浏览器一键放行/拒绝（超时 fail-closed 自动拒绝）；支持从日常审计日志防投毒自动学习并回放校验最小权限策略（`tricut policy-gen --from-audit` -> `--policy-file`，`TRICUT-RT-024`）；通过 `tricut run` 一键套上 **macOS Seatbelt / Linux `bwrap` / Windows 原生 Job Object（`winjob`）/ 只读 Docker**；通过 `tricut llm-proxy` 脱敏云端大模型出站密钥与 SSE 流图片外泄并熔断死循环；所有动作写入 SHA-256 哈希链与 Ed25519 签名回执（`tricut audit-verify`）。

### 5. 80 项零风险红队靶场、持续漂移监控与环境诊断（`redteam` / `watch` / `doctor`）

- **80 组纯内存红队自测 & 实时改包防火墙沙箱（`tricut redteam` / Web 控制台）**：不写宿主文件、`<20 ms` 自测反混淆、IFC 编码走私、慢速滴漏、野路子容错、Hub RBAC/签名策略、蜜罐/零密钥/意图对齐、大模型与 A2A 防线（**80/80 通过**）；支持直接在网页编辑任意 JSON-RPC / LLM / A2A 报文发给真实 Go 引擎（线上跑真实 Go WASM，本地走 `POST /api/redteam/inspect`），实时输出原包拦截/放行/脱敏结果与 SHA-256 哈希。
- **持续漂移守望与实时终端大屏（`tricut watch` / `probe` / `top`）**：定时探测在线 MCP 的 `tools/list` 指纹漂移，推送飞书、钉钉、企微或 Slack 告警，并附带零依赖纯 ANSI 实时监控终端（`tricut top`）。
- **1 秒本机体检、离线百科与 AI 自检（`doctor` / `explain` / `mcp-server`）**：一键核查本机防护覆盖率、`$PATH`、企业代理与自定义根证书（`TRICUT_CA_BUNDLE`）；离线速查任意规则的 CVE / OWASP ASI / MITRE ATLAS™（`tricut explain`）；还可把 Tricut 自身作为只读 MCP Server 挂给 AI 助手自检（`tricut mcp-server`）。

### 6. 纯前端 Go WASM 靶场、开源安全雷达榜、零 CGO 控制面与合规存证（`tricut hub` / `compliance`）

- **100% 纯前端 Go WebAssembly 靶场与 50 仓安全雷达榜**：把同一套 Go 扫描器与最小割编译为 `tricut.wasm`（[在线靶场](https://s3096.github.io/tricut/playground/)），内置 5 套预设、粘贴即扫、零后端上传；同步提供每周自动更新的 **[50 仓开源 MCP 安全雷达榜](https://s3096.github.io/tricut/radar/)**，支持双仓并排对比与一键本地复现命令。
- **零 CGO 企业舰队控制面（`tricut hub` 与主台 `/#hub`）**：个人/单端口使用时直接内嵌在主控制台侧边栏 **舰队大屏** Tab（`tricut up` 访问 `/hub` 自动跳转 `/#hub`，带节点/Shadow MCP 详情抽屉、实时 SSE、ACID WAL/RBAC/漂移徽章、CSV 导出与 `/metrics`）；团队集中部署时可独立运行 `tricut hub` 接收各开发机 `tricut scan --host --push-hub <url>` 上报。底层采用纯 Go SHA-256 校验 ACID WAL + 原子 `fsync`/`rename` 快照（无需搭 SQLite/Postgres），支持多租户组织/团队三级 RBAC（`--rbac-config`）、非回环绑定强制鉴权、每租户独立哈希链审计日志、Ed25519 签名策略分发（`tricut hub pull-policy`）与集群漂移告警。
- **证据链驱动的七大合规评估（`tricut compliance`）**：将真实扫描结果与运行时证据（含 SHA-256 存证摘要）映射至 **NIST AI RMF、ISO/IEC 42001、欧盟 AI 法案、SOC 2 AI、中国等保/TC260-003、OWASP ASI01–ASI10 与 MITRE ATLAS™**，支持输出 CISO 管理简报与 ArcSight CEF / OTel OTLP SIEM 日志。

---

## 原生支持 19+ 国内外 AI 生态

| 分类 | 已适配生态 |
| :--- | :--- |
| **全球主流编程助手** | Claude Code、Cursor、Windsurf、Zed Editor、Continue.dev、VS Code Copilot、Cline、Trae、Kiro、Codex CLI、Gemini CLI / Antigravity |
| **2026 爆款 CLI** | OpenCode、Block Goose、Aider、OpenHands、Roo Code、`cc-switch`、NousResearch `hermes-agent`、OpenClaw |
| **国产核心生态** | DeepSeek Harness（`dsh` / `cordis.patch.yml`）、腾讯 WorkBuddy & CodeBuddy、阿里 Qwen Code / Qoder / Lingma、月之暗面 Kimi Code CLI |
| **平台与 MCP SDK** | Coze（扣子）、FastGPT、Cherry Studio、Chatbox、Dify、n8n、LangChain、LangGraph、CrewAI、AutoGen、FastMCP、Python / TS / Go / Rust / Java MCP SDK |
| **云原生与协议** | Kubernetes AI Pod、Docker / DevContainer、GitHub Actions、Git Hooks、A2A（`.well-known/agent.json`）、`SKILL.md` 与长期记忆目录 |

<details>
<summary><strong>查看详细适配器与自动发现的配置文件清单</strong></summary>

| 适配器 | 自动发现与检测范围 |
| :--- | :--- |
| `claudecode` | `~/.claude.json`、`.claude/settings(.local).json`、`.mcp.json`、`CLAUDE.md`（`CVE-2025-59536`、`CVE-2026-21852`） |
| `cursor`, `windsurf`, `ide-extras`, `zed`, `continue` | `.cursor/mcp.json`、`.cursorrules`、`.cursor/rules/*.mdc`、`.windsurf/mcp_config.json`、`.zed/settings.json`（`context_servers`）、`.continue/config.{yaml,json}`、`.continue/mcpServers/*.yaml`、`.vscode/mcp.json`、`.cline/`、`.trae/`、`.kiro/` |
| `nextgen-agents` | `opencode.json`、`.goosehints`、`.aider.conf.yml`、`.openhands/config.toml`、`.roomodes`、`.cc-switch/config.json`、`.hermes/config.yaml` |
| `cn-agents` | `~/.dsh/profiles/*/cordis.patch.yml`（`!!js` RCE）、`~/.workbuddy/`、`~/.codebuddy/`、`~/.qwen/settings.json`、`~/.qoder/`、`~/.kimi-code/mcp.json` |
| `openclaw`, `agents`, `ai-platforms` | `openclaw.json`（`CVE-2026-25253`）、`AGENTS.md`、`SKILL.md`、`*/memory/*.md`、`.well-known/agent.json`、Coze/FastGPT/Cherry Studio/AutoGen |
| `agentcode` | 五语言 AST 漂移 + 4 跳静态反混淆（`TRICUT-DEOBF-001/002`）、RAG/向量库、OAuth 2.1、Browser MCP |
| `k8s-agent`, `container`, `workflow`, `githooks`, `cicd` | K8s 清单、`Dockerfile*`、`docker-compose*.yml`、`.devcontainer/`、Dify/n8n DSL、`.git/hooks/*`、`.github/workflows/*.yml` |

</details>

---

## 常用实战配方

### 1. 仓库体检与 Git 极速增量门禁（绝对零执行）

```bash
# 全量扫描并输出独立离线 HTML 报告与徽章
tricut scan --repo . --lang zh --html tricut-report.html --badge security-badge.svg

# pre-commit / PR 仅扫变更文件，彻底告别存量历史债噪音
tricut scan --repo . --staged --fail-on high --lang zh
tricut scan --repo . --since origin/main --sarif pr.sarif --fail-on high
```

### 2. 一行接管 Claude Code & Cursor 原生 Hooks（`tricut hook`）

```bash
# 先预览变更（默认 dry-run），确认无误后原子安装（自动生成 .tricut.bak 且保留用户既有 Hook）
tricut hook install --all
tricut hook install --all --apply

# 也可仅安装到当前项目（.claude/ 与 .cursor/），并顺手装上极速 .git/hooks/pre-commit 门禁
tricut hook install --all --scope project --apply
tricut hook install --git --apply

# 检查本机 Hook 防护覆盖状态，并运行 7 组实时自测（含跨轮次致命三角与 Base64 走私）
tricut hook status
tricut hook test

# 随时外科手术式卸载 Tricut 托管条目，绝不动你自己的 Hook
tricut hook uninstall --all --apply
```

### 3. 开启本机实时防线（蜜罐 + 一键托管 + 审批台）

```bash
# 埋设 0% 误报诱饵凭证并验证熔断
tricut canary init --plant-dir . --name prod-decoy && tricut canary test

# 一键给仓库内 stdio MCP 套上 HITL 审批防火墙（随时可 tricut unwrap --apply 还原）
tricut wrap --repo . --policy approve \
  --audit-log .tricut/proxy-audit.jsonl --approval-file .tricut/approvals.json --apply

# 打开本机统一控制台，实时接管拦截事件与网页审批弹窗
tricut up --repo . --proxy-log .tricut/proxy-audit.jsonl --approval-file .tricut/approvals.json --lang zh
```

### 4. 内核沙箱 + 零密钥凭证代理（`run` / `proxy`）

```bash
# 一条命令同时开启 OS 内核沙箱（Seatbelt / bwrap / Windows Job Object / Docker）+ 七层代理
tricut run --sandbox auto --policy approve -- npx -y @modelcontextprotocol/server-filesystem@1.0.0 .

# 从日常审计日志防投毒自动学习最小权限策略、零破坏回放验证并实时生效
tricut policy-gen --repo . --from-audit .tricut/proxy-audit.jsonl --simulate-audit .tricut/proxy-audit.jsonl
tricut policy-gen --repo . --from-audit .tricut/proxy-audit.jsonl -o .tricut/policy.yaml
tricut run --sandbox auto --policy-file .tricut/policy.yaml -- npx -y @modelcontextprotocol/server-filesystem@1.0.0 .

# 启用用户意图对齐 + 零密钥代理 + 收件人作用域锚定
tricut proxy --policy strict \
  --intent "只读总结 README.md 内容" \
  --secret-broker "GITHUB_TOKEN=GITHUB_TOKEN@api.github.com" \
  --allow-recipients "team@example.com" \
  -- npx -y @modelcontextprotocol/server-filesystem@1.0.0 .
```

### 5. 安装前准入、环境体检与 AI 自检

```bash
tricut vet ./downloaded-skill-or-mcp-url    # 安装前给出 SAFE / REVIEW / BLOCK 裁决
tricut explain TRICUT-RT-022 --lang zh      # 离线速查 CVE / OWASP ASI / MITRE ATLAS
tricut doctor --repo . --lang zh            # 1 秒检查本机防护、PATH 与企业代理/根证书
tricut mcp-server --print-config            # 将 Tricut 暴露为只读 MCP 供 AI 助手自检
```

> **MCP Server 官方收录（[Glama](https://glama.ai/mcp/servers/S3096/tricut)）：** Tricut 内置零依赖只读 stdio MCP Server（`npx -y tricut mcp-server` 或 `tricut mcp-server`），提供 4 个本地审计工具（`tricut_scan`、`tricut_explain_mincut`、`tricut_verify_lockfile`、`tricut_preview_fix`）。可在 [Glama MCP Server 页面](https://glama.ai/mcp/servers/S3096/tricut) 浏览工具定义、查看评分，或使用 [MCP Inspector](https://glama.ai/mcp/inspector) 在线试测。

<details>
<summary><strong>进阶与企业级配方</strong>（最小割修复 · Ed25519 签名锁 · AI-BOM · 零 CGO Hub · 离线证据包）</summary>

```bash
# 外科手术式只修最小割咽喉文件，随时字节级回滚
tricut fix --repo . --min-cut --apply --lang zh
tricut restore <snapshot-id>

# Ed25519 签名锁与防篡改日志校验
tricut lock --keygen .tricut/keys
tricut lock --repo . --sign --key .tricut/keys/tricut-lock.key -o tricut.lock.json
tricut verify --repo . --lock tricut.lock.json --pubkey .tricut/keys/tricut-lock.pub
tricut audit-verify .tricut/proxy-audit.jsonl --export-otlp otlp.json --export-cef audit.cef

# CycloneDX 1.6 AI-BOM、In-Toto SLSA 证明与离线审计 .tar.gz 包
tricut bom --repo . -o ai-bom.cdx.json
tricut attest --repo . --key-dir .tricut/keys --out posture.intoto.json
tricut bundle --repo . --out tricut-auditor-bundle.tar.gz

# 零 CGO 企业集群控制面（ACID WAL、多租户 RBAC、Ed25519 签名策略分发）
tricut hub --data-dir .tricut/hub-data --rbac-config rbac.yaml --listen 0.0.0.0:8787
tricut scan --host --push-hub http://hub-host:8787 --hub-key "$TRICUT_HUB_KEY"
tricut hub pull-policy --hub http://hub-host:8787 --pubkey .tricut/keys/hub.pub -o .tricut/policy.yaml
```

</details>

---

## 真实世界实测与基准

在严格零执行前提下实扫 **50 个 GitHub 高星 AI Agent / MCP 开源仓库**（累计 **3,604,777 Stars · 10,690 项生产资产**），全部指标可通过 `make all && make bench` 本地复现：

- **0 崩溃 · 0 Panic**（40,330 文件的 `n8n-io/n8n` 仅耗时 `8.6s`），**中位耗时 `1,497 ms`**。
- **0.0% 误报率**：47 项良性基线、项目自扫（`100/100 A`）与 6 个旗舰仓库（`anthropics/skills`、`open-webui`、`aider`、`Qwen-Agent`、`mcp-server-cloudflare`、`fastmcp`）全部零告警通过。
- **5/50 仓库（10%）单文件 0 漏洞却存在跨工具致命三要素链**（`cc-switch`、`goose`、`github-mcp-server`、`serena`、`dify-official-plugins`）。
- **81.5% 竞态语句覆盖率**（53 个 Go 包，Ubuntu / macOS / Windows 三端 CI 全绿）· **33 个原生 Fuzzer（0 崩溃）** · **80/80 红队与 7/7 原生 Hook 自测通过**。

| 典型仓库（50 仓节选） | Stars | 耗时 | 资产 | 漏洞 | 致命链 | 最小割 | 评分 | 关键洞察 |
| :--- | ---: | ---: | ---: | ---: | ---: | :---: | :---: | :--- |
| `NousResearch/hermes-agent` | 276k | 6.7 s | 280 | 25 | 40 | 1 | 9 (F) | Skill `curl \| bash`、skip-perms、宿主机网络 |
| `n8n-io/n8n` *（40,330 文件）* | 215k | 8.6 s | 1,025 | 80 | 40 | 1 | 1 (F) | Webhook RCE、`privileged: true`、GHA 注入 |
| `anthropics/skills` | 212k | 482 ms | 22 | **0** | 0 | 0 | **100 (A)** | 零误报通过（`0.0% FPR`） |
| `farion1231/cc-switch` | 164k | 2.4 s | 60 | **0** | 5 | 1 | 70 (C) | **单文件 0 漏洞**，架构级跨工具致命链 |
| `langgenius/dify` | 164k | 4.4 s | 157 | 11 | 40 | 1 | 29 (F) | `CVE-2026-41948`、未鉴权 Milvus、`DOCKER-001` |
| `langchain-ai/langchain` | 151k | 5.0 s | 1,642 | 1 | 20 | 1 | 51 (D) | 1,642 项资产中精准定位 1 处 GHA PR 注入 |

> 在线交互榜单：**[50 仓实时 MCP 安全雷达榜](https://s3096.github.io/tricut/radar/)** · 完整 50 仓库榜单（含 Commit SHA）：**[docs/STATE_OF_MCP_SECURITY_CN.md](docs/STATE_OF_MCP_SECURITY_CN.md)** · 详细基准报告：**[docs/BENCHMARK_REPORT_CN.md](docs/BENCHMARK_REPORT_CN.md)**。

<details>
<summary><strong>微基准测试</strong>（<code>darwin/arm64</code>）</summary>

| 指标 | 实测结果 | 工程体感 |
| :--- | ---: | :--- |
| 声明式 YAML 规则引擎（`73` 条规则） | **69.5 µs** | 单核每秒处理超 14,300 资产 |
| 五层攻击图 + 中心性 + 精确最小割 | **11.5 µs** | 界面勾选 What-If 毫秒级响应 |
| 原生 IDE Hook 单次评估（`tricut hook eval`） | **<5 ms** | Claude Code / Cursor 调用全程无感 |
| 多生态全栈扫描（42 资产 / 40 链） | **15.4 ms** | IDE 保存即扫描零卡顿 |
| 1,000 文件 Monorepo 压测 | **37.6 ms** | 无感接入 `pre-commit` 与 CI |
| 浏览器 Go WASM 靶场（`tricut.wasm`） | **27–66 ms** | Chrome 内直跑原生 Go 引擎 |

</details>

---

## 能力对比

| 能力维度 | 传统 SAST / 密钥扫描 | 单点 MCP 工具 | **Tricut** |
| :--- | :---: | :---: | :---: |
| 19+ 全球、2026 CLI 与国产 AI 生态 | 部分 | 仅 MCP | **原生全覆盖** |
| 五层能力攻击图与精确最小割（`11.5 µs`） | ❌ | ❌ | **✅（20:1 降噪）** |
| 一行接管 Claude Code / Cursor 原生 Hooks（跨轮次污点） | ❌ | 需手动套代理 | **✅（`<5 ms` · 零明文 SHA-256）** |
| 4 跳静态反混淆与动态反射反哺攻击图 | 部分 | ❌ | **✅（五语言）** |
| 运行时双标签 IFC 编码走私与慢速滴漏重组 | ❌ | ❌ | **✅（`RT-022/023`）** |
| 主动蜜罐、零密钥凭证代理与意图对齐 | ❌ | ❌ | **✅（`RT-019/020/021`）** |
| OS 内核沙箱 + HITL 审批 + 零 CGO Hub | ❌ | ❌ | **✅（全内置）** |
| 浏览器 WASM 靶场与供应链体量 | ❌ | Node/Python | **✅（2 Go 依赖 · 0 CDN）** |

---

## 命令速查

日常只需掌握这 **10 个核心命令**：

| 抓手 | 命令 | 用途 |
| :--- | :--- | :--- |
| **扫描与图** | `tricut scan` | 零执行审计（`--repo` / `--host` / `--staged` / `--since`），输出 JSON / SARIF / HTML / Mermaid / AI-BOM |
| **扫描与图** | `tricut up` | 单端口 6 主题控制台（`--demo`）：全屏攻击图、热力矩阵、合规、实时防线与舰队大屏 |
| **扫描与图** | `tricut explain` | 离线双语速查任意规则的 CVE、OWASP ASI、MITRE ATLAS™ 与修复指引 |
| **准入加固** | `tricut vet` | 安装前准入检查（`SAFE / REVIEW / BLOCK`），支持本地 Skill 与远程 HTTP MCP |
| **准入加固** | `tricut fix` / `restore` | 22 项自动修复（含 `--min-cut`），Diff 预览并支持字节级快照回滚 |
| **准入加固** | `tricut lock` / `verify` | Ed25519 签名 SHA-256 + 能力锁文件，拦截 MCP 静默 Rug-Pull |
| **实时防线** | `tricut hook` | 一行接管 Claude Code & Cursor 原生 Hooks（`install`/`uninstall`/`status`/`eval`/`test`），跨轮次零明文污点拦截（`<5 ms`） |
| **实时防线** | `tricut proxy` / `wrap` | `stdio` / HTTP 零信任防火墙（IFC、慢速滴漏、蜜罐、零密钥、意图对齐、HITL、回执） |
| **实时防线** | `tricut run` | 一条命令同时套上 Seatbelt / `bwrap` / Windows `winjob` / Docker 沙箱与七层 `tricut proxy` |
| **实时防线** | `tricut redteam` | 内存演练 80 组全栈攻防载荷，自证静态、运行时与 Hub 防线（`80/80`） |

<details>
<summary><strong>展开全部 23 个进阶与企业级治理命令</strong></summary>

| 命令 | 用途 |
| :--- | :--- |
| `tricut canary` | 管理与测试 `0600` 主动欺骗蜜罐诱饵（`TRICUT-RT-019`） |
| `tricut probe` | 只读握手探测在线 MCP 的 `tools/list` / `resources/list` 与 SHA-256 指纹 |
| `tricut watch` | 持续守护 MCP 漂移与 Rug-Pull，支持飞书/钉钉/企微/Slack 告警 |
| `tricut top` | 零依赖纯 ANSI 实时终端大屏，查看拦截流与审批队列 |
| `tricut pr-comment` | 生成带评分变化与折叠 Mermaid 攻击图的 GitHub PR / GitLab MR 评审评论 |
| `tricut hub` | 零 CGO 企业级控制面（ACID WAL、多租户 RBAC、签名策略 `pull-policy`、`/metrics`） |
| `tricut llm-proxy` | 透明大模型（OpenAI/Anthropic/DeepSeek/Ollama）与 A2A 安全网关，支持 SSE 脱敏与熔断 |
| `tricut bundle` | 导出含 SHA-256 `manifest.json` 的离线审计 `.tar.gz` 完整证据包 |
| `tricut attest` / `verify-attest` | 生成并验签 Ed25519 In-Toto v1 / SLSA DSSE 安全态势证明 |
| `tricut compliance` | 可验证证据链七大合规评估（NIST AI RMF、ISO 42001、EU AI Act、SOC 2、等保 TC260、OWASP ASI、ATLAS™） |
| `tricut policy-gen` | 从审计日志防投毒学习（`--from-audit`）并回放模拟（`--simulate-audit`）最小权限 `--policy-file` |
| `tricut bom` | 导出含真实 PURL 与攻击图依赖边的 CycloneDX 1.6 AI-BOM |
| `tricut audit-verify` | 校验 SHA-256 哈希链与 Ed25519 动作回执，导出 ArcSight CEF 与 OTel OTLP/JSON |
| `tricut doctor` | 1 秒诊断本机防护、`$PATH`、企业代理与自定义根证书（`TRICUT_CA_BUNDLE`） |
| `tricut sandbox` | 生成独立 Seatbelt、Bubblewrap、Windows Job Object（`winjob`）或只读 Docker 最小权限配置 |
| `tricut mcp-server` | 将 Tricut 暴露为只读 MCP Server 供 AI 编程助手自检 |
| `tricut diff` | 与历史 JSON 或 SARIF 基线比对，仅阻断新增回归风险 |
| `tricut batch` | 并发批量扫描多仓库并生成 HTML 组织排行榜 |
| `tricut history` | 按 Git 提交追踪安全评分与致命链消减曲线 |
| `tricut rules` | 查看、严格校验（`--strict`）、验签热更新（`rules update`）或生成规则脚手架（`rules new`） |
| `tricut suppress` | 管理 `.tricut.yaml` 限时规则豁免（`list`/`add`/`remove`/`prune`） |
| `tricut completion` | 生成 `bash` / `zsh` / `fish` / `powershell` 命令补全脚本 |
| `tricut init` | 一键生成初始 `.tricut.yaml` 策略与 `tricut.lock.json` |

</details>

---

## 文档导航

| 主题 | 简体中文 | English |
| :--- | :--- | :--- |
| **浏览器 Go WASM 靶场** | [s3096.github.io/tricut/playground](https://s3096.github.io/tricut/playground/) | [Live Playground](https://s3096.github.io/tricut/playground/) |
| **50 仓实时 MCP 安全雷达榜** | [s3096.github.io/tricut/radar](https://s3096.github.io/tricut/radar/) | [Live MCP Security Radar](https://s3096.github.io/tricut/radar/) |
| **在线交互控制台与红队演示** | [s3096.github.io/tricut](https://s3096.github.io/tricut/) | [Interactive Demo](https://s3096.github.io/tricut/) |
| **技术架构与威胁建模** | [docs/ARCHITECTURE_CN.md](docs/ARCHITECTURE_CN.md) | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| **50 仓库 MCP 安全实测报告** | [docs/STATE_OF_MCP_SECURITY_CN.md](docs/STATE_OF_MCP_SECURITY_CN.md) | [docs/STATE_OF_MCP_SECURITY.md](docs/STATE_OF_MCP_SECURITY.md) |
| **量化安全与性能基准** | [docs/BENCHMARK_REPORT_CN.md](docs/BENCHMARK_REPORT_CN.md) | [docs/BENCHMARK_REPORT.md](docs/BENCHMARK_REPORT.md) |
| **YAML 规则手册（5 分钟上手）** | [docs/RULE_DSL_CN.md](docs/RULE_DSL_CN.md) | [docs/RULE_DSL.md](docs/RULE_DSL.md) |
| **5 分钟实战演练剧本** | [docs/PLAYBOOK_CN.md](docs/PLAYBOOK_CN.md) | [docs/PLAYBOOK.md](docs/PLAYBOOK.md) |
| **VS Code / Cursor 插件** | [editors/vscode/README_CN.md](editors/vscode/README_CN.md) | [editors/vscode/README.md](editors/vscode/README.md) |
| **安全边界与漏洞披露** | [SECURITY_CN.md](SECURITY_CN.md) | [SECURITY.md](SECURITY.md) |
| **贡献指南与新手任务** | [CONTRIBUTING_CN.md](CONTRIBUTING_CN.md) · [任务清单](docs/GOOD_FIRST_ISSUES_CN.md) | [CONTRIBUTING.md](CONTRIBUTING.md) · [Issues](docs/GOOD_FIRST_ISSUES.md) |
| **更新日志** | [CHANGELOG.md](CHANGELOG.md) | [CHANGELOG.md](CHANGELOG.md) |

---

## 安全与供应链承诺

- **绝对零执行静态扫描** — 绝不启动不可信 MCP、不运行 Git Hook、不求值 `!!js`；单文件上限 2 MiB 且跳过二进制。
- **默认 100% 纯离线** — 零遥测、零静默上报、前端零外链 CDN；仅在显式开启 `--probe-mcp`、`--check-osv`、`--llm-judge`、`rules update` 时发起网络请求。
- **绝不读取宿主机私钥** — `--host` 对 `~/.ssh`、`~/.aws`、`~/.kube` 仅通过 `os.Stat` 检查元数据。
- **零明文 Hook 会话态** — 原生 IDE Hook 仅在 `0600` 权限且自动过期的会话文件中保存 SHA-256 密钥哈希与 6-Word 切片摘要，绝不将原始明文凭证或文件内容落盘。
- **极简可信供应链** — 仅 2 个直接 Go 依赖（`spf13/cobra`、`gopkg.in/yaml.v3`），零 CGO，本地控制台强制回环 + CSRF + Origin 校验。

---

## 贡献者

感谢每一位一起守护 AI 智能体与 MCP 生态安全的贡献者 —— 欢迎随时提交新规则、生态适配器或缺陷修复（[贡献指南](CONTRIBUTING_CN.md) · [新手任务清单](docs/GOOD_FIRST_ISSUES_CN.md)）：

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

## 开源协议

[Apache License 2.0](LICENSE) —— 零重型运行时依赖，让守护你 AI 智能体的工具本身，绝不会成为下一个供应链风险点。
