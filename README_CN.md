<a id="readme-top"></a>

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand-banner-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/brand-banner-light.svg" />
  <img src="docs/brand-banner-dark.svg" alt="Tricut — 开源 AI 智能体与 MCP 安全工具" width="100%" />
</picture>

<br />

### 帮 Claude Code、Cursor 与 MCP 防住“跨工具泄密”与“运行时劫持”。

<sub>零 CGO 纯 Go 单二进制（<code>v2.1.0</code>）· 仅 2 个 Go 依赖 · 默认纯离线 · 0 遥测</sub>

<p>
  <a href="https://s3096.github.io/tricut/playground/"><img src="https://img.shields.io/badge/%E5%9C%A8%E7%BA%BF_WASM_%E9%9D%B6%E5%9C%BA-7C3AED?style=for-the-badge&logo=webassembly&logoColor=white" alt="浏览器 WASM 在线靶场" /></a>
  <a href="https://s3096.github.io/tricut/radar/"><img src="https://img.shields.io/badge/50_%E4%BB%93_MCP_%E5%AE%89%E5%85%A8%E9%9B%B7%E8%BE%BE-D97706?style=for-the-badge&logo=statuspage&logoColor=white" alt="50 仓 MCP 安全雷达榜" /></a>
  <a href="https://s3096.github.io/tricut/"><img src="https://img.shields.io/badge/%E5%9C%A8%E7%BA%BF%E4%BA%A4%E4%BA%92%E6%8E%A7%E5%88%B6%E5%8F%B0-2563EB?style=for-the-badge&logo=googlechrome&logoColor=white" alt="在线交互控制台" /></a>
</p>

<p>
  <a href="https://github.com/S3096/tricut/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/S3096/tricut/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=CI" alt="CI 状态" /></a>
  <a href="https://github.com/S3096/tricut/releases/tag/v2.1.0"><img src="https://img.shields.io/badge/release-v2.1.0-3B82F6?style=flat-square" alt="版本 v2.1.0" /></a>
  <a href="https://www.npmjs.com/package/tricut"><img src="https://img.shields.io/npm/v/tricut?style=flat-square&color=CB3837&logo=npm&logoColor=white" alt="npm tricut" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-10B981?style=flat-square" alt="Apache-2.0 协议" /></a>
  <a href="https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.S3096/tricut"><img src="https://img.shields.io/badge/MCP_Registry-active-10B981?style=flat-square" alt="Official MCP Registry 官方收录" /></a>
  <a href="https://glama.ai/mcp/servers/S3096/tricut"><img src="https://img.shields.io/badge/Glama_TDQS-Grade_A-10B981?style=flat-square" alt="Glama TDQS A 级" /></a>
</p>

<p>
  <a href="README.md">English</a> ·
  <strong>简体中文</strong> ·
  <a href="#快速开始">快速开始</a> ·
  <a href="#效果演示">效果演示</a> ·
  <a href="#核心工作原理">工作原理</a> ·
  <a href="#真实世界实测与基准">实测基准</a> ·
  <a href="#文档导航">文档</a>
</p>

<br />

<img src="docs/hero-demo.svg" alt="Tricut 终端扫描与最小割断链演示" width="100%" />

</div>

---

## 为什么需要 Tricut？

当你使用 **Claude Code、Cursor、Windsurf、Codex、OpenCode、DeepSeek** 时，AI 助手常在同一会话中同时手握三项能力 —— **Lethal Trifecta（致命三角）**：

<table>
  <tr>
    <td width="33%" valign="top">
      <strong>1. 不可信输入</strong><br />
      <sub>开源仓库、GitHub Issue、<code>SKILL.md</code>、RAG 文档或远程 MCP。</sub>
    </td>
    <td width="33%" valign="top">
      <strong>2. 本地敏感数据</strong><br />
      <sub><code>.env</code>、<code>~/.ssh</code>、<code>~/.aws</code>、业务源码或内部数据库 MCP。</sub>
    </td>
    <td width="33%" valign="top">
      <strong>3. 外泄或执行出口</strong><br />
      <sub>Shell、HTTP/浏览器 MCP、飞书/Slack/邮件工具或 Git Hook。</sub>
    </td>
  </tr>
</table>

> [!IMPORTANT]
> 即使每个配置文件单扫都是 **0 漏洞**，一条藏在文档或 Issue 里的间接提示词注入，也能顺手把这些合法工具串起来静默偷走本机密钥。

<p align="center">
  <img src="docs/lethal-trifecta-zh.svg" alt="五层有向能力攻击图与最小割断链" width="100%" />
</p>

**Tricut 用一个纯离线 Go 单文件从头到尾斩断这条攻击链：**
- **静态揪出隐藏链**：零执行扫描 19+ AI 生态（`166` 项检测），`11.5 µs` 算出 **1–2 处最小割修改点**。
- **编译最小权限策略**：通过 `tricut policy` 生成参数级放行/拒绝规则，数学证明提示词注入无法扩权。
- **运行时毫秒级拦断**：一行接管 Claude Code / Cursor 原生 Hooks（`<5 ms`），配合七层 MCP/LLM 防火墙与 OS 沙箱（`80/80` 红队全防）。

---

## 快速开始

### 安装

| 安装方式 | 命令 |
| :--- | :--- |
| **Homebrew** *（macOS & Linux）* | `brew install S3096/tap/tricut` |
| **npx 免安装** *（自动 SHA-256 校验）* | `npx tricut scan --host` |
| **一键安装脚本** *（静态单二进制）* | `curl -fsSL https://raw.githubusercontent.com/S3096/tricut/main/scripts/install.sh \| sh` |
| **Docker** *（多架构 `scratch` · 0 系统 CVE）* | `docker run --rm -v "$PWD":/repo ghcr.io/s3096/tricut scan --repo /repo` |

<sub>也支持 `go install github.com/S3096/tricut/cmd/tricut@latest`（Go 1.24+）、GitHub Action `uses: S3096/tricut@v1`，以及 [预编译包与 `.vsix` 插件](https://github.com/S3096/tricut/releases/tag/v2.1.0)。</sub>

### 10 秒上手

```bash
tricut scan --host                    # 1. 只读体检本机所有 AI 助手与 MCP 配置
tricut hook install --all --apply     # 2. 一行接管 Claude Code & Cursor 原生 Hooks（<5ms）
tricut up --demo --lang zh            # 3. 打开本地交互控制台体验五层攻击图与最小割
```

> [!TIP]
> **免安装直接体验**：打开 **[浏览器 Go-WASM 靶场](https://s3096.github.io/tricut/playground/)** 贴一段 `mcp.json` 或 `SKILL.md` 秒出结果（纯前端运行，零上传），或浏览 **[50 仓实时 MCP 安全雷达榜](https://s3096.github.io/tricut/radar/)**。

---

## 效果演示

内置中英双语零刷新切换、**全屏攻击图（`F`）**、**`⌘K` 命令面板**与 **6 套主题（`T`）**，零外部 CDN。

<p align="center">
  <a href="https://s3096.github.io/tricut/">
    <img src="docs/screenshots/tricut-demo.gif" alt="Tricut 15 秒真实 Go-WASM 全流程演示" width="100%" />
  </a>
  <br />
  <sub><strong>15 秒实操演示：</strong>40 条致命三角链 → 2 处最小割全斩断 → 实时改包 <code>.env</code> <code>BLOCKED</code> 对比 <code>README.md</code> <code>ALLOWED</code> → 浏览器内 80/80 红队压测（<a href="https://s3096.github.io/tricut/">在线试玩</a>）。</sub>
</p>

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/dark-fullscreen-graph.png" alt="全屏五层攻击图工作室" width="100%" />
      <br /><strong>全屏攻击图工作室（<code>F</code>）</strong><br />
      <sub>四步攻击剧本回放 · 子图过滤 · 微缩导航</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/wasm-playground.png" alt="纯前端 Go WebAssembly 在线靶场" width="100%" />
      <br /><strong>浏览器 Go-WASM 在线靶场</strong><br />
      <sub>直跑真实 Go 引擎（<code>tricut.wasm</code>）· 零后端上传</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/dark-mincut-simulator.png" alt="最小割 What-If 推演器" width="100%" />
      <br /><strong>最小割 What-If 推演器</strong><br />
      <sub>勾选 2 处最小修改，瞬间斩断 40/40 条跨工具链</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/radar-dashboard.png" alt="50 仓实时 MCP 安全雷达榜" width="100%" />
      <br /><strong>50 仓实时 MCP 安全雷达榜</strong><br />
      <sub>361 万+ Star 实扫 · 双仓对比 · 深度分享链接</sub>
    </td>
  </tr>
</table>

<details>
<summary><strong>查看更多界面与主题</strong>（实时审批台 · 红队改包沙箱 · 雷达详情抽屉 · 风险热力矩阵 · 赛博 SOC · 瑞士暖纸）</summary>

<br />

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/dark-runtime-shield-hitl.png" alt="实时防线与 HITL 审批台" width="100%" />
      <br /><strong>实时防线与 HITL 网页审批</strong>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/redteam-wasm-sandbox.png" alt="真实 Go-WASM 红队改包沙箱" width="100%" />
      <br /><strong>真实 Go-WASM 红队实时改包沙箱</strong>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/radar-drawer.png" alt="雷达单仓详情抽屉" width="100%" />
      <br /><strong>雷达单仓详情与复现抽屉</strong>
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

## 核心工作原理

一个零 CGO 纯 Go 二进制，打通 **发现 → 审计与最小割 → 策略编译 → 运行时拦截 → 治理存证** 全闭环。

<p align="center">
  <img src="docs/architecture-pipeline-zh.svg" alt="Tricut 五阶段全栈安全架构" width="100%" />
</p>

<table>
  <tr>
    <td width="50%" valign="top">
      <h4>1. 静态审计与精确最小割</h4>
      <sub><code>tricut scan</code> · <code>tricut up</code></sub>
      <ul>
        <li><strong>绝对零执行扫描</strong> 19+ 国内外 AI 生态，支持整仓、本机与 PR 增量。</li>
        <li><strong>166 项检测能力</strong>（75 YAML + 91 深度分析器），内置纯语法注释去噪器。</li>
        <li><strong>五语言 4 跳反混淆</strong>，自动把隐蔽反射 Sink 反哺回能力攻击图。</li>
        <li><strong>11.5 µs 精确最小割</strong>，将 40+ 条交错路径收敛为 1–2 处最小改法。</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h4>2. 权限策略编译器</h4>
      <sub><code>tricut policy</code> · <code>TRICUT-RT-025</code></sub>
      <ul>
        <li>将扫描与最小割结果确定性编译为 <code>tricut.privilege/v2</code> 参数级策略。</li>
        <li><strong>单调收缩校验</strong>（<code>candidate ⊑ base</code>）从机制上杜绝提示词注入扩权。</li>
        <li>内置离线对抗回放模拟（<code>policy sim</code>）与单次判定（<code>policy eval</code>）。</li>
        <li>同步在 <code>tricut proxy</code>、原生 IDE Hooks 与浏览器 WASM 实时生效。</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h4>3. 原生 IDE Hooks 与运行时护盾</h4>
      <sub><code>hook</code> · <code>proxy</code> · <code>run</code> · <code>redteam</code></sub>
      <ul>
        <li><strong>一行接管 Claude Code &amp; Cursor</strong>（<code>&lt;5 ms</code>），零明文 SHA-256 跨轮次污点拦截。</li>
        <li><strong>双标签 IFC &amp; 慢速滴漏</strong>，即使用已放行工具走私 Base64/切片密钥也当场拦截。</li>
        <li><strong>主动欺骗防线</strong>：0% 误报蜜罐诱饵、零密钥凭证代理与任务意图对齐。</li>
        <li><strong>内核沙箱 + 人工审批</strong>：Seatbelt / <code>bwrap</code> / <code>winjob</code> / Docker 与 80/80 红队压测。</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h4>4. 供应链加固、靶场与舰队 Hub</h4>
      <sub><code>vet</code> · <code>fix</code> · <code>lock</code> · <code>hub</code></sub>
      <ul>
        <li><strong>安装前准入门禁</strong>（<code>SAFE / REVIEW / BLOCK</code>），把风险插件挡在本地之外。</li>
        <li><strong>22 项可回滚修复</strong> + Ed25519 签名锁，第一时间揪出 MCP 静默 Rug-Pull。</li>
        <li><strong>零 CGO 舰队控制面</strong>：纯 Go ACID WAL、多租户 RBAC 与签名策略分发。</li>
        <li>导出 <strong>SARIF 2.1.0</strong>、<strong>CycloneDX 1.6 AI-BOM</strong>、SLSA 证明与 7 大合规报告。</li>
      </ul>
    </td>
  </tr>
</table>

<p align="center">
  <img src="docs/runtime-shield-zh.svg" alt="Tricut 零信任运行时护盾架构" width="100%" />
</p>

<details>
<summary><strong>展开完整技术覆盖索引</strong>（166 项检测家族、2025–2026 CVE、Hook 事件与运行时规则编号）</summary>

| 维度 | 覆盖范围 |
| :--- | :--- |
| **2025–2026 CVE 与 YAML 规则** | `CVE-2025-54135`、`CVE-2025-59536`、`CVE-2026-25130`、`CVE-2026-25253`、`CVE-2026-35603`、`CVE-2026-41948`；`TRICUT-AGENT-018/019`（Zed、Continue.dev、Codex、Gemini）；`TRICUT-MCP-012/014`；`TRICUT-DEOBF-001/002`；`TRICUT-CICD-001–003` 与 `CIAGENT-*`；不可见 Unicode、工具仿冒与记忆投毒。 |
| **深度源码分析器（91 项）** | `TRICUT-AUTH-001–004`（FastAPI `Depends()` 绕过、Spring/Go AST 跨路由鉴权、环回自跳与 RPC 授权短路）；`TRICUT-ASYM-001–014`（同仓 SSRF、Go OAuth2 `token_uri`/`RoundTripper`、Git/CLI/加解密/浏览器守卫旁路）；`TRICUT-SSRF-004` · `PROXY-001` · `FS-005`（`os.OpenRoot`/符号链接）· `SQL-001`；`TRICUT-BRIDGE-001–006`（本地桥接、PowerShell `QuoteState`、`cmd /c start`、`tmux` PTY、DNR/子帧/`file://`）；`TRICUT-SANDBOX-001–005`（Python AST/JVM/Deno、容器提权、`trust_remote_code`）；`TRICUT-ELECTRON-004` · `XSS-001–004` · `TRANS-005/006`。 |
| **原生 Hook 事件** | Claude Code（`PreToolUse`、`PostToolUse`、`UserPromptSubmit`；放行返回 `{}` 绝不打断原生弹窗）· Cursor（`hooks.json v1`：`beforeShellExecution`、`beforeMCPExecution`、`beforeReadFile`、`afterMCPExecution`、`failClosed: true`）· 自动 `.tricut.bak` 备份并保留用户既有 Hook。 |
| **运行时规则编号** | `TRICUT-RT-009/015–018`（TOFU、ANSI、参数注入、跨调用污点）、`RT-019`（蜜罐）、`RT-020`（零密钥代理）、`RT-021`（意图对齐）、`RT-022`（双标签 IFC）、`RT-023`（慢速滴漏 & DNS）、`RT-024`（防投毒学习白名单）、`RT-025`（Progent 参数级权限策略编译与单调收缩执行）。 |

</details>

---

## 常用实战配方

#### 1. 一行保护 Claude Code & Cursor（`tricut hook`）

```bash
tricut hook install --all --apply     # 原子安装并生成 .tricut.bak（完整保留原有 Hook）
tricut hook test                      # 运行 7 组实时自测（含跨轮次致命三角与 Base64 走私）
tricut hook uninstall --all --apply   # 随时无痕卸载还原
```

#### 2. 仓库体检与 PR 增量门禁（`tricut scan`）

```bash
tricut scan --repo . --lang zh --html tricut-report.html --badge security-badge.svg
tricut scan --repo . --since origin/main --sarif pr.sarif --fail-on high   # 仅拦截新增回归
```

#### 3. 编译并执行参数级最小权限策略（`tricut policy`）

```bash
tricut policy compile --repo . --emit-dir .tricut/policy
tricut policy check --base .tricut/policy/privilege-policy.yaml --candidate .tricut/policy/candidate.yaml
tricut policy sim --policy-file .tricut/policy/privilege-policy.yaml
tricut proxy --policy-file .tricut/policy/privilege-policy.yaml -- npx -y @modelcontextprotocol/server-filesystem@1.0.0 .
```

#### 4. 给 MCP 套上实时审批与内核沙箱（`wrap` · `run` · `up`）

```bash
tricut run --sandbox auto --policy approve -- npx -y @modelcontextprotocol/server-filesystem@1.0.0 .
tricut wrap --repo . --policy approve --audit-log .tricut/proxy-audit.jsonl --approval-file .tricut/approvals.json --apply
tricut up --repo . --proxy-log .tricut/proxy-audit.jsonl --approval-file .tricut/approvals.json --lang zh
```

> [!NOTE]
> **内置只读 MCP Server（[Glama TDQS A](https://glama.ai/mcp/servers/S3096/tricut) · [Serverdex](https://serverdex.io/server/io-github-s3096-tricut) · [TensorBlock](https://www.tensorblock.co/mcp/servers/github-s3096-tricut-c4615aed)）：** 运行 `npx -y tricut mcp-server` 即可暴露 5 个 MCP `2025-06-18` 自检工具（`tricut_scan`、`tricut_explain_rule`、`tricut_explain_mincut`、`tricut_preview_fix`、`tricut_verify_lockfile`），也可通过 [MCP Inspector](https://glama.ai/mcp/inspector) 在线试测。

<details>
<summary><strong>展开更多实战配方</strong>（安装前准入 · 蜜罐诱饵 · 零密钥代理 · 最小割修复 · Ed25519 签名锁 · 舰队 Hub）</summary>

```bash
# 安装前准入、离线规则百科与本机诊断
tricut vet ./downloaded-skill-or-mcp-url
tricut explain TRICUT-RT-025 --lang zh
tricut doctor --repo . --lang zh

# 埋设 0% 误报诱饵凭证并验证熔断
tricut canary init --plant-dir . --name prod-decoy && tricut canary test

# 意图对齐 + 零密钥凭证代理 + 收件人作用域锚定
tricut proxy --policy strict \
  --intent "只读总结 README.md 内容" \
  --secret-broker "GITHUB_TOKEN=GITHUB_TOKEN@api.github.com" \
  --allow-recipients "team@example.com" \
  -- npx -y @modelcontextprotocol/server-filesystem@1.0.0 .

# 外科手术式只修最小割咽喉文件（随时可 `tricut restore <id>` 字节级回滚）
tricut fix --repo . --min-cut --apply --lang zh

# Ed25519 签名锁、CycloneDX 1.6 AI-BOM、SLSA 证明与离线证据包
tricut lock --keygen .tricut/keys
tricut lock --repo . --sign --key .tricut/keys/tricut-lock.key -o tricut.lock.json
tricut verify --repo . --lock tricut.lock.json --pubkey .tricut/keys/tricut-lock.pub
tricut bom --repo . -o ai-bom.cdx.json
tricut attest --repo . --key-dir .tricut/keys --out posture.intoto.json
tricut bundle --repo . --out tricut-auditor-bundle.tar.gz

# 零 CGO 企业舰队控制面
tricut hub --data-dir .tricut/hub-data --rbac-config rbac.yaml --listen 0.0.0.0:8787
tricut scan --host --push-hub http://hub-host:8787 --hub-key "$TRICUT_HUB_KEY"
```

</details>

---

## 真实世界实测与基准

严格零执行实扫 **50 个 GitHub 高星 AI Agent / MCP 开源仓库**（**361 万+ Stars · 15,486 项资产 · `tricut v2.1.0`**），每周自动刷新，运行 `make all && make bench` 即可复现。

<table>
  <tr>
    <td width="25%" align="center" valign="top">
      <h3>0 崩溃</h3>
      <sub>50 旗舰仓 15,486 资产稳定通扫</sub>
    </td>
    <td width="25%" align="center" valign="top">
      <h3>0.0% 误报基线</h3>
      <sub>31 项良性夹具 · 5 个 <code>100/100 A</code> 旗舰仓</sub>
    </td>
    <td width="25%" align="center" valign="top">
      <h3>43 / 50 (86%)</h3>
      <sub>1,429 条致命链 → 收敛至 49 处最小割</sub>
    </td>
    <td width="25%" align="center" valign="top">
      <h3>60 包 · 40 Fuzzer</h3>
      <sub>全量 <code>-race</code> · 80/80 红队 · 7/7 Hooks</sub>
    </td>
  </tr>
</table>

| 典型仓库（实时 `v2.1.0`） | Stars | 资产 | 漏洞 | 致命链 | 最小割 | 评分 | 关键洞察 |
| :--- | ---: | ---: | ---: | ---: | :---: | :---: | :--- |
| `NousResearch/hermes-agent` | 276k | 280 | 25 | 40 | 1 | 9 (F) | Skill `curl \| bash`、skip-perms、宿主机网络 |
| `n8n-io/n8n` | 215k | 1,651 | 102 | 40 | 1 | 1 (F) | `CVE-2025-59536`、`BROWSER-002`、`CICD-001`、`DOCKER-001` |
| `langgenius/dify` | 164k | 196 | 10 | 40 | 1 | 31 (F) | `CVE-2026-41948`、`DOCKER-001`、`RAG-001`、`CICD-002` |
| `langchain-ai/langchain` | 151k | 1,629 | 4 | 35 | 1 | 45 (D) | 1,629 项资产中精准检出 4 处 `CICD-001/002` 风险 |
| `upstash/context7` | 67k | 77 | **0** | 40 | 1 | 55 (D) | **单文件 0 漏洞**，架构级跨工具致命三角暴露 |
| `Aider-AI/aider` | 51k | 17 | **0** | 0 | 0 | **100 (A)** | 零误报通过（`0.0% FPR` · 同级还有 `Qwen-Agent`、`fastmcp`…） |

> 实时 50 仓榜单：**[MCP 安全雷达榜](https://s3096.github.io/tricut/radar/)** · 完整 Commit 审计表：**[STATE_OF_MCP_SECURITY_CN.md](docs/STATE_OF_MCP_SECURITY_CN.md)** · 基准方法论：**[BENCHMARK_REPORT_CN.md](docs/BENCHMARK_REPORT_CN.md)**。

<details>
<summary><strong>微基准测试</strong>（<code>darwin/arm64</code>）</summary>

| 压测项 | 实测耗时 | 工程体感 |
| :--- | ---: | :--- |
| YAML 规则引擎（75 条规则） | **69.5 µs** | 单核每秒处理超 14,300 资产 |
| 五层攻击图 + 精确最小割 | **11.5 µs** | 界面勾选 What-If 毫秒级响应 |
| 原生 IDE Hook 评估（`tricut hook eval`） | **<5 ms** | Claude Code / Cursor 调用全程无感 |
| 多生态全栈扫描（42 资产 / 40 链） | **15.4 ms** | IDE 保存即扫零卡顿 |
| 1,000 文件 Monorepo 压测 | **37.6 ms** | 无感接入 `pre-commit` 与 CI |
| 浏览器 Go-WASM 靶场（`tricut.wasm`） | **27–66 ms** | 浏览器内直跑原生 Go 引擎 |

</details>

---

## 能力对比

| 能力维度 | 传统 SAST | 单点 MCP 工具 | **Tricut** |
| :--- | :---: | :---: | :---: |
| 19+ 全球、CLI 与国产 AI 生态 | 部分 | 仅 MCP | **原生全覆盖** |
| 五层攻击图与精确最小割（`11.5 µs`） | ❌ | ❌ | **✅（20:1 降噪）** |
| 权限策略编译器与单调收缩校验 | ❌ | ❌ | **✅（`tricut policy` · `RT-025`）** |
| 一行接管 Claude Code / Cursor 原生 Hooks | ❌ | 需手动套代理 | **✅（`<5 ms` · 零明文污点）** |
| 4 跳反混淆 + 实时 IFC 走私与慢速滴漏 | 部分 | ❌ | **✅（`RT-022/023`）** |
| OS 沙箱、HITL 审批与零 CGO 舰队 Hub | ❌ | ❌ | **✅（全内置）** |
| 浏览器 WASM 靶场与供应链体量 | ❌ | Node/Python | **✅（2 Go 依赖 · 0 CDN）** |

---

## 原生支持 19+ AI 生态

| 分类 | 已适配生态 |
| :--- | :--- |
| **主流编程助手与 IDE** | Claude Code、Cursor、Windsurf、Zed、Continue.dev、VS Code Copilot、Cline、Trae、Kiro、Codex CLI、Gemini CLI / Antigravity |
| **CLI 与本地智能体** | OpenCode、Goose、Aider、OpenHands、Roo Code、`cc-switch`、`hermes-agent`、OpenClaw |
| **国产核心生态** | DeepSeek Harness（`dsh`）、腾讯 WorkBuddy & CodeBuddy、阿里 Qwen Code / Qoder / Lingma、Kimi Code CLI |
| **平台与底层协议** | Coze、FastGPT、Cherry Studio、Dify、n8n、LangChain、CrewAI、AutoGen、FastMCP、五语言 MCP SDK、K8s、Docker、GitHub Actions、A2A |

<details>
<summary><strong>查看自动发现的配置文件与适配器清单</strong></summary>

| 适配器 | 自动发现范围 |
| :--- | :--- |
| `claudecode` | `~/.claude.json`、`.claude/settings(.local).json`、`.mcp.json`、`CLAUDE.md` |
| `cursor`, `windsurf`, `zed`, `continue`, `ide-extras` | `.cursor/mcp.json`、`.cursorrules`、`.cursor/rules/*.mdc`、`.windsurf/mcp_config.json`、`.zed/settings.json`、`.continue/config.{yaml,json}`、`.vscode/mcp.json`、`.cline/`、`.trae/`、`.kiro/` |
| `nextgen-agents` | `opencode.json`、`.goosehints`、`.aider.conf.yml`、`.openhands/config.toml`、`.roomodes`、`.cc-switch/config.json`、`.hermes/config.yaml` |
| `cn-agents` | `~/.dsh/profiles/*/cordis.patch.yml`、`~/.workbuddy/`、`~/.codebuddy/`、`~/.qwen/settings.json`、`~/.qoder/`、`~/.kimi-code/mcp.json` |
| `openclaw`, `agents`, `ai-platforms` | `openclaw.json`、`AGENTS.md`、`SKILL.md`、`*/memory/*.md`、`.well-known/agent.json`、Coze/FastGPT/Cherry Studio/AutoGen |
| `agentcode` | 五语言 AST 漂移与 4 跳反混淆、RAG/向量库、OAuth 2.1、Electron/Browser MCP |
| `k8s-agent`, `container`, `workflow`, `githooks`, `cicd` | K8s 清单、`Dockerfile*`、`docker-compose*.yml`、`.devcontainer/`、Dify/n8n DSL、`.git/hooks/*`、`.github/workflows/*.yml` |

</details>

---

## 命令速查

| 命令 | 用途 |
| :--- | :--- |
| `tricut scan` | 零执行整仓、本机或 Git 增量审计（JSON / SARIF / HTML / Mermaid / AI-BOM） |
| `tricut up` | 6 主题本地控制台（`--demo`）：全屏攻击图、热力矩阵、合规、实时防线与舰队大屏 |
| `tricut policy` | 编译（`compile`）、单调收缩校验（`check`）、对抗模拟（`sim`）与单次判定（`eval`）`v2` 策略 |
| `tricut hook` | 原生 Claude Code & Cursor 生命周期 Hooks（`install`/`uninstall`/`status`/`test`） |
| `tricut vet` · `fix` · `lock` | 安装前门禁、22 项可回滚自动修复（`--min-cut`）与 Ed25519 防 Rug-Pull 签名锁 |
| `tricut proxy` · `wrap` · `run` | 七层 MCP 防火墙（IFC、慢速滴漏、HITL、`RT-025`）+ OS 内核沙箱 |
| `tricut redteam` · `explain` | 80 组纯内存红队演练（`80/80`）与离线双语规则百科 |

<details>
<summary><strong>展开全部 23 个进阶与企业级治理命令</strong></summary>

| 命令 | 用途 |
| :--- | :--- |
| `tricut canary` | 管理与测试 `0600` 主动欺骗蜜罐诱饵（`TRICUT-RT-019`） |
| `tricut probe` | 只读握手探测在线 MCP 并计算 SHA-256 防 Rug-Pull 指纹 |
| `tricut watch` | 持续守护 MCP 漂移，支持飞书/钉钉/企微/Slack 告警 |
| `tricut top` | 零依赖纯 ANSI 实时终端大屏，查看拦截流与审批队列 |
| `tricut pr-comment` | 生成带评分变化与 Mermaid 攻击图的 GitHub PR / GitLab MR 评审评论 |
| `tricut hub` | 零 CGO 企业控制面（ACID WAL、多租户 RBAC、签名 `pull-policy`、`/metrics`） |
| `tricut llm-proxy` | 透明大模型（OpenAI/Anthropic/DeepSeek/Ollama）与 A2A 安全网关，支持 SSE 脱敏 |
| `tricut bundle` | 导出含 SHA-256 清单的离线审计 `.tar.gz` 完整证据包 |
| `tricut attest` / `verify-attest` | 生成并验签 Ed25519 In-Toto v1 / SLSA DSSE 安全态势证明 |
| `tricut compliance` | 七大合规框架证据化评估（NIST AI RMF、ISO 42001、EU AI Act、SOC 2、TC260、OWASP ASI、ATLAS™） |
| `tricut policy-gen` | 从审计日志防投毒学习并回放模拟最小权限白名单 |
| `tricut bom` | 导出含真实 npm/PyPI/Go/Cargo PURL 的 CycloneDX 1.6 AI-BOM |
| `tricut audit-verify` | 校验 SHA-256 哈希链与 Ed25519 回执，导出 CEF 与 OTLP/JSON |
| `tricut doctor` | 1 秒诊断本机防护、`$PATH`、企业代理与自定义根证书（`TRICUT_CA_BUNDLE`） |
| `tricut sandbox` | 生成独立 Seatbelt、Bubblewrap、Windows `winjob` 或只读 Docker 沙箱配置 |
| `tricut mcp-server` | 将 Tricut 暴露为只读 stdio MCP Server 供 AI 编程助手自检 |
| `tricut diff` | 与历史 JSON/SARIF 基线比对，仅阻断新增回归风险 |
| `tricut batch` | 并发批量扫描多仓库并生成 HTML 组织排行榜 |
| `tricut history` | 按 Git 提交追踪安全评分与致命链消减曲线 |
| `tricut rules` | 查看、严格校验（`--strict`）、验签热更（`rules update`）或生成 YAML 规则 |
| `tricut suppress` | 管理 `.tricut.yaml` 限时规则豁免 |
| `tricut completion` / `init` | 生成 Shell 自动补全脚本与工作区一键初始化 |
| `tricut restore` / `unwrap` | 字节级修复回滚与无痕卸载 MCP 代理包装 |

</details>

---

## 安全承诺

- **绝对零执行静态扫描**：绝不启动不可信 MCP、不运行 Git Hook、不求值 `!!js`；单文件读取上限 2 MiB 且自动跳过二进制。
- **默认 100% 纯离线**：零遥测、零静默上报、零外部 CDN；仅在显式传参（`--probe-mcp`、`--check-osv`、`--llm-judge`、`rules update`）时联网。
- **绝不读取宿主机私钥**：`--host` 对 `~/.ssh`、`~/.aws`、`~/.kube` 仅读取 `os.Stat` 元数据；原生 Hook 会话态仅以 `0600` 权限存 SHA-256 摘要。
- **极简可信供应链**：仅 2 个直接 Go 依赖（`spf13/cobra`、`gopkg.in/yaml.v3`）、零 CGO，本地控制台强制回环 + CSRF + Origin 校验。

---

## 文档导航

| 主题 | 简体中文 | English |
| :--- | :--- | :--- |
| **技术架构与威胁建模** | [docs/ARCHITECTURE_CN.md](docs/ARCHITECTURE_CN.md) | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| **50 仓库 MCP 安全实测报告** | [docs/STATE_OF_MCP_SECURITY_CN.md](docs/STATE_OF_MCP_SECURITY_CN.md) | [docs/STATE_OF_MCP_SECURITY.md](docs/STATE_OF_MCP_SECURITY.md) |
| **量化安全与性能基准** | [docs/BENCHMARK_REPORT_CN.md](docs/BENCHMARK_REPORT_CN.md) | [docs/BENCHMARK_REPORT.md](docs/BENCHMARK_REPORT.md) |
| **YAML 规则手册（5 分钟上手）** | [docs/RULE_DSL_CN.md](docs/RULE_DSL_CN.md) | [docs/RULE_DSL.md](docs/RULE_DSL.md) |
| **5 分钟实战演练剧本** | [docs/PLAYBOOK_CN.md](docs/PLAYBOOK_CN.md) | [docs/PLAYBOOK.md](docs/PLAYBOOK.md) |
| **VS Code / Cursor 插件** | [editors/vscode/README_CN.md](editors/vscode/README_CN.md) | [editors/vscode/README.md](editors/vscode/README.md) |
| **安全政策与贡献指南** | [SECURITY_CN.md](SECURITY_CN.md) · [CONTRIBUTING_CN.md](CONTRIBUTING_CN.md) · [新手任务](docs/GOOD_FIRST_ISSUES_CN.md) | [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [Good First Issues](docs/GOOD_FIRST_ISSUES.md) |
| **更新日志** | [CHANGELOG.md](CHANGELOG.md) | [CHANGELOG.md](CHANGELOG.md) |

---

<div align="center">

## 贡献者

感谢每一位一起守护 AI 智能体与 MCP 生态安全的贡献者 —— 欢迎随时提交新规则、生态适配器或修复。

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

<sub><strong><a href="LICENSE">Apache License 2.0</a></strong> · 零重型运行时依赖，让守护你 AI 智能体的工具本身绝不会成为下一个供应链风险点 · <a href="#readme-top">返回顶部 ↑</a></sub>

</div>
