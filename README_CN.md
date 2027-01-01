<a id="readme-top"></a>

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand-banner-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/brand-banner-light.svg" />
  <img src="docs/brand-banner-dark.svg" alt="Tricut — 开源 AI 智能体与 MCP 安全工具" width="100%" />
</picture>

<br />

**帮 Claude Code、Cursor 与 MCP 防住“跨工具泄密”与“运行时劫持”的开源安全工具。**

<sub>零 CGO 纯 Go 单二进制（<code>v2.1.0</code>）· 仅 2 个直接依赖 · 0 遥测 · 0 外链 CDN</sub>

<p>
  <a href="https://s3096.github.io/tricut/playground/"><img src="https://img.shields.io/badge/%E5%9C%A8%E7%BA%BF_WASM_%E9%9D%B6%E5%9C%BA-7C3AED?style=for-the-badge&logo=webassembly&logoColor=white" alt="浏览器 WASM 在线靶场" /></a>
  <a href="https://s3096.github.io/tricut/radar/"><img src="https://img.shields.io/badge/50_%E4%BB%93_MCP_%E5%AE%89%E5%85%A8%E9%9B%B7%E8%BE%BE-D97706?style=for-the-badge&logo=statuspage&logoColor=white" alt="50 大开源仓库 MCP 安全雷达榜" /></a>
  <a href="https://s3096.github.io/tricut/"><img src="https://img.shields.io/badge/%E5%9C%A8%E7%BA%BF%E4%BA%A4%E4%BA%92%E6%8E%A7%E5%88%B6%E5%8F%B0-2563EB?style=for-the-badge&logo=googlechrome&logoColor=white" alt="在线交互控制台演示" /></a>
</p>

<p>
  <a href="https://github.com/S3096/tricut/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/S3096/tricut/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=CI" alt="CI 状态" /></a>
  <a href="https://github.com/S3096/tricut/releases/tag/v2.1.0"><img src="https://img.shields.io/badge/release-v2.1.0-3B82F6?style=flat-square" alt="版本 v2.1.0" /></a>
  <a href="https://www.npmjs.com/package/tricut"><img src="https://img.shields.io/npm/v/tricut?style=flat-square&color=CB3837&logo=npm&logoColor=white" alt="npm tricut" /></a>
  <img src="https://img.shields.io/badge/Go-1.24%2B-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.24+" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-10B981?style=flat-square" alt="Apache-2.0 协议" /></a>
  <a href="https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.S3096/tricut"><img src="https://img.shields.io/badge/Official%20MCP%20Registry-active-10B981?style=flat-square" alt="Official MCP Registry 官方收录" /></a>
  <a href="https://glama.ai/mcp/servers/S3096/tricut"><img src="https://img.shields.io/badge/Glama_TDQS-Grade_A-10B981?style=flat-square" alt="Glama TDQS A 级" /></a>
  <a href="https://www.tensorblock.co/mcp/servers/github-s3096-tricut-c4615aed"><img src="https://img.shields.io/badge/TensorBlock-MCP%20Index-6366F1?style=flat-square" alt="Indexed on TensorBlock MCP Index" /></a>
</p>

<p>
  <a href="README.md">English</a> ·
  <strong>简体中文</strong> ·
  <a href="#tricut-是做什么的">项目介绍</a> ·
  <a href="#快速开始">快速开始</a> ·
  <a href="#界面截图">界面截图</a> ·
  <a href="#核心功能详解">核心功能</a> ·
  <a href="#真实世界实测与基准">实测基准</a> ·
  <a href="#文档导航">文档</a>
</p>

<br />

<img src="docs/hero-demo.svg" alt="Tricut 终端扫描与最小割断链演示" width="100%" />

</div>

---

## Tricut 是做什么的？

当你使用 **Claude Code、Cursor、Windsurf、OpenCode、DeepSeek、WorkBuddy** 或本地 **MCP / `SKILL.md`** 时，AI 助手常在同一会话中同时手握三项能力 —— **Lethal Trifecta（致命三角）**：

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
> 即便每个配置文件单扫都是 **0 漏洞**，一条藏在文档或 Issue 里的间接提示词注入，也能顺手把这些合法工具串起来静默偷走本机密钥。

**Tricut** 是一个默认离线、零遥测的纯 Go 单文件安全工具，分六层守住你的 AI 智能体工作流：

| 防线层级 | 核心命令 | 解决什么问题 |
| :--- | :--- | :--- |
| **静态体检** | `tricut scan` | 零执行扫描 **19+ 国内外 AI 生态**（**166 项检测** + 纯语法去噪），`11.5 µs` 精确**最小割**直指 1–2 处最小改法。 |
| **权限策略编译** | `tricut policy` | Progent 风格确定性**参数级权限策略编译器**（`tricut.privilege/v2`），形式化校验单调收缩（`candidate ⊑ base`）与攻防模拟。 |
| **原生 Hooks** | `tricut hook` | 一行接管 **Claude Code & Cursor** 原生 Hook（`<5 ms`），零明文 SHA-256 跨轮次污点与策略拦截（`7/7` 自测）。 |
| **准入修复** | `tricut vet` · `fix` | 安装前 `SAFE / REVIEW / BLOCK` 裁决、**22 项快照可回滚修复**与 Ed25519 签名锁。 |
| **实时护盾** | `tricut proxy` · `run` | 七层 MCP/LLM 防火墙（IFC 编码走私、慢速滴漏、蜜罐、HITL、`RT-025`）+ OS 内核沙箱（**80/80** 红队）。 |
| **舰队控制面** | `tricut up` · `hub` | 零 CGO 控制面（纯 Go **ACID WAL**、RBAC、影子 MCP 盘点、签名策略），内置 `/#hub` 或独立部署。 |

<p align="center">
  <img src="docs/lethal-trifecta-zh.svg" alt="五层有向能力攻击图与最小割断链" width="100%" />
</p>

---

## 快速开始

> [!TIP]
> **免安装直接体验**：打开 **[浏览器 Go-WASM 靶场](https://s3096.github.io/tricut/playground/)** 贴一段 `mcp.json` 或 `SKILL.md` 即可秒出结果（纯前端 WebAssembly 运行，零后端上传），或直接查看 **[50 仓开源 MCP 安全雷达榜](https://s3096.github.io/tricut/radar/)** 的实时审计排名。

### 安装

| 安装方式 | 命令 | 说明 |
| :--- | :--- | :--- |
| **npx 免安装** | `npx tricut scan --host` | macOS / Linux / Windows · 自动 SHA-256 校验 |
| **Homebrew** | `brew install S3096/tap/tricut` | macOS & Linux |
| **一键安装脚本** | `curl -fsSL https://raw.githubusercontent.com/S3096/tricut/main/scripts/install.sh \| sh` | 单二进制 · SHA-256 校验 |
| **Docker** | `docker run --rm -v "$PWD":/repo ghcr.io/s3096/tricut scan --repo /repo` | 多架构 `scratch` · 零系统 CVE |
| **Go / CI / 预编译包** | `go install github.com/S3096/tricut/cmd/tricut@latest` | Go 1.24+ · `uses: S3096/tricut@v1` · [Releases 与 `.vsix`](https://github.com/S3096/tricut/releases/tag/v2.1.0) |

### 10 秒上手

```bash
tricut scan --host                                        # 只读体检本机所有 AI 助手与 MCP 配置
tricut policy compile --repo . --emit-dir .tricut/policy  # 确定性编译参数级最小权限策略包（tricut.privilege/v2）
tricut hook install --all --apply                         # 一行接管 Claude Code & Cursor 原生 Hooks（零代理包装实时拦截）
tricut hook test                                          # 演练 7 组原生 Hook 攻防（含跨轮次致命三角与 Base64 走私）
tricut up --demo --lang zh                                # 打开本地控制台（按 F 全屏攻击图，按 T 切主题）
tricut redteam --lang zh                                  # 内存演练 80 组零风险攻防测试（<20 ms）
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

一个零 CGO 纯 Go 单二进制，走完 **发现 → 检测 → 攻击图与最小割 → 准入加固 → 实时防线 → 治理存证** 全闭环。

<p align="center">
  <img src="docs/architecture-pipeline-zh.svg" alt="Tricut 五阶段全栈安全架构" width="100%" />
</p>

<table>
  <tr>
    <td width="50%" valign="top">
      <h4>1. 静态审计与 4 跳反混淆</h4>
      <sub><code>tricut scan</code> · 信任任何仓库或本机配置前的零执行全景体检。</sub>
      <ul>
        <li>覆盖 <strong>19+ 国内外 AI 生态</strong>，支持整仓、本机与 PR 增量扫描，绝不执行不可信代码。</li>
        <li><strong>166 项检测能力</strong>（75 条双语 YAML 规则 + 91 项深度源码分析器），全面覆盖 2025–2026 CVE、<strong>同仓防线不对称</strong>、跨语言 AST 鉴权/SSRF/SQL/FS/MCP 审计、容器/JVM/Deno/Python 沙箱逃逸、本地桥接/Electron/浏览器/XSS 隔离，并内置<strong>纯语法注释去噪器</strong>。</li>
        <li><strong>4 跳静态反混淆与反射还原</strong>，跨五语言把隐蔽 Sink 直接反哺回攻击图。</li>
        <li>高容错解析：兼容 BOM / CRLF / JSONC，自动跳过超大静态数据与压缩包，显式告警防静默漏检，原生支持企业私有 CA。</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h4>2. 五层攻击图与精确最小割</h4>
      <sub><code>tricut up</code> · 把几十条交错告警压缩成 1–2 处外科手术式修改。</sub>
      <ul>
        <li>按<em>不可信输入 → 上下文 → 工具 → 密钥 → 外泄出口</em>建模，揪出单文件 0 漏洞的致命三角链。</li>
        <li><strong>11.5 µs 精确最小割</strong>，将 40+ 条重叠链一键收敛为 <strong>1–2 处最小配置修改</strong>。</li>
        <li>量化信任边界跨越、Brandes 中心性、反事实边切除影响力与爆炸半径。</li>
        <li><strong>6 主题控制台</strong>内置全屏工作室（<code>F</code>）、四步剧本回放、What-If 推演与 SVG/PNG 导出。</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h4>3. 准入把关、可回滚修复与供应链</h4>
      <sub><code>vet</code> · <code>fix</code> · <code>lock</code> · 把陌生插件挡在安装前，用密码学锁定配置基线。</sub>
      <ul>
        <li><strong>安装前门禁</strong>针对本地 Skill 或在线 HTTP MCP 输出清晰 <code>SAFE / REVIEW / BLOCK</code> 裁决。</li>
        <li><strong>22 项自动修复</strong>提供 Diff 预览、<code>--min-cut</code> 最小割修复及 <code>restore</code> 字节级回滚。</li>
        <li><strong>Ed25519 签名锁</strong>绑定 SHA-256 与能力指纹，及时揪出 MCP 静默 Rug-Pull。</li>
        <li>导出 <strong>CycloneDX 1.6 AI-BOM</strong>、In-Toto SLSA 证明、验签规则热更与离线审计包。</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h4>4. 靶场、安全雷达、舰队 Hub 与合规</h4>
      <sub><code>hub</code> · <code>compliance</code> · 从零安装浏览器体验到企业级多租户治理。</sub>
      <ul>
        <li><strong>纯前端 Go-WASM 靶场</strong>（<a href="https://s3096.github.io/tricut/playground/">在线试玩</a>）：浏览器直跑原生 Go 引擎，数据零上传。</li>
        <li><strong>50 仓实时 MCP 安全雷达</strong>（<a href="https://s3096.github.io/tricut/radar/">查看榜单</a>）：每周实扫、双仓对比与本地复现命令。</li>
        <li><strong>零 CGO 舰队控制面</strong>（<code>/#hub</code> 或独立部署）：纯 Go ACID WAL、多租户 RBAC、影子 MCP 与签名策略。</li>
        <li><strong>七大合规框架</strong>：NIST AI RMF、ISO 42001、欧盟 AI 法案、SOC 2、等保 TC260、OWASP ASI 与 ATLAS™。</li>
      </ul>
    </td>
  </tr>
</table>

### 原生 IDE Hooks、权限策略与运行时护盾（`hook` · `policy` · `proxy` · `run` · `redteam`）

静态扫描负责开工前体检；**权限策略编译器、原生 Hooks 与运行时护盾**直接驻守编辑器生命周期与 MCP/大模型协议边界，毫秒级拦截越权与泄密。

<p align="center">
  <img src="docs/runtime-shield-zh.svg" alt="Tricut 零信任运行时护盾架构" width="100%" />
</p>

| 防护层 | 核心机制 | 拦截目标 |
| :--- | :--- | :--- |
| **参数级权限策略** | `tricut policy`（`tricut.privilege/v2`）· `candidate ⊑ base` | 确定性编译参数级放行/拒绝/审批策略（`TRICUT-RT-025`），单调收缩校验杜绝提示注入提权，支持多目标下发。 |
| **原生 IDE Hooks** | `tricut hook`（`<5 ms`）· `.tricut.bak` 原子安装 | 接管 Claude Code & Cursor 生命周期，**零明文 SHA-256 跨轮次污点**与 `--policy-file` 拦截（`7/7` 自测）。 |
| **双标签 IFC** | 原文、Base64、Hex、URL、反转与 6-Word 切片 | 即使走**已放行工具**（发邮件/HTTP）偷运密钥也能当场拦截，并锁死域名/收件人。 |
| **慢速滴漏 & DNS** | 分通道滑动窗口重组 | 拦断跨 4–8 次调用的碎片化窃密与高熵子域名隐写隧道。 |
| **主动欺骗防御** | 蜜罐诱饵 · 零密钥凭证代理 · 意图对齐 | `0600` 诱饵文件（0% 误报熔断）、`tricut://secret/*` 出站注入句柄与任务意图劫持。 |
| **协议层加固** | TOFU 握手指纹 · ANSI 剥离 · 参数注入防线 | 防范会话中途 `tools/list` 变脸、终端转义欺骗与 `find`/`git` 参数注入。 |
| **隔离与存证** | OS 沙箱 · HITL 审批 · 策略学习 · 红队靶场 | Seatbelt / `bwrap` / `winjob` / Docker、网页审批、LLM SSE 脱敏、Ed25519 回执与 **80/80** 自测。 |

<details>
<summary><strong>展开技术细节索引</strong>（166 项检测家族、2025–2026 CVE、Hook 事件与运行时规则编号）</summary>

| 维度 | 详细覆盖 |
| :--- | :--- |
| **2025–2026 CVE 与基础规则** | `CVE-2025-54135`、`CVE-2025-59536`、`CVE-2026-25130`、`CVE-2026-25253`、`CVE-2026-35603`、`CVE-2026-41948`；`TRICUT-AGENT-018/019`（Zed、Continue.dev、Codex CLI & Gemini CLI）；`TRICUT-MCP-012/014`（TLS 绕过、非管理员 `stdio` 与确认前 RCE）；`TRICUT-DEOBF-001/002`（五语言反射）；`TRICUT-CICD-001–003` 与 `CIAGENT-*`；不可见 Unicode、工具仿冒与记忆投毒。 |
| **深度源码分析器家族** | `TRICUT-AUTH-001–004`（FastAPI `Depends()` 绕过、Spring/Go AST 跨路由鉴权、环回自跳与 RPC 可选字段授权）；`TRICUT-ASYM-001–014`（同仓 SSRF/出站/OAuth2 `token_uri`/`RoundTripper`/Git/CLI/加解密/浏览器守卫旁路）；`TRICUT-SSRF-004` · `PROXY-001` · `FS-005`（`os.OpenRoot`/符号链接）· `SQL-001`；`TRICUT-BRIDGE-001–006`（Rust/Node/Go 本地桥接与鉴权注入代理、PowerShell `QuoteState`、`cmd /c start`、`tmux` PTY、DNR/子帧/`file://`）；`TRICUT-SANDBOX-001–005`（Python AST/JVM/Deno、容器提权、`trust_remote_code`）；`TRICUT-ELECTRON-004` · `XSS-001–004` · `TRANS-005/006`。 |
| **原生 Hook 事件** | Claude Code（`PreToolUse`、`PostToolUse`、`UserPromptSubmit`；放行返回 `{}` 绝不打断原生弹窗）· Cursor（`hooks.json v1`：`beforeShellExecution`、`beforeMCPExecution`、`beforeReadFile`、`afterMCPExecution`、`failClosed: true`）· 完整保留用户原有 Hook。 |
| **运行时规则编号** | `TRICUT-RT-009/015–018`（TOFU、ANSI、参数注入、跨调用污点）、`RT-019`（蜜罐）、`RT-020`（零密钥代理）、`RT-021`（意图对齐）、`RT-022`（双标签 IFC）、`RT-023`（慢速滴漏 & DNS）、`RT-024`（防投毒学习白名单）、`RT-025`（Progent 参数级权限策略编译与单调收缩执行）。 |
| **持续监控与诊断** | `tricut redteam`（80 组纯内存自测 + 网页实时改包沙箱）、`tricut watch` / `probe` / `top`（漂移守望 + 飞书/钉钉/企微/Slack 告警 + ANSI 大屏）、`tricut doctor`（`TRICUT_CA_BUNDLE`）、`tricut explain` 与只读 `tricut mcp-server`。 |

</details>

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

### 1. 一行接管 Claude Code & Cursor 原生 Hooks（`tricut hook`）

```bash
# 先预览（默认 dry-run），再原子安装（自动生成 .tricut.bak 且保留用户既有 Hook）
tricut hook install --all
tricut hook install --all --apply

# 检查防护覆盖状态 & 运行 7 组实时自测（含跨轮次致命三角与 Base64 走私）
tricut hook status
tricut hook test

# 仅安装到当前项目 + Git pre-commit 门禁，或随时无痕卸载 Tricut 托管条目
tricut hook install --all --scope project --apply && tricut hook install --git --apply
tricut hook uninstall --all --apply
```

### 2. 仓库体检与 Git 极速增量门禁（绝对零执行）

```bash
# 全量扫描并输出独立离线 HTML 报告与徽章
tricut scan --repo . --lang zh --html tricut-report.html --badge security-badge.svg

# pre-commit / PR 仅扫变更文件，彻底告别存量历史债噪音
tricut scan --repo . --staged --fail-on high --lang zh
tricut scan --repo . --since origin/main --sarif pr.sarif --fail-on high
```

### 3. 编译并执行参数级最小权限策略（`tricut policy`）

```bash
# 将仓库扫描结果与最小割方案确定性编译为 tricut.privilege/v2 策略包
tricut policy compile --repo . --emit-dir .tricut/policy

# 形式化校验单调收缩（candidate ⊑ base），并离线回放对抗攻击套件
tricut policy check --base .tricut/policy/privilege-policy.yaml --candidate .tricut/policy/candidate.yaml
tricut policy sim --policy-file .tricut/policy/privilege-policy.yaml

# 挂载到 MCP 代理或原生 IDE Hooks 实时拦截（TRICUT-RT-025）
tricut proxy --policy-file .tricut/policy/privilege-policy.yaml -- npx -y @modelcontextprotocol/server-filesystem@1.0.0 .
```

### 4. 运行时防火墙、内核沙箱与 HITL 审批台（`wrap` · `run` · `up`）

```bash
# 一键托管 stdio MCP 并启动实时审批控制台（随时可 `tricut unwrap --apply` 还原）
tricut wrap --repo . --policy approve --audit-log .tricut/proxy-audit.jsonl --approval-file .tricut/approvals.json --apply
tricut up --repo . --proxy-log .tricut/proxy-audit.jsonl --approval-file .tricut/approvals.json --lang zh

# 或直接套上 OS 内核沙箱（Seatbelt / bwrap / WinJob / Docker）+ 七层防火墙启动
tricut run --sandbox auto --policy approve -- npx -y @modelcontextprotocol/server-filesystem@1.0.0 .
```

> [!NOTE]
> **内置只读 MCP Server（[Glama TDQS A](https://glama.ai/mcp/servers/S3096/tricut) · [Serverdex](https://serverdex.io/server/io-github-s3096-tricut)）：** 运行 `npx -y tricut mcp-server` 即可暴露 5 个支持 MCP `2025-06-18`（含 `outputSchema` 与 `annotations`）的本地审计工具（`tricut_scan`、`tricut_explain_rule`、`tricut_explain_mincut`、`tricut_preview_fix`、`tricut_verify_lockfile`），也可直接通过 [MCP Inspector](https://glama.ai/mcp/inspector) 在线试测。

<details>
<summary><strong>更多实战配方：安装前准入、蜜罐诱饵、零密钥代理与策略自动学习</strong></summary>

```bash
# 安装前准入、离线规则百科、本机诊断与 AI 自检
tricut vet ./downloaded-skill-or-mcp-url
tricut explain TRICUT-RT-022 --lang zh
tricut doctor --repo . --lang zh
tricut mcp-server --print-config

# 埋设 0% 误报诱饵凭证并验证熔断
tricut canary init --plant-dir . --name prod-decoy && tricut canary test

# 从日常审计日志防投毒自动学习最小权限策略、零破坏回放校验并实时生效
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

</details>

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

严格零执行实扫 **50 个 GitHub 高星 AI Agent / MCP 开源仓库**（**361 万+ Stars · 15,486 项生产资产 · `tricut v2.1.0`**），每周自动刷新，本地运行 `make all && make bench` 即可复现：

<table>
  <tr>
    <td width="25%" align="center" valign="top">
      <h3>0 崩溃</h3>
      <sub>50 仓 <code>15,486</code> 资产（<code>361 万+ ★</code>）稳定通扫，内置纯语法去噪</sub>
    </td>
    <td width="25%" align="center" valign="top">
      <h3>0.0% 基线误报</h3>
      <sub>31 项良性基线 · 自扫 <code>100/100 A</code> · <strong>5 个 <code>100/100 A</code></strong> 旗舰仓</sub>
    </td>
    <td width="25%" align="center" valign="top">
      <h3>43 / 50 (86%)</h3>
      <sub>1,429 条致命链 → 收敛至 <strong>49 处最小割</strong>（2 仓 0 单点漏洞却含 40 条链）</sub>
    </td>
    <td width="25%" align="center" valign="top">
      <h3>60 包 · 40 Fuzzer</h3>
      <sub>全量 <code>-race</code> 通过（0 崩溃）· 80/80 红队 · 7/7 原生 Hooks</sub>
    </td>
  </tr>
</table>

| 典型仓库（50 仓节选 · 实时 `v2.1.0`） | Stars | 资产 | 漏洞 | 致命链 | 最小割 | 评分 | 关键洞察 |
| :--- | ---: | ---: | ---: | ---: | :---: | :---: | :--- |
| `NousResearch/hermes-agent` | 276k | 280 | 25 | 40 | 1 | 9 (F) | Skill `curl \| bash`（`SKILL-002`）、skip-perms、宿主机网络 |
| `n8n-io/n8n` | 215k | 1,651 | 102 | 40 | 1 | 1 (F) | `CVE-2025-59536`、`BROWSER-002`、`CICD-001`、`DOCKER-001` |
| `langgenius/dify` | 164k | 196 | 10 | 40 | 1 | 31 (F) | `CVE-2026-41948`、`DOCKER-001`、`RAG-001`、`CICD-002` |
| `langchain-ai/langchain` | 151k | 1,629 | 4 | 35 | 1 | 45 (D) | 1,629 项资产中精准定位 4 处 `CICD-001/002` 风险 |
| `upstash/context7` | 67k | 77 | **0** | 40 | 1 | 55 (D) | **单文件 0 漏洞**，架构级跨工具致命三角暴露 |
| `Aider-AI/aider` | 51k | 17 | **0** | 0 | 0 | **100 (A)** | 零误报通过（`0.0% FPR` · 同级还有 `Qwen-Agent`、`fastmcp`…） |

> 在线交互榜单：**[50 仓实时 MCP 安全雷达榜](https://s3096.github.io/tricut/radar/)** · 完整 50 仓库榜单（含 Commit SHA）：**[docs/STATE_OF_MCP_SECURITY_CN.md](docs/STATE_OF_MCP_SECURITY_CN.md)** · 详细基准报告：**[docs/BENCHMARK_REPORT_CN.md](docs/BENCHMARK_REPORT_CN.md)**。

<details>
<summary><strong>微基准测试</strong>（<code>darwin/arm64</code>）</summary>

| 指标 | 实测结果 | 工程体感 |
| :--- | ---: | :--- |
| 声明式 YAML 规则引擎（`75` 条规则） | **69.5 µs** | 单核每秒处理超 14,300 资产 |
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
| 确定性参数级权限策略编译与单调收缩验证 | ❌ | ❌ | **✅（`tricut policy` · `candidate ⊑ base` · `RT-025`）** |
| 一行接管 Claude Code / Cursor 原生 Hooks（跨轮次污点） | ❌ | 需手动套代理 | **✅（`<5 ms` · 零明文 SHA-256）** |
| 4 跳静态反混淆与动态反射反哺攻击图 | 部分 | ❌ | **✅（五语言）** |
| 运行时双标签 IFC 编码走私与慢速滴漏重组 | ❌ | ❌ | **✅（`RT-022/023`）** |
| 主动蜜罐、零密钥凭证代理与意图对齐 | ❌ | ❌ | **✅（`RT-019/020/021`）** |
| OS 内核沙箱 + HITL 审批 + 零 CGO Hub | ❌ | ❌ | **✅（全内置）** |
| 浏览器 WASM 靶场与供应链体量 | ❌ | Node/Python | **✅（2 Go 依赖 · 0 CDN）** |

---

## 命令速查

日常只需掌握这 **11 个核心命令**：

| 抓手 | 命令 | 用途 |
| :--- | :--- | :--- |
| **扫描与图** | `tricut scan` | 零执行审计（`--repo` / `--host` / `--staged` / `--since`），输出 JSON / SARIF / HTML / Mermaid / AI-BOM |
| **扫描与图** | `tricut up` | 单端口 6 主题控制台（`--demo`）：全屏攻击图、热力矩阵、合规、实时防线与舰队大屏 |
| **扫描与图** | `tricut explain` | 离线双语速查任意规则的 CVE、OWASP ASI、MITRE ATLAS™ 与修复指引 |
| **策略与准入** | `tricut policy` | 编译（`compile`）、单调收缩校验（`check`）、对抗模拟（`sim`）与单次判定（`eval`）`tricut.privilege/v2` 策略 |
| **策略与准入** | `tricut vet` | 安装前准入检查（`SAFE / REVIEW / BLOCK`），支持本地 Skill 与远程 HTTP MCP |
| **策略与准入** | `tricut fix` / `restore` | 22 项自动修复（含 `--min-cut`），Diff 预览并支持字节级快照回滚 |
| **策略与准入** | `tricut lock` / `verify` | Ed25519 签名 SHA-256 + 能力锁文件，拦截 MCP 静默 Rug-Pull |
| **实时防线** | `tricut hook` | 一行接管 Claude Code & Cursor 原生 Hooks（`install`/`uninstall`/`status`/`eval`/`test`），跨轮次零明文污点拦截（`<5 ms`） |
| **实时防线** | `tricut proxy` / `wrap` | `stdio` / HTTP 零信任防火墙（IFC、慢速滴漏、蜜罐、零密钥、意图对齐、HITL、`RT-025`、回执） |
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

| 安全承诺 | 工程保障机制 |
| :--- | :--- |
| **绝对零执行静态扫描** | 绝不启动不可信 MCP、不运行 Git Hook、不求值 `!!js`；单文件上限 2 MiB 且跳过二进制。 |
| **默认 100% 纯离线** | 零遥测、零静默上报、前端零外链 CDN；仅显式传参（`--probe-mcp`、`--check-osv`、`--llm-judge`、`rules update`）才联网。 |
| **绝不读取宿主机私钥** | `--host` 对 `~/.ssh`、`~/.aws`、`~/.kube` 仅通过 `os.Stat` 检查元数据。 |
| **零明文 Hook 会话态** | 原生 IDE Hook 仅在 `0600` 权限且自动过期的会话文件中保存 SHA-256 哈希与 6-Word 切片摘要，绝不明文落盘。 |
| **极简可信供应链** | 仅 2 个直接 Go 依赖（`spf13/cobra`、`gopkg.in/yaml.v3`），零 CGO，本地控制台强制回环 + CSRF + Origin 校验。 |

---

<div align="center">

## 贡献者

感谢每一位一起守护 AI 智能体与 MCP 生态安全的贡献者 —— 欢迎随时提交新规则、生态适配器或缺陷修复（[贡献指南](CONTRIBUTING_CN.md) · [新手任务清单](docs/GOOD_FIRST_ISSUES_CN.md)）。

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

<sub><strong><a href="LICENSE">Apache License 2.0</a></strong> · 零重型运行时依赖，让守护你 AI 智能体的工具本身绝不会成为下一个供应链风险点 · <a href="#readme-top">返回顶部 ↑</a></sub>

</div>
