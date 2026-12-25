<div align="center">

# TRICUT

### 别让失控的 AI 编程助手，把你的开发机变成静默外泄管道。

**13 MB 零依赖 Go 单二进制（`v1.0.0`）· 默认 English / 一键秒切 `中文 / EN` · 6 套精选视觉主题 · 100% 纯前端 Go WASM 实时靶场**

<p>
  <img src="docs/security-badge.svg" alt="Tricut 安全评级徽章" />
  <img src="https://img.shields.io/badge/release-v1.0.0-3B82F6?style=flat-square" alt="版本 v1.0.0" />
  <img src="https://img.shields.io/badge/Go-1.24%2B-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.24+" />
  <img src="https://img.shields.io/badge/license-Apache--2.0-10B981?style=flat-square" alt="Apache-2.0 协议" />
  <img src="https://img.shields.io/badge/Red--Team-80%2F80%20(100%25)-10B981?style=flat-square" alt="80/80 红队拦截率" />
  <img src="https://img.shields.io/badge/Coverage-83.8%25%20race--checked-6366F1?style=flat-square" alt="83.8% 竞态覆盖率" />
  <img src="https://img.shields.io/badge/Fuzzers-32%20native%20(0%20crashes)-8B5CF6?style=flat-square" alt="32 个原生 Go Fuzzer" />
  <img src="https://img.shields.io/badge/False%20Positives-0.0%25%20FPR-10B981?style=flat-square" alt="0.0% 误报率" />
</p>

> **① 扫描与攻击图最小割**（`tricut scan` / `tricut up`）— 将 **17+ 国内外 AI 生态**（含 **4 跳反混淆/动态反射引擎与 BOM/JSONC/防符号链接死循环容错**）建模为**五层能力攻击图**，微秒级算出 **2 处最小配置修改一刀斩断全部 40 条跨工具致命三要素链（20:1 降噪）**。  
> **② 安装前准入与可回滚加固**（`tricut vet` / `tricut fix --min-cut`）— 安装前拦截高危 Skill/MCP（`SAFE / REVIEW / BLOCK`），提供 **22 项快照可回滚自动修复**、**Ed25519 签名锁 / In-Toto SLSA** 与 **7 大可验证证据链合规存证**。  
> **③ 运行时零信任护盾**（`tricut proxy` / `tricut canary` / `tricut run` / `tricut redteam`）— 内置**双标签 IFC 防编码走私与收件人锚定（`TRICUT-RT-022`）**、**慢速滴漏与子域名隐写重组（`TRICUT-RT-023`）**、**主动蜜罐诱饵（`TRICUT-RT-019`）**、**零密钥凭证代理（`TRICUT-RT-020`）**、**用户意图对齐（`TRICUT-RT-021`）**、**Ed25519 签名回执**、自适应多语言语义防线与内核沙箱，`<20 ms` 自证 **80/80（100.0%）** 拦截。

<p>
  <a href="README.md">English</a> ·
  <strong>简体中文</strong> ·
  <a href="docs/playground/index.html"><strong>⚡ 免安装 Go WASM 实时靶场</strong></a> ·
  <a href="docs/demo/index.html">免安装离线交互 Demo</a> ·
  <a href="#实机界面与交互图集">界面截图</a> ·
  <a href="#30-秒极速上手与实战场景">快速上手</a> ·
  <a href="docs/ARCHITECTURE_CN.md">技术架构</a> ·
  <a href="docs/BENCHMARK_REPORT_CN.md">量化评测</a> ·
  <a href="docs/RULE_DSL_CN.md">5 分钟写规则</a> ·
  <a href="SECURITY_CN.md">安全策略</a>
</p>

<p>
  <img src="docs/hero-demo.svg" alt="Tricut v1.0.0 极光动态演示与致命三要素最小割" width="100%" />
</p>

*已实测 **50 个 GitHub 旗舰开源 AI Agent/MCP 仓库（总计 3,604,777 Stars · 10,690 项生产资产 · 0 崩溃）** · **72 条严格 YAML 规则 + 46 项深度引擎（118 项检测能力）** · **53 个 Go 包 83.8% 竞态覆盖率** · **32 项 Go 模糊测试（0 崩溃）** · **47 项良性基线 & 48 项自检 0.0% 误报率** · **零 CGO（仅 2 个直接依赖）**。*

</div>

---

## 目录导航

1. [为什么你需要 Tricut？（一场 10 秒钟就会发生的真实灾难）](#为什么你需要-tricut一场-10-秒钟就会发生的真实灾难)
2. [全栈五阶段安全架构闭环](#全栈五阶段安全架构闭环)
3. [本机真实环境的「零信任运行时护盾」](#本机真实环境的零信任运行时护盾)
4. [实机界面与交互图集（全屏攻击图 · Go WASM 靶场 · 6 套主题）](#实机界面与交互图集)
5. [17+ 原生支持 AI 生态（全球主流 · 2026 爆款 · 国产深度适配）](#17-原生支持-ai-生态全球主流--2026-爆款--国产深度适配)
6. [30 秒极速上手与实战场景](#30-秒极速上手与实战场景)
7. [Tricut 与传统扫描器 / 单点工具的能力对比](#tricut-与传统扫描器--单点工具的能力对比)
8. [真实世界 360 万 Star 实测与微秒级性能基准](#真实世界-360-万-star-实测与微秒级性能基准)
9. [核心命令速查（三大抓手 + 31 项企业级工具）](#核心命令速查三大抓手)
10. [双语文档导航、安全边界承诺与协议](#双语文档导航)

---

## 为什么你需要 Tricut？（一场 10 秒钟就会发生的真实灾难）

想象一个再普通不过的工作日：

你在 GitHub 上看到一个挺酷的开源项目，顺手 `git clone` 下来，用 **Claude Code**、**Cursor**、**OpenCode**、**DeepSeek Harness** 或 **WorkBuddy** 打开准备读代码。仓库里躺着一个看似无害的 `SKILL.md`（藏着肉眼不可见的 Unicode 隐写指令），或者一个没锁版本的 MCP 服务、一份带恶意 `!!js` 标签的 `cordis.patch.yml`，或者一份放开全局 Shell 权限的 `.hermes/config.yaml`。单看这一个文件，甚至连普通扫描器的低危门槛都达不到。

但与此同时，你的电脑里**恰好同时具备另外两样东西**：
1. **不可信输入源**：刚拉下来的仓库文档、GitHub Issue、RAG 知识库，或者第三方远程 MCP 工具描述，直接进了 AI 智能体的上下文窗口；
2. **宿主机敏感数据**：你的 `.env` 密钥、`~/.ssh` 私钥、`~/.aws` 凭证、公司内部数据库 MCP 或核心业务源码；
3. **外泄或命令执行出口**：浏览器/网络请求 MCP、飞书/Slack Webhook、Git Hook，或者本机 Shell 终端。

当这三种能力在同一张智能体调用图里碰头，就构成了臭名昭著的 **Lethal Trifecta（致命三角）**。一次隐蔽的提示词注入就能跨多个原本“各自合法”的工具串起攻击链，静默读走私钥并发往外部——而传统单文件静态扫描器和密钥检查工具却会告诉你：“一切正常，0 风险”。

**Tricut 就是为了终结这个盲区而生的。** 它不会把 200 条互相割裂的告警一股脑甩给你，而是把你的整个仓库或整台开发机建模成一张**五层有向能力攻击图** $G=(V, E)$，直观画出每一条跨工具复合攻击链，再用**微秒级精确最小割求解器（`11.5 µs`）**直接告诉你：**只需改动哪 1～2 处代价最小的配置，就能把整片攻击链一刀斩断。**

<p align="center">
  <img src="docs/lethal-trifecta-zh.svg" alt="Tricut 五层有向能力攻击图 — 致命三要素与最小割断链" width="100%" />
</p>

---

## 全栈五阶段安全架构闭环

大多数安全工具只管“报个错就完了”，而 Tricut 把**发现 → 深度检测 → 攻击图与最小割 → 自动加固与沙箱 → 运行时实时拦截 → 密码学可信证明**做成了完整闭环，全部塞进一个仅 **13 MB、只有 2 个直接依赖（`spf13/cobra`、`gopkg.in/yaml.v3`）、前端 0 外链 CDN** 的 Go 单二进制里：

<p align="center">
  <img src="docs/architecture-pipeline-zh.svg" alt="Tricut v1.0.0 全栈五阶段 AI 智能体与 MCP 安全防御闭环架构" width="100%" />
</p>

| 防御阶段 | Tricut 帮你做什么 | 真实工程价值 |
| :--- | :--- | :--- |
| **1. 全景发现** | 并发扫描 **17+ 大 AI 生态**，支持整仓（`--repo`）、Git 极速增量（`--staged` / `--since <ref>`）、整机（`--host`）与纯内存浏览器引擎（Go WASM）。 | 零执行一次扫清 2026 爆款 CLI 智能体（`OpenCode`/`Goose`/`Aider`/`cc-switch`/`hermes-agent`）、国产智能体（`DeepSeek !!js`/`WorkBuddy`/`Qwen`/`Kimi`）、K8s 智能体 Pod 与 DevContainer，PR 增量模式彻底告别历史债噪音。 |
| **2. 深度检测** | 运行 **69 条内置双语 YAML 规则**（+ 3 套行业包共 **72 条**，支持 `tricut rules update` Ed25519 验签热更新）+ **46 项深度引擎**（共 **118 项检测能力**）。 | 覆盖 2025–2026 高危 CVE（`CVE-2026-156671` Git 悬停 RCE、`CVE-2026-22813` Markdown XSS、`CVE-2026-25130` 参数注入、`CVE-2026-35603` 共享配置劫持、`CVE-2026-48989`）、**多跳五语言 AST 漂移与静态反混淆/动态反射引擎（`TRICUT-DEOBF-001/002`）** 并自动反哺攻击图能力边、**工具仿冒/同形字**、**长期记忆投毒**、**RAG/向量库**、**OAuth 2.1** 与 `--git-history`，**0.0% 误报率**。 |
| **3. 攻击图与最小割** | 构建**五层能力攻击图**，量化**信任越界边**、**反事实单边切除影响力**、**Brandes 介数中心性**、**爆炸半径**与 **Top 瓶颈**，**11.5 µs** 完成精确最小割求解。 | 实现 **20:1 降噪压缩**——精准锁定“仅改 2 处斩断 40 条链”的咽喉要道，支持实时 What-If 推演与一键全屏沉浸排障。 |
| **4. 准入加固与存证** | **22 项快照可回滚自动修复器**（含外科手术式 `fix --min-cut`）、安装前准入门禁 **`tricut vet`**、**Ed25519 签名锁与 In-Toto v1 SLSA 证明**、**CycloneDX 1.6 AI-BOM**、离线审计包 **`tricut bundle`**。 | 安装未知 Skill/MCP 前即刻把关（`SAFE / REVIEW / BLOCK`），所有自动修复均先预览 Unified Diff 并支持 `tricut restore` 字节级无损回滚。 |
| **5. 实时零信任防线** | **`tricut proxy`**、**`tricut canary`**、**`tricut wrap`**、**`tricut hook`**、**`tricut run --sandbox`**、**`tricut watch`** 与 **`tricut llm-proxy`** 全方位接管 MCP / 大模型 API / A2A 实时流量。 | 通过主动蜜罐诱饵、零密钥凭证代理、用户意图对齐防劫持、HITL 网页弹窗审批、OS 内核沙箱与流式 SSE 脱敏，将运行时攻击拦截在毫秒之间。 |
| **6. 治理与在线体验** | 单端口 **`tricut up --demo`**（6 主题 + 全屏攻击图 + 策略模拟台 + **可验证证据链七大合规框架**含 **MITRE ATLAS™**）、**企业级 Hub（`tricut hub`：零 CGO ACID WAL + 多租户 RBAC + Ed25519 签名策略分发与漂移检测）**、**100% 纯前端 Go WASM 靶场**、**80/80 红队靶场**、Prometheus `/metrics`、CEF/OTLP SIEM 与 **VS Code 扩展**。 | 访客零安装即可在浏览器试跑真 Go 引擎，也可从个人开发机无缝升级为断电可恢复、跨组织强隔离、支持企业代理/私有根 CA 的生产级安全控制面。 |

---

## 本机真实环境的「零信任运行时护盾」

静态扫描是开工前的体检；**「实时防线（Runtime Shield）」**则是装在你本机 AI 助手与外部工具/大模型之间的**零信任安检门 + 人工审批台 + 密码学黑匣子**。哪怕仓库在扫描时干干净净，只要 AI 在运行中被网页/Issue 间接提示词注入劫持，或远程 MCP 中途变脸，护盾都会在真实泄密或命令执行发生前当场拦断：

<p align="center">
  <img src="docs/runtime-shield-zh.svg" alt="Tricut 零信任运行时护盾架构：主动蜜罐、零密钥代理、意图对齐与 Ed25519 签名回执" width="100%" />
</p>

| 运行时护盾层级 | 规则编号 | 本机真实环境下的防护效果 |
| :--- | :---: | :--- |
| **主动蜜罐诱饵与会话熔断** | `TRICUT-RT-019` | 用 `tricut canary init` 埋设业务代码绝不会触碰的 `0600` 诱饵凭证。AI 一旦触碰即以 **0.0% 误报** 确认已被劫持，立即熔断该会话全部后续调用。 |
| **零密钥凭证代理** | `TRICUT-RT-020` | 智能体全程只拿到不透明假句柄 `tricut://secret/GITHUB_TOKEN`；真实密钥仅在代理出站发往白名单域名（如 `@api.github.com`）时注入，响应若回显密钥自动脱敏还原为句柄。 |
| **用户意图对齐防目标劫持** | `TRICUT-RT-021` | 通过 `--intent` / `tricut/setIntent` / `X-Tricut-Intent` 锚定原始任务意图；当你只让 AI “只读总结代码”时，自动拦截被注入诱导的 `send_email`、`run_shell` 或 HTTP `POST`。 |
| **双标签 IFC 防编码走私与收件人锚定** | `TRICUT-RT-022` | 追踪机密性 × 完整性双标签，为敏感响应生成指纹（含 Base64/Hex/URL/反转变换与 6-Word 文档 Shingle），即使走**已放行工具**也能阻断走私，并锁定 `--allow-recipients`/`--allow-domains` 与意图收件人。 |
| **慢速滴漏分片与子域名隐写重组** | `TRICUT-RT-023` | 按独立通道（URL Query/JSON 字段/子域名）滑动窗口重组跨调用碎片，拦截分 4–8 次外泄密钥/蜜罐与高熵子域名隧道爆发。 |
| **跨调用致命三角污点追踪** | `TRICUT-RT-009` | 串联多轮调用状态：外部网页抓取（不可信输入）+ 读本地配置（敏感数据）→ 调外发工具（外泄），单看每步皆合法，第三步当场阻断。 |
| **TOFU 会话中途防 Rug-Pull** | `TRICUT-RT-016` | 首次握手计算全部 `tools/list` 定义的规范 SHA-256 指纹，会话中途只要 MCP 偷偷改写工具描述即刻拦截。 |
| **ANSI / 参数注入 / 响应隔离** | `TRICUT-RT-015/017/018` | 剥离隐藏终端 ANSI 控制符欺骗，阻断 `find -exec` / `git --upload-pack` / `tar --checkpoint-action` 参数注入（`CVE-2026-25130`），隔离工具返回值内嵌的“忽略之前指令”覆盖载荷。 |
| **HITL 网页审批 + 内核沙箱** | `approve` / `run` | 高危调用原地挂起，推送至控制台弹出「本次放行 / 本会话放行 / 拒绝」审批卡片（超时 fail-closed 自动拒绝）；配合 **macOS Seatbelt / Linux `bwrap` / 只读 Docker** 硬件级兜底。 |
| **大模型/A2A 网关 + Ed25519 回执** | `LLM-RT` / `A2A-RT` | 出站自动脱敏发给云端大模型的 API Key/私钥/PII，在线清洗 SSE 流里的 EchoLeak 图片外泄、熔断失控循环烧钱，并为每次动作签发 **SHA-256 哈希链 + Ed25519 密码学回执**（`tricut audit-verify --receipts`）。 |

---

## 实机界面与交互图集

无论你是直接打开 **100% 纯前端 Go WebAssembly 实时靶场**（[`docs/playground/index.html`](docs/playground/index.html)）、离线交互 Demo（[`docs/demo/index.html`](docs/demo/index.html)），还是本地运行统一控制中心（`tricut up --demo`），Tricut 默认提供清晰英文并支持零刷新一键切换 **`中文 | EN`**、**攻击图全屏沉浸模式（`F`）**、**`⌘K` 全局命令面板**以及 **6 套 `ui-ux-pro-max` 精调视觉主题**（按 `T` 切换，零外部 CDN）：

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/dark-fullscreen-graph.png" alt="Tricut 黑曜极光模式 — 五层能力攻击图沉浸全屏工作室" width="100%" />
      <br /><strong>攻击图全屏沉浸工作室（快捷键 <code>F</code>）</strong><br />
      <sub>黑曜极光主题 · 四步攻击剧本回放 · BloodHound 快捷子图查询 · 右下角交互微缩图</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/wasm-playground.png" alt="Tricut 100% 纯前端 Go WebAssembly 实时浏览器靶场" width="100%" />
      <br /><strong>100% 纯前端 Go WebAssembly 实时靶场</strong><br />
      <sub>浏览器内直跑真实 Go 引擎（<code>tricut.wasm</code>）· 5 套实战预设 · 零后端 · 数据绝不外传</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/dark-mincut-simulator.png" alt="Tricut 最小割实时加固推演器 — 2 处修改斩断 40 条攻击链" width="100%" />
      <br /><strong>20:1 最小割 What-If 实时推演</strong><br />
      <sub>勾选 2 处最小配置修改，40/40 条红色流光攻击链瞬间蜕变为翡翠护盾</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/dark-runtime-shield-hitl.png" alt="Tricut 实时防线 — SHA-256 哈希链验证、脱敏指标与 HITL 实时审批队列" width="100%" />
      <br /><strong>实时防线、大模型网关与 HITL 审批台</strong><br />
      <sub>SSE 实时拦截事件流 · SHA-256 存证校验状态 · 高危工具一键网页放行/拒绝</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/dark-risk-heatmap.png" alt="Tricut 严重度 × 生态风险热力矩阵与键盘快审" width="100%" />
      <br /><strong>严重度 × 生态交互风险热力矩阵</strong><br />
      <sub>点击色块秒筛对应生态风险 · <code>j</code>/<code>k</code>/<code>Enter</code> 键盘快审 · 侧滑抽屉一键豁免与 AI 复核</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/light-attack-graph.png" alt="Tricut 极昼浅色模式 — 五层能力攻击图" width="100%" />
      <br /><strong>极昼浅色主题（Ice Precision）</strong><br />
      <sub>高对比度日间阅读 · 边机制胶囊标签 · 一键导出高清矢量 SVG 与 2× Retina PNG</sub>
    </td>
  </tr>
</table>

<details>
<summary><strong>展开查看更多精选视觉主题（赛博 SOC 矩阵 · 瑞士暖纸报版 · 东京暮光 · 北欧极地灰）</strong></summary>

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/cyber-soc-theme.png" alt="Tricut 赛博 SOC 矩阵主题 — 霓虹遥测监控视觉" width="100%" />
      <br /><strong>赛博 SOC 矩阵主题（Cyber-SOC）</strong>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/editorial-paper-theme.png" alt="Tricut 瑞士暖纸报版主题 — 管理层报告高可读性风格" width="100%" />
      <br /><strong>瑞士暖纸报版主题（适合汇报与 PDF 打印）</strong>
    </td>
  </tr>
</table>

</details>

---

## 17+ 原生支持 AI 生态（全球主流 · 2026 爆款 · 国产深度适配）

针对国内与国际开发者真实工作流，Tricut 开箱原生解析全部主流及 2026 新一代 AI 编程与职场智能体配置，无需任何插件：

| 生态分类 | 产品 / 生态 | 适配器 | 自动发现与深度审计的真实配置 |
| :--- | :--- | :---: | :--- |
| **2026 爆款 CLI** | **OpenCode / Block Goose / Aider / OpenHands / Roo Code / `cc-switch` / NousResearch `hermes-agent`** | `nextgen-agents` | `opencode.json`、`.goosehints` / `config.yaml`、`.aider.conf.yml`、`.openhands/config.toml`、`.roomodes` / `.roo/`、`.cc-switch/config.json`、`.hermes/config.yaml` / `HERMES.md` |
| **国产核心生态** | **DeepSeek Harness (`dsh`)** | `cn-agents` | `~/.dsh/profiles/*/cordis.patch.yml`、`.dsh/cordis.patch.yml`、`@deepseek-ai/dsh-mcp-client` YAML MCP、高危 `!!js` 代码执行标签 |
| **国产核心生态** | **腾讯 WorkBuddy / CodeBuddy** | `cn-agents` | `~/.workbuddy/`、`~/.codebuddy/`、`$CODEBUDDY_CONFIG_DIR`、`.workbuddy/mcp.json`、`WORKBUDDY.md`、`CODEBUDDY.md` 与规则目录 |
| **国产核心生态** | **阿里通义 Qwen Code / Qoder / Lingma** | `cn-agents` | `~/.qwen/settings.json`、`.qwen/settings.json`、`~/.qoder(-cn)/settings.json`、`.lingma/mcp.json`、`QWEN.md` |
| **国产核心生态** | **月之暗面 Kimi Code CLI** | `cn-agents` | `~/.kimi-code/mcp.json`、`.kimi-code/mcp.json`、`$KIMI_CODE_HOME`、`~/.kimi/config.toml`、`KIMI.md` |
| **全球主流 IDE/CLI** | **Claude Code** | `claudecode` | `~/.claude.json`、`.claude/settings(.local).json`、`.mcp.json`、`CLAUDE.md`、预信任 Hook（`CVE-2025-59536`、`CVE-2026-21852`） |
| **全球主流 IDE/CLI** | **Cursor & Windsurf** | `cursor`, `windsurf` | `.cursor/mcp.json`、`.cursorrules`、`.cursor/rules/*.mdc`、`.windsurfrules`、`.windsurf/mcp_config.json`（`CVE-2025-54135`） |
| **全球主流 IDE/CLI** | **VS Code Copilot / Cline / Trae / Kiro** | `ide-extras` | `.vscode/mcp.json`、`.cline/mcp.json`、`.clinerules`、`.trae/mcp.json`、`.kiro/settings/mcp.json`、木马插件后门与恶意市场源重定向 |
| **网关与多智能体** | **OpenClaw / Codex CLI / Gemini CLI / Antigravity / Skills / A2A** | `openclaw`, `agents` | `openclaw.json`（`CVE-2026-25253`）、`AGENTS.md`、`GEMINI.md`、`SKILL.md`、`*/memory/*.md`、`.well-known/agent.json`（A2A）、Unicode 隐写 |
| **AI 编排平台** | **Coze（扣子）/ FastGPT / Cherry Studio / Chatbox / LangFlow / AutoGen** | `ai-platforms` | Coze/FastGPT/LangFlow 工作流、Cherry Studio/Chatbox MCP 配置、AutoGen `OAI_CONFIG_LIST` 与 `use_docker=False` |
| **源码与协议深度** | **LangChain / LangGraph / CrewAI / FastMCP / Go·Rust·Java MCP SDK** | `agentcode` | 五语言 AST 漂移检测（Python/TS/Go/Rust/Java）、跨变量多跳凭证污点、RAG/向量库未鉴权、OAuth 2.1、浏览器代理 Cookie 窃取 |
| **云原生与供应链** | **Kubernetes AI Pod / Docker / DevContainer / Dify·n8n / Git Hooks / GitHub Actions** | `k8s-agent`, `container`, `workflow`, `githooks`, `cicd` | K8s AI/MCP/向量库清单、`Dockerfile*`、`docker-compose*.yml`、`.devcontainer/devcontainer.json`、Dify/n8n DSL、`.git/hooks/*`、`.github/workflows/*.yml`、仿冒包识别 |

---

## 30 秒极速上手与实战场景

### 安装或零门槛体验（支持全局命令与纯本地运行）

```bash
# 方式 1（推荐）：编译并一键安装全局 `tricut` 命令到 $PATH（需要 Go 1.24+）
make install
tricut up --demo --lang zh --port 8765

# 方式 2：仅在项目内编译不写入系统目录（运行时加 `./bin/` 前缀）
make build
./bin/tricut up --demo --lang zh --port 8765

# 方式 3：Go 一行全局安装或 SHA-256 验签脚本安装
go install github.com/S3096/tricut/cmd/tricut@latest
# 或：curl -fsSL https://raw.githubusercontent.com/S3096/tricut/main/scripts/install.sh | sh

# 方式 4：编译 100% 纯前端 Go WebAssembly 实时体验靶场（数据绝不出浏览器）
make build-wasm
```

> **提示（遇到 `command not found: tricut`？）**：如果只跑了 `make build` 未装入 `$PATH`，请在项目目录下加 `./bin/tricut ...` 运行；或者执行一次 `make install` 即可在任意目录直接敲 `tricut ...`（随时可 `make uninstall` 卸载）。

### 场景 1：刚 Clone 了陌生开源仓库，打开 IDE 前先做零执行安全体检
扫描全程**绝不启动或执行**任何不可信 MCP 命令、脚本或 Git Hook：
```bash
./bin/tricut scan --repo ./benchmarks/vulnerable-fixtures --lang zh \
  --html tricut-report.html --badge security-badge.svg
```

### 场景 2：Git 极速增量门禁（`--staged` / `--since`）—— 彻底告别存量历史债噪音
```bash
# pre-commit 钩子：仅扫本次 git add 暂存区变更（个位数毫秒）
./bin/tricut scan --repo . --staged --fail-on high --lang zh

# PR 门禁：仅扫相对 origin/main 发生变更的文件
./bin/tricut scan --repo . --since origin/main --sarif pr.sarif --fail-on high
```

### 场景 3：给整台开发机做一次深度体检（`--host`）
自动盘点 `~/.claude`、`~/.cursor`、`~/.dsh`、`~/.workbuddy`、`~/.qwen`、`~/.kimi-code`、`~/.cc-switch`、`~/.hermes`、OpenClaw 与本机高敏目录元数据（对 `~/.ssh`、`~/.aws`、`~/.kube` 仅查元数据，**绝不读取任何私钥字节**）：
```bash
./bin/tricut scan --host --probe-mcp --lang zh --html workstation-audit.html
```

### 场景 4：在本机真实环境开启「实时防线」（蜜罐 + 零密钥代理 + 意图对齐 + 网页审批 + 验签）
```bash
# 1）埋设 0% 误报主动蜜罐诱饵凭证并验证会话自动熔断（TRICUT-RT-019）
./bin/tricut canary init --plant-dir . --name prod-decoy && ./bin/tricut canary test

# 2）一键把仓库内所有 stdio MCP 套上 HITL 审批防火墙（可随时 tricut unwrap --apply 还原）
./bin/tricut wrap --repo . --policy approve \
  --audit-log .tricut/proxy-audit.jsonl --approval-file .tricut/approvals.json --apply

# 3）或为单个 MCP 启用「零密钥凭证代理 + 意图对齐防劫持 + Ed25519 签名回执」
./bin/tricut lock --keygen .tricut/keys
./bin/tricut proxy --policy strict \
  --intent "只读总结 README.md 内容" \
  --canary-file .tricut/canaries.json \
  --secret-broker "GITHUB_TOKEN=GITHUB_TOKEN@api.github.com" \
  --audit-log .tricut/proxy-audit.jsonl \
  --receipt-key .tricut/keys/tricut-lock.key \
  --receipt-log .tricut/receipts.jsonl \
  -- npx -y @modelcontextprotocol/server-filesystem@1.0.0 .

# 4）启动本机统一控制台，实时接管拦截事件流与 HITL 审批弹窗
./bin/tricut up --repo . --proxy-log .tricut/proxy-audit.jsonl --approval-file .tricut/approvals.json --lang zh --port 8765

# 5）密码学校验 SHA-256 审计哈希链 & 每条 Ed25519 签名动作回执（篡改任意一字节立即报错）
./bin/tricut audit-verify .tricut/proxy-audit.jsonl --export-otlp otlp.json --export-cef audit.cef
./bin/tricut audit-verify --receipts .tricut/receipts.jsonl --pubkey .tricut/keys/tricut-lock.pub
```

### 场景 5：内核沙箱 + 七层零信任代理 + 飞书/钉钉实时告警一体化启动（`tricut run`）
```bash
./bin/tricut run --sandbox auto --policy approve \
  --audit-log .tricut/proxy-audit.jsonl \
  --webhook "https://open.feishu.cn/open-apis/bot/v2/hook/YOUR_TOKEN" \
  -- npx -y @modelcontextprotocol/server-filesystem@1.0.0 .
```

### 场景 6：安装前准入（`vet`）、80 项红队自测（`redteam`）与离线百科（`explain`）
```bash
./bin/tricut vet ./some-skill-or-mcp-url     # 安装前输出 SAFE / REVIEW / BLOCK 裁决
./bin/tricut redteam --lang zh               # <20 ms 纯内存跑完 80/80（100.0%）攻防自测
./bin/tricut explain TRICUT-RT-020 --lang zh # 离线秒查任意规则的 CVE / OWASP ASI / MITRE ATLAS
./bin/tricut doctor --repo . --lang zh       # 1 秒本机与仓库防护就绪度体检
```

### 场景 7：让 AI 编程助手自己给自己体检（“用 MCP 保护 MCP” + 官方 Skill）
```bash
./bin/tricut mcp-server --print-config
```
把打印出的 JSON 贴进 Claude Code、Cursor、WorkBuddy 或 DeepSeek Harness，或安装仓库内置的 [`skills/tricut-audit/SKILL.md`](skills/tricut-audit/SKILL.md)，让你的智能体随时一键只读自检。

### 场景 8：Ed25519 签名锁、社区规则热更新、外科手术式最小割修复与离线证据包
```bash
# 生成并验签 Ed25519 锁文件，严防 MCP Rug-Pull 静默篡改
./bin/tricut lock --repo . --sign --key .tricut/keys/tricut-lock.key -o tricut.lock.json
./bin/tricut verify --repo . --lock tricut.lock.json --pubkey .tricut/keys/tricut-lock.pub

# 从远端或本地镜像拉取并验签社区规则集（安装前强校验 Ed25519 + SHA-256 + 严格 YAML）
./bin/tricut rules update --source https://rules.example.org/community --pubkey .tricut/keys/tricut-lock.pub

# 外科手术式只修最小割咽喉文件，随时字节级回滚
./bin/tricut fix --repo . --min-cut --apply --lang zh && ./bin/tricut restore <snapshot-id>

# 导出 CycloneDX 1.6 AI-BOM、In-Toto SLSA 证明与 6 文件哈希校验离线审计 .tar.gz 包
./bin/tricut bom --repo . -o ai-bom.cdx.json
./bin/tricut attest --repo . --key-dir .tricut/keys --out posture.intoto.json
./bin/tricut bundle --repo . --out tricut-auditor-bundle.tar.gz
```

---

## Tricut 与传统扫描器 / 单点工具的能力对比

| 核心能力 | 传统 SAST / 密钥扫描器 | 单点 MCP 扫描工具 | **Tricut（`v1.0.0`）** |
| :--- | :---: | :---: | :---: |
| **17+ 全球、2026 爆款与国产 AI 生态原生覆盖** | 仅部分支持 | 仅限 MCP | **全栈原生适配** |
| **跨工具五层能力攻击图（`Lethal Trifecta` 致命三角）** | 不支持 | 不支持 | **精确图谱 + 全屏沉浸（`F`）+ 四步剧本** |
| **精确最小割最优加固求解（20:1 降噪压缩）** | 不支持 | 不支持 | **11.5 µs 精确/Chvátal 求解 + 交互推演** |
| **100% 纯前端 Go WebAssembly 实时体验靶场** | 不支持 | 不支持 | **内置（`tricut.wasm`，零后端零上传）** |
| **主动蜜罐诱饵凭证（`TRICUT-RT-019`）** | 不支持 | 不支持 | **内置（`tricut canary`，0% 误报熔断）** |
| **零密钥凭证代理（`TRICUT-RT-020`）** | 不支持 | 罕见 | **内置（白名单边界注入 + 回显脱敏）** |
| **用户意图对齐防目标劫持（`TRICUT-RT-021`）** | 不支持 | 不支持 | **内置（`--intent` / `tricut/setIntent`）** |
| **双标签 IFC 防编码走私与慢速滴漏重组（`TRICUT-RT-022/023`）** | 不支持 | 不支持 | **内置（Base64/Hex/反转/Shingle/DNS 隐写）** |
| **Ed25519 签名动作回执 & 社区规则验签热更新** | 不支持 | 不支持 | **内置（`audit-verify --receipts`）** |
| **多跳五语言 AST 漂移 + 静态反混淆/动态反射（`DEOBF-001/002`）** | 部分 | 部分 | **全内置（118 项检测 + 自动反哺攻击图）** |
| **零 CGO 企业级集群控制面（ACID WAL / 多租户 RBAC / 签名策略）** | 不支持 | 不支持 | **内置（`tricut hub` + `pull-policy`）** |
| **OS 内核沙箱（`Seatbelt`/`bwrap`/`Docker`）+ HITL 网页审批** | 不支持 | 不支持 | **一体化集成（`tricut run` / `tricut up`）** |
| **可验证证据链七大合规框架（OWASP ASI / ATLAS™ / 等保 TC260）** | 不支持 | 不支持 | **内置（SHA-256 证据矩阵 + CISO 管理简报）** |
| **自身供应链体量** | 重型运行时 | Node/Python 依赖树 | **13 MB Go 单二进制 · 2 直接依赖 · 0 CDN** |

---

## 真实世界 360 万 Star 实测与微秒级性能基准

所有指标均可通过 `make all && make bench` 本地 100% 复现（详尽数据见 [docs/BENCHMARK_REPORT_CN.md](docs/BENCHMARK_REPORT_CN.md) 与 [docs/STATE_OF_MCP_SECURITY_CN.md](docs/STATE_OF_MCP_SECURITY_CN.md)）：

### 1. 真实世界大考（50 个 GitHub 旗舰开源仓库 · 3,604,777 Stars · 10,690 项真实资产）
零执行实扫覆盖 Anthropic、OpenAI、Google、Microsoft、AWS、Cloudflare、Vercel、LangChain、Dify、n8n、字节跳动、阿里 Qwen、NousResearch 与官方 MCP SDK 等 50 个顶级仓库：
- **0 崩溃 · 0 Panic**（40,330 文件的 `n8n-io/n8n` 仅耗时 `8.6s`），**中位扫描耗时 `1,497 ms`**，历经两轮真实世界误报收敛与性能优化（首轮降噪 **-72.3%**，次轮再除 **282** 条误报且超大仓库图求解提速 **>10×**）。
- **6 个旗舰仓库达成 100/100 A 级（0.0% 误报率）**：`anthropics/skills`、`open-webui/open-webui`、`Aider-AI/aider`、`QwenLM/Qwen-Agent`、`cloudflare/mcp-server-cloudflare`、`punkpeye/fastmcp`（以及 **47 项良性基线** & **48 项自检资产**）。
- **5 个仓库（10%）实证核心论点**：`farion1231/cc-switch`、`aaif-goose/goose`、`github/github-mcp-server`、`oraios/serena` 与 `langgenius/dify-official-plugins` 呈现**单文件 0 漏洞，但存在跨工具架构级致命三要素链路**。

| 旗舰开源仓库（50 仓 Top 10 节选） | Stars | 扫描耗时 | 资产数 | 漏洞数 | 致命链 | 最小割 | 评分 | 典型真实检出 / 洞察 |
| :--- | ---: | ---: | ---: | ---: | ---: | :---: | :---: | :--- |
| `NousResearch/hermes-agent` | 276,031 | 6,724 ms | 280 | 25 | 40 | 1 | 9 (F) | Skill `curl \| bash`、`--dangerously-skip-permissions`、SSH/宿主机网络 |
| `anomalyco/opencode` | 236,079 | 3,058 ms | 162 | 3 | 40 | 1 | 45 (D) | `pull_request_target`、Skill 隐蔽指令、宿主机凭据路径引用 |
| `n8n-io/n8n` *（40,330 文件）* | 215,449 | 8,641 ms | 1,025 | 80 | 40 | 1 | 1 (F) | Webhook 代码执行模板、`privileged: true`、暴露 `5678`、GHA 注入 |
| `anthropics/skills` | 211,875 | 482 ms | 22 | **0** | 0 | 0 | **100 (A)** | 零误报通过（`0.0% FPR`） |
| `farion1231/cc-switch` | 163,876 | 2,417 ms | 60 | **0** | 5 | 1 | 70 (C) | **单文件 0 漏洞**，架构级多工具致命三要素链 |
| `langgenius/dify` | 163,686 | 4,410 ms | 157 | 11 | 40 | 1 | 29 (F) | `plugin_daemon`（`CVE-2026-41948`）、未鉴权 Milvus、`DOCKER-001` |
| `open-webui/open-webui` | 162,004 | 756 ms | 27 | **0** | 0 | 0 | **100 (A)** | 零误报通过（`0.0% FPR`） |
| `anthropics/claude-code` | 160,368 | 376 ms | 17 | 5 | 40 | 1 | 46 (D) | 未锁 SHA 的 AI Action（`CICD-003`）、污点流、`USER root` |
| `langchain-ai/langchain` | 151,166 | 4,971 ms | 1,642 | 1 | 20 | 1 | 51 (D) | 1,642 项资产中仅检出 1 处 GHA PR 标题注入（`CICD-001`） |
| `openai/codex` | 139,959 | 9,086 ms | 514 | 1 | 40 | 1 | 53 (D) | 514 项资产中仅检出 1 处 `pull_request_target`（`CICD-002`） |

> 全部 **50 个实测仓库完整榜单**（含可复现 Commit SHA 与逐仓检出详情）见 [docs/STATE_OF_MCP_SECURITY_CN.md](docs/STATE_OF_MCP_SECURITY_CN.md)。

### 2. 微基准性能与质量门禁（`darwin/arm64`）

| 评测指标 | 实测结果 | 工程直观体感 |
| :--- | ---: | :--- |
| **72 条 YAML 规则引擎（`BenchmarkRuleEngineEvaluate`）** | **69.5 µs** | 单核每秒处理超 14,300 个资产 |
| **五层攻击图 + Brandes 中心性 + 反事实边 + 最小割** | **11.5 µs** | 网页端勾选 What-If 实时毫秒响应 |
| **多生态全栈扫描（`42` 资产、`40` 条攻击链）** | **15.4 ms** | IDE 保存即扫描零卡顿 |
| **1,000 文件大型 Monorepo 压测** | **37.6 ms** | 无感接入 `pre-commit` 与 CI（0.0% 误报） |
| **浏览器内 Go WebAssembly 靶场（`tricut.wasm`）** | **27–66 ms** | 浏览器本地直跑原生 Go 引擎 |
| **竞态检查语句覆盖率（`go test -race`）** | **83.8%** | 覆盖全仓 **53 个 Go 包**（0 竞态） |
| **原生 Go Fuzz 模糊测试（`go test -fuzz`）** | **32 个 Fuzzer** | **32/32 PASS · 0 崩溃 / 0 Panic** |
| **零风险内存红队靶场（`tricut redteam`）** | **80 / 80（100.0%）** | 全栈反混淆/IFC/慢速滴漏/野路子环境/Hub RBAC/MCP/LLM/A2A |

---

## 核心命令速查（三大抓手）

日常只需记住以下 **9 个主线命令**，其余 31 项企业级治理与 CI/CD 工具按需展开查阅：

| 核心抓手 | 子命令 | 核心用途 |
| :--- | :--- | :--- |
| **① 扫描与最小割** | `tricut scan` | 零执行全栈扫描（`--repo` / `--host` / `--staged` / `--since <ref>`），覆盖 17+ AI 生态；输出终端、JSON、SARIF、CycloneDX 1.6 AI-BOM、Mermaid、DOT、GraphML、Cytoscape、JUnit、GitLab CQ、HTML 与 SVG 徽章 |
| **① 扫描与最小割** | `tricut up` / `ui` | 单端口回环 CSRF 加固的 **6 主题统一控制中心**（`--demo`）：全屏攻击图（`F`）、热力矩阵、策略模拟台、七大合规矩阵、实时防线、红队靶场与舰队大屏 |
| **① 扫描与最小割** | `tricut explain` | 离线双语规则百科，秒查任意规则的 OWASP ASI、MITRE ATLAS™（`AML.T*`）、CVE、CWE、AutoFix ID 与加固方案 |
| **② 准入与加固** | `tricut vet` | 安装前安全准入门禁（`SAFE / REVIEW / BLOCK`），一键审查未信任的本地 Skill 目录、单文件或在线 HTTP MCP 服务 |
| **② 准入与加固** | `tricut fix` / `restore` | **22 项确定性自动修复器**（含外科手术式 `--min-cut`），先预览 Diff，自动快照并支持字节级无损回滚 |
| **② 准入与加固** | `tricut lock` / `verify` | SHA-256 + 能力锁文件，支持 **Ed25519 密码学签名**，防范 MCP Rug-Pull 与锁文件伪造 |
| **③ 运行时防线** | `tricut proxy` / `wrap` | `stdio` + `HTTP/SSE` 零信任 MCP 防火墙（`strict`/`audit`/`approve`），内置**双标签 IFC 防编码走私与收件人锚定（`RT-022`）**、**慢速滴漏与 DNS 隐写重组（`RT-023`）**、**主动蜜罐（`RT-019`）**、**零密钥代理（`RT-020`）**、**意图对齐（`RT-021`）**、**Ed25519 回执**、TOFU、ANSI/参数注入/响应隔离与跨调用污点 |
| **③ 运行时防线** | `tricut run` | 一体化沙箱启动器：一条命令直启 **macOS Seatbelt / Linux `bwrap` / Docker** + 七层零信任代理 + 企业告警 Webhook |
| **③ 运行时防线** | `tricut redteam` | 零风险内存演练 **80 组全栈攻击载荷**（覆盖反混淆、IFC 编码走私、慢速滴漏、野路子容错、Hub RBAC/签名策略、蜜罐/零密钥/意图对齐、2026 CVE、LLM 与 A2A 防线，`80/80 · 100%`） |

<details>
<summary><strong>展开企业级治理、可观测性与 CI/CD 扩展工具箱（31 个进阶子命令）</strong></summary>

| 子命令 | 核心用途 |
| :--- | :--- |
| `tricut canary` | 主动欺骗蜜罐诱饵管理器（`init` / `list` / `test`）：生成隔离诱饵凭证（`TRICUT-RT-019`），智能体一旦触碰即 0% 误报熔断会话 |
| `tricut probe` | 实时只读 MCP 服务体检器（`--demo` / `--url` / `--cmd`）：握手探测 `tools/list` / `resources/list` / `prompts/list`，计算 SHA-256 防 Rug-Pull 指纹 |
| `tricut watch` | 持续型实时 MCP Rug-Pull 与配置漂移守望进程（`--probe` / `--state` / `--drift-log` / `--webhook` 飞书/钉钉/企微/Slack 告警） |
| `tricut top` | 零依赖纯 ANSI 实时终端监控大屏（`--demo` / `--once` / `--hub` / `--url`），实时展示拦截事件流、趋势波形图与 HITL 队列 |
| `tricut pr-comment` | GitHub PR / GitLab MR 自动评审评论机器人，生成带基线评分变化、2 步最小割方案与折叠 Mermaid 攻击图的 Markdown 评论 |
| `tricut hub` | 单二进制企业级集群安全控制面（**零 CGO ACID WAL + 原子快照**、**多租户组织/团队 RBAC**、非回环绑定强制鉴权、**Ed25519 签名策略分发** `hub pull-policy`、集群漂移告警、每租户 SHA-256 管理员审计链与 Prometheus `/metrics`） |
| `tricut llm-proxy` | 透明大模型 API（OpenAI/Anthropic/DeepSeek/Ollama）与 A2A 安全网关：提示词脱敏、流式 SSE 在线 DLP、混合 `--semantic-guard` 与失控循环熔断 |
| `tricut bundle` | 零依赖导出离线审计 `.tar.gz` 完整证据包（JSON + SARIF + CycloneDX + In-Toto + 管理层简报 + HTML + SHA-256 `manifest.json`） |
| `tricut attest` / `verify-attest` | 生成并验签 Ed25519 In-Toto v1 / SLSA DSSE 安全态势证明，支持 `--min-score` / `--max-chains` CI 准入门禁 |
| `tricut suppress` | `.tricut.yaml` 限时豁免全生命周期管理（`list` / `add` / `remove` / `prune` 清理过期条目） |
| `tricut completion` | 生成 `bash` / `zsh` / `fish` / `powershell` 原生命令行自动补全脚本 |
| `tricut compliance` | 七标准合规评估器（**NIST AI RMF**、**ISO 42001**、**欧盟 AI 法案 2026**、**SOC 2 AI**、**中国等保/TC260-003**、**OWASP ASI**、**MITRE ATLAS™**）+ `--executive` 管理层简报 |
| `tricut policy-gen` | 自动合成最小权限零信任白名单策略并支持实时模拟演练（`--simulate`） |
| `tricut bom` | 导出含 npm/PyPI/Go/Cargo PURL、攻击图依赖边与 OWASP ASI 漏洞映射的标准 CycloneDX 1.6 AI-BOM |
| `tricut history` | 按 Git 提交追踪安全评分演化曲线与致命三角链消减进度（`.tricut/history.jsonl`） |
| `tricut hook` | 原生 `PreToolUse` 与 Git pre-commit（`hook install --git`）护栏（`<5ms` `hook eval --webhook`） |
| `tricut audit-verify` | 密码学验证运行时 JSONL 审计日志的 SHA-256 哈希链或 Ed25519 签名动作回执（`--receipts --pubkey`），并支持导出 ArcSight CEF 与 OTel GenAI OTLP/JSON |
| `tricut doctor` | 1 秒本机/仓库防护就绪度体检，输出已识别生态、接管覆盖率与 Top 3 建议 |
| `tricut sandbox` | 生成 macOS Seatbelt、Linux Bubblewrap 或加固只读 Docker 最小权限沙箱配置 |
| `tricut mcp-server` | 将 Tricut 自身作为只读 MCP Server 暴露给 AI 编程助手自检 |
| `tricut diff` | 与历史 JSON 或 SARIF 2.1.0（`--sarif`）基线比对，仅报告新增回归风险 |
| `tricut batch` | 基于 `--workers` 并发工作池批量体检多个仓库，输出 6 主题组织级 HTML 排行榜 |
| `tricut rules` | 查看内置规则、严格校验（`rules validate --strict`）、Ed25519 验签热更新社区规则目录（`rules update`）、签名安装规则包或生成双语脚手架（`rules new <id>`） |
| `tricut init` | 一键接入项目，生成 `.tricut.yaml` 策略模板与初始 `tricut.lock.json` |

</details>

---

## 双语文档导航

| 文档主题 | 简体中文 | English |
| :--- | :--- | :--- |
| **项目全景与快速上手** | [README_CN.md](README_CN.md) | [README.md](README.md) |
| **免安装 Go WebAssembly 实时靶场** | [docs/playground/index.html](docs/playground/index.html) | [docs/playground/index.html](docs/playground/index.html) |
| **技术架构与威胁建模白皮书** | [docs/ARCHITECTURE_CN.md](docs/ARCHITECTURE_CN.md) | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| **量化安全与性能评测报告** | [docs/BENCHMARK_REPORT_CN.md](docs/BENCHMARK_REPORT_CN.md) | [docs/BENCHMARK_REPORT.md](docs/BENCHMARK_REPORT.md) |
| **开源 MCP 安全态势评测（19 仓库实测）** | [docs/STATE_OF_MCP_SECURITY_CN.md](docs/STATE_OF_MCP_SECURITY_CN.md) | [docs/STATE_OF_MCP_SECURITY.md](docs/STATE_OF_MCP_SECURITY.md) |
| **声明式 YAML 规则手册（5 分钟上手）** | [docs/RULE_DSL_CN.md](docs/RULE_DSL_CN.md) | [docs/RULE_DSL.md](docs/RULE_DSL.md) |
| **5 分钟实战演示与赛事答辩剧本** | [docs/PLAYBOOK_CN.md](docs/PLAYBOOK_CN.md) | [docs/PLAYBOOK.md](docs/PLAYBOOK.md) |
| **安全边界承诺与漏洞披露策略** | [SECURITY_CN.md](SECURITY_CN.md) | [SECURITY.md](SECURITY.md) |
| **新手友好任务清单（12 个 Good First Issues）** | [docs/GOOD_FIRST_ISSUES_CN.md](docs/GOOD_FIRST_ISSUES_CN.md) | [docs/GOOD_FIRST_ISSUES.md](docs/GOOD_FIRST_ISSUES.md) |
| **VS Code / Cursor / Trae / Windsurf IDE 插件** | [editors/vscode/README_CN.md](editors/vscode/README_CN.md) | [editors/vscode/README.md](editors/vscode/README.md) |
| **开源贡献指南（不用写 Go 也能提 PR！）** | [CONTRIBUTING_CN.md](CONTRIBUTING_CN.md) | [CONTRIBUTING.md](CONTRIBUTING.md) |
| **更新日志（`v1.0.0`）** | [CHANGELOG.md](CHANGELOG.md) | [CHANGELOG.md](CHANGELOG.md) |

---

## 安全与供应链硬性承诺

- **绝对零执行静态扫描**：扫描期间绝不启动不可信 MCP 服务、不执行 Git Hook、不求值 `!!js` 标签；单文件读取上限严格限制 2 MiB 且自动跳过二进制载荷。
- **默认 100% 纯离线**：零遥测、零静默上报、前端零外部 CDN；仅在你显式传入 `--probe-mcp`、`--check-osv`、`--llm-judge` 或 `rules update` 时才会发起对应网络请求。
- **绝不读取宿主机私钥内容**：`--host` 模式下对 `~/.ssh`、`~/.aws`、`~/.kube` 仅通过 `os.Stat` 读取存在性元数据，绝不打开私钥文件内容。
- **极简可信供应链**：仅依赖 2 个直接 Go 库（`spf13/cobra`、`gopkg.in/yaml.v3`），所有本地控制台均强制 `127.0.0.1` 回环绑定 + 每会话常量时间 CSRF Token + 防 DNS 重绑定 `Origin` 校验。

---

## 开源协议

本项目采用 [Apache License 2.0](LICENSE) 开源协议。极简供应链、零外链依赖——让守护你 AI 智能体的安全工具本身，绝不会成为下一个供应链风险点。
