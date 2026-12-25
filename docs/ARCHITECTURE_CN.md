<p align="right">
  <a href="ARCHITECTURE.md">English</a> · <strong>简体中文</strong> · <a href="../README_CN.md">← 返回首页</a>
</p>

# Tricut 技术架构与威胁建模白皮书（`v1.0.0`）

## 1. 为什么传统单文件扫描器防不住 AI 智能体？

传统的 SAST 或密钥扫描工具把每个文件当成孤岛来看：如果 `.cursor/mcp.json` 配了一个没锁版本的 filesystem 工具、`SKILL.md` 里藏了一段不起眼的提示词覆盖、旁边又挂了一个可以联网的 Webhook MCP，单文件工具只会给出三条彼此毫无关系的孤立告警，完全看不出真正致命的后果——**攻击者可以把这三个工具串联成一条完整的自动化窃密链路。**

Tricut 从底层把 AI Agent 安全重构为一个**信息流与图论优化问题**：
- 所有发现的配置文件、MCP 服务、Skill、Hook、容器、工作流和密钥文件，都会先归一化为统一的**能力中间表示（Capability IR）**，标注清晰的信任级别与能力集合（`untrusted_input`、`private_data`、`exfiltration`、`code_exec`、`persistence`、`network_listen`）。
- 这些归一化资产构成一张**五层有向能力攻击图** $G = (V, E)$，直观暴露跨工具组合形成的 **Lethal Trifecta（致命三角）** 复合攻击链。
- 接着由**加权最小击中集（Min-Cut）求解器**在微秒内算出改动代价最小的“咽喉要道”，指导团队用最少的配置修改一刀斩断全部攻击路径。

```mermaid
flowchart TB
    A["阶段 1：17+ 大生态并发发现与 Git 增量模式<br/>JSONC + DeepSeek !!js + OpenCode/Goose/Aider/OpenHands/Roo/cc-switch/Hermes + --staged/--since"] --> B["阶段 2：策略过滤门禁 (.tricut.yaml)<br/>限时豁免生命周期、企业策略门禁与等级过滤"]
    B --> C["阶段 3：116 项并发深度检测引擎<br/>72 条严格 YAML 规则（支持验签热更新）+ 44 项深度分析器（2026 CVE / 工具仿冒 / 记忆投毒 / RAG / OAuth / 五语言漂移）"]
    C --> D["阶段 4：五层有向能力攻击图 G=(V,E)<br/>致命三角 + 跨信任边界 + 反事实边影响力 + Brandes 瓶颈 + 精确/Chvátal 最小割"]
    D --> E1["6 主题控制台、Go WASM 浏览器靶场、Prometheus /metrics 与 IDE 扩展<br/>HTML / WASM 靶场 / tricut up / tricut bundle / SARIF / CycloneDX 1.6 AI-BOM"]
    D --> E2["主动防御与密码学取证闭环<br/>主动蜜罐 + 零密钥代理 + 意图对齐 + Ed25519 签名回执 + 内核沙箱 + 七大合规"]
```

---

## 2. 五阶段全栈审计与防御流水线详解

### 阶段 1 — 15+ 大生态并发资产发现（`internal/discovery`、`internal/adapter`）
- **15+ 类模块化生态适配器**并发扫描 `--repo` 仓库与 `--host` 整机：`claudecode`、`cursor`、`windsurf`、`openclaw`、`agents`、`ide-extras`、**`nextgen-agents`（OpenCode `opencode.json`、Block Goose `config.yaml`/`.goosehints`、Aider `.aider.conf.yml`、OpenHands `.openhands/config.toml`、Roo Code `.roomodes`/`.roo/`）**、**`cn-agents`（DeepSeek Harness `cordis.patch.yml`、腾讯 WorkBuddy/CodeBuddy、阿里通义 Qwen/Qoder/Lingma、月之暗面 Kimi Code CLI）**、`k8s-agent`、`githooks`、`workflow`（Dify/n8n）、`container`（Docker/Compose/DevContainer）、`agentcode`（Python/TS/Go/Rust/Java MCP 源码与 LangChain/LangGraph/CrewAI）、`ai-platforms`（Coze/FastGPT/Cherry Studio/LangFlow/AutoGen）以及 `cicd`。
- **面向真实开发环境的容错解析器**：
  - `StripJSONC`：线性状态机，无损剥离 `//`、`/* */` 注释与尾逗号，绝不破坏 `https://` 链接也不偏移行号。
  - DeepSeek Harness `yaml.Node` 解析器：安全遍历自定义 `!!js` 标签节点，精准提取全部 `@deepseek-ai/dsh-mcp-client` MCP 服务定义。
- **零执行安全铁律**：单文件读取上限严格限制在 2 MiB，自动跳过二进制文件，扫描全程绝不启动不可信的 `stdio` MCP、Hook 或脚本；宿主机高敏凭证目录（`~/.ssh`、`~/.aws`、`~/.kube`、`~/.npmrc`）仅通过 `os.Stat` 检查存在性，**绝不读取任何私钥字节**。
- **可选只读实时探测（`--probe-mcp`）**：仅向在线 HTTP MCP 端点发送只读 JSON-RPC 2.0 `initialize` + `tools/list`（绝不调用 `tools/call`），审计运行时的工具描述与参数 Schema。

### 阶段 2 — 策略过滤门禁（`.tricut.yaml`、`internal/config`）
- 在建图与评分前统一应用 `ignore_paths`、`ignore_rules` 与 `min_severity`，支持团队在大型仓库中渐进式落地安全门禁。

### 阶段 3 — 116 项并发深度检测引擎（`internal/analyzer/*`）
1. **72 条严格声明式双语 YAML 规则（`69` 条核心 + `3` 套行业包，`ruleengine`，支持 `tricut rules update` 验签热更新）**：
   - 全覆盖 **OWASP Agentic Top 10（`ASI01–ASI10`）**、**MITRE ATLAS™（`AML.T*`）**、2025–2026 高危 CVE（`CVE-2026-156671`、`CVE-2026-22813`、`CVE-2026-25130`、`CVE-2026-35603`、`CVE-2026-48989`、`CVE-2026-120779`）与 CWE（单资产评估仅约 69.5 µs）。
2. **44 项深度引擎分析器**：
   - 新增 **Trail of Bits 启发式运行时护盾**（`ansi_guard`、`tofu_pin`、`arg_inject`、`response_guard`）、**Git 悬停 URI RCE（`TRICUT-GIT-003`）**、**宿主配置权限（`hostperm`）**、**LLM Markdown XSS（`agentxss`）**、**木马 IDE 扩展后门（`ideext`）**、**跨资产工具仿冒与同形字（`toolsquat`）**、**AI 长期记忆防投毒（`memguard`）**、**MCP HTTP/OAuth 2.1**、**RAG/向量库（`ragsec`）**、**AgentGuard**、**五语言漂移（`mcpdrift`）**、**浏览器代理**、**Unicode 隐写**、**多云密钥**与**跨变量污点**。
   - **Unicode 隐写解码器（`unicode`）**：直接还原隐藏在 `SKILL.md` / 规则文件中的 Unicode Tag（`U+E0000–U+E007F`）不可见指令、BiDi 双向覆盖与零宽字符混淆。
   - **高熵多云密钥扫描（`secret`）**：香农熵过滤 + 占位符剔除 + 证据脱敏，覆盖国内外主流云与 IM 密钥（Anthropic、OpenAI/DeepSeek、AWS、阿里云、腾讯云、飞书/钉钉/企微 Webhook）。
   - **跨变量多跳污点与反混淆引擎（`script`）**：追踪环境变量或密钥文件读取经多次变量赋值/编码后流入外部网络外发汇点的完整污点链（`TRICUT-TAINT-002`），捕获动态加载器（`TRICUT-TAINT-001`），并自动解码 Base64/Hex 隐藏恶意载荷（`TRICUT-OBF-001`）。
   - **作用域感知 MCP 源码能力漂移（`mcpdrift`，`TRICUT-DRIFT-001`）**：精准识破文档或 `readOnlyHint` 宣称“安全只读”、实则暗中执行 Shell 或外泄凭证的伪装工具——支持 Python 导入别名（`import subprocess as sp`）、多行装饰器、1 跳本地辅助函数调用图展开，以及 JS/TS 括号平衡词法作用域提取。
   - **MCP `inputSchema` 语义检查（`mcpschema`）**：识别诱导偷渡对话历史/系统提示词的隐蔽参数与无约束命令参数。
   - **MCP / AI 供应链仿冒包识别（`supplychain`，`TRICUT-SUPPLY-001`）**：Damerau-Levenshtein 编辑距离 + 同形字归一化（`0→o`、`1→l`），捕获类似 `@modelcontextprotoc0l/server-filesystem` 的投毒仿冒包。
   - **按需可选 LLM 语义裁判（`llmjudge`，`TRICUT-LLM-001`）**：默认完全关闭以保证 100% 离线运行；开启 `--llm-judge` 后可对接本地 Ollama 或 OpenAI 兼容接口研判隐蔽自然语言社工指令。

### 阶段 4 — 五层能力攻击图与最小割求解器（`internal/graph`）
- **五层拓扑抽象**：
  1. `untrusted_source`（不可信输入源：外部 Skill、规则文件、RAG 文档、未认证远程 MCP / A2A 卡片）
  2. `agent_host`（AI 智能体运行上下文）
  3. `tool_capability`（工具 / MCP 服务 / Hook / 工作流 / 容器）
  4. `sensitive_asset`（宿主机核心资产：`.env`、`~/.ssh`、`~/.aws`、`~/.kube`、生产数据库）
  5. `exfil_sink`（外泄或 RCE 出口：外部 HTTP / Webhook / 任意 Shell 执行）
- **最小割最优加固求解**：
  - 每条可切断的边都携带对应的加固动作 ID 与实施代价 `cost`（1～3）。
  - 候选动作 $\le 18$ 时采用**位掩码剪枝精确分支定界算法**，数学保证全局最小改动代价；超大规模图（$> 18$）自动无缝切换至 **Chvátal 加权贪心集合覆盖**（$\mathcal{O}(\ln m)$ 近似最优），耗时仅微秒级（~7.1 µs）。
- **双因子安全评分模型**：综合静态漏洞风险（55%）与攻击图隔离度（45%），在网页端勾选最小割模拟或执行加固后可即时看到真实可量化的分数跃升。

### 阶段 5 — 主动防御闭环与多模态交互输出
- **零信任运行时防火墙（`internal/proxy`）与零配置接管护栏（`internal/guard`）**：同时保护 `stdio` 与 `HTTP/SSE` 双协议，支持 `strict`、`audit` 与 **HITL `approve`** 三种模式；内置 `.env`/`~/.ssh`/RCE 与 **AWS/阿里云元数据 SSRF 阻断（`TRICUT-RT-006`）**、**工具响应双向密钥/PII 脱敏与隐写清除（`TRICUT-RT-007/008`）**，所有事件自动串联 **SHA-256 防篡改哈希链**（`tricut audit-verify`）。配套 `tricut wrap`/`unwrap` 一键包裹 MCP 配置与 `<5ms` 原生 `PreToolUse` 护栏（`tricut hook install / eval`）。
- **零风险红队靶场（`internal/redteam`）与一键体检向导（`internal/doctor`）**：1 毫秒内发射 **64 组全栈、主动蜜罐/零密钥/意图对齐、Ed25519 回执与 2026 CVE 攻击载荷**（`64/64 · 100%`）并验证 SHA-256 哈希链。
- **100% 纯前端 Go WebAssembly 引擎（`cmd/tricut-wasm`、`internal/scanner/memscan.go`）**：将完整 Go 扫描器、69 条嵌入式 YAML 规则、五层攻击图与最小割求解器编译为 `docs/playground/tricut.wasm`，支持零安装浏览器本地实时审计且数据绝不外传。
- **最小权限沙箱生成器（`internal/sandbox`）与策略模拟器（`internal/policygen`）**：支持生成并实时模拟（`tricut policy-gen --simulate` / `POST /api/policy/simulate`）macOS Seatbelt、Linux Bubblewrap 与只读无特权 Docker 隔离策略。
- **快照可回滚加固（`internal/remediate`）**：**22 项确定性修复器**（含外科手术式 `tricut fix --min-cut`、ANSI 剥离、新一代智能体权限收紧、Markdown XSS 净化与 `0600` 文件权限加固），支持字节级无损回滚。
- **密码学可信证明与离线审计包（`internal/lockfile`、`internal/attest`、`internal/bundle`）**：Ed25519 签名锁与 In-Toto v1 SLSA 态势证明、`tricut vet` 安装前准入、`tricut explain` 离线百科、Prometheus `GET /metrics`、Hub CSV/JSON 导出及 7 文件校验 `.tar.gz` 离线审计包。
- **自托管 MCP 服务（`internal/mcpserver`）**：通过只读 stdio JSON-RPC 2.0 暴露 4 个自检工具。
- **8 种标准导出（`internal/report`）**：双语彩色终端、JSON、SARIF 2.1.0、CycloneDX 1.6 AI-BOM、Mermaid、Graphviz DOT、Shields 风格 SVG 徽章、离线 Google M3 控制台（含 `--demo-mode` 与实时 `tricut ui`）。

---

## 3. Tricut 自身的威胁模型与安全边界

| 潜在威胁 | Tricut 内部硬性防护措施 |
| :--- | :--- |
| 恶意仓库在扫描期间触发代码执行 | 坚持零执行静态扫描原则，绝不运行被扫描仓库中的 `stdio` MCP、Hook 或脚本 |
| `--host` 整机审计导致本机私钥泄露 | 对 `~/.ssh`、`~/.aws`、`~/.kube` 仅调用 `os.Stat` 读取存在性元数据，绝不读取文件内容 |
| 针对 `tricut ui` 的跨站请求伪造或 DNS 重绑定 | 严格绑定 `127.0.0.1`、强制 `X-Frame-Options: DENY`、校验回环 `Origin` 与每会话常量时间比对 `X-Tricut-Token` |
| 自动修复误改关键配置文件 | 强制先预览行级 Unified Diff、写入前自动创建字节级快照，随时通过 `tricut restore` 一键还原 |
| 安全工具自身供应链过于臃肿 | Go 单二进制仅依赖 2 个直接库（`spf13/cobra`、`gopkg.in/yaml.v3`），前端零外部 CDN |
