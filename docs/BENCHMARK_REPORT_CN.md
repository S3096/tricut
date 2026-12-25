<p align="right">
  <a href="BENCHMARK_REPORT.md">English</a> · <strong>简体中文</strong> · <a href="../README_CN.md">← 返回首页</a>
</p>

# Tricut 量化安全与性能评测报告（`v1.0.0`）

> **不挑样本、不依赖云端黑盒。** 本报告中的每一项指标，你都可以在自己电脑上运行 `make all && make bench` 在几秒内 100% 复现。

---

## 核心亮点速览

- **拒绝告警疲劳（0.0% 误报率）**：在加固后的真实生态基准集（覆盖 Claude Code、Cursor、DeepSeek Harness `!!js process.env.*`、WorkBuddy、OpenClaw、Docker Compose、GitHub Actions、FastMCP）以及 **1,000 文件大型 Monorepo 压测集** 上，均实现 **0 误报（100/100 A 级）**。
- **20:1 最小割降噪压缩**：在包含 `42` 个资产、`73` 条漏洞、`40` 条跨工具致命三角攻击链与 `17` 条跨信任边界边的重度脆弱测试环境中，Tricut 最小割求解器精准定位出**仅需 2 处最小修改即可斩断全部 40 条攻击链**。
- **快到可以无感放进 Git Hook**：在开启全部 **72 条严格 YAML 规则**与 **44 项深度引擎**后，全量扫描 **1,000 个文件的 Monorepo 仅需 37.6 毫秒**（0 误报），配合 `--staged` / `--since <ref>` 增量模式可低至个位数毫秒。

---

## 1. 检测准确率与零误报门禁

测试对象包括 `benchmarks/vulnerable-fixtures`（覆盖 12 大生态含 DeepSeek Harness 与 WorkBuddy 的多生态高危靶场）、`benchmarks/benign-fixtures`（生产级加固配置集）以及 Tricut 自身仓库狗粮自检：

| 评测目标 | 安全评分 | 评级 | 发现资产数 | 检出漏洞（严重 / 高危） | 致命三角链 | 最小割动作数 | 降噪压缩比 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `benchmarks/vulnerable-fixtures` | **1 / 100** | **F** | 42 | 73（33 严重 / 35 高危） | 40 | **2** | **20.0 : 1**（2 处修改斩断 40 条链） |
| `benchmarks/benign-fixtures` | **100 / 100** | **A** | 47 | 0（0 / 0） | 0 | 0 | 零误报（0.0% FPR） |
| `tricut`（自身代码库自检） | **100 / 100** | **A** | 48 | 0（0 / 0） | 0 | 0 | 零误报（0.0% FPR） |

- **100% 召回率**：全部 **69 条声明式双语 YAML 规则**（+ 3 套行业包共 **72 条**，支持 `tricut rules update` Ed25519 验签热更新）+ **44 项深度引擎检测器**（共 **116 项检测能力**，含主动蜜罐诱饵、零密钥凭证代理、意图对齐防御、Trail of Bits TOFU/ANSI/参数注入/响应投毒护盾、2026 CVE、`cc-switch` 与 `hermes-agent`、工具仿冒与同形字、AI 长期记忆投毒、木马 IDE 插件后门、MCP HTTP/OAuth 2.1、RAG 与向量库、K8s 智能体 Pod、AgentGuard、DevContainer、五语言漂移、浏览器代理、Git 历史考古），全覆盖 **OWASP ASI01–ASI10** 与 **MITRE ATLAS™**。
- **64/64（100.0%）全栈红队对抗拦截率**：`tricut redteam` 在 `<1 ms` 内内存演练 64 组攻击并验证 SHA-256 防篡改哈希链，并由 **28 项原生 Go 模糊测试（0 崩溃）**、并发 `proxy`/`hub` 竞态压测与 **86.3% 全库语句覆盖率（52 个 Go 包）** 护航。
- **双语完备性门禁**：自动化测试强制校验每一条检出结果必须同时具备规范的英文与中文标题及加固建议。

---

## 2. 速度与内存开销基准（`darwin/arm64`，Apple M5）

通过 `go test -bench=. -benchmem ./internal/analyzer/ruleengine ./internal/graph ./benchmarks` 实测：

| 流水线阶段 | 平均耗时 | 内存分配 / 次 | 分配次数 / 次 | 工程直观体感 |
| :--- | ---: | ---: | ---: | :--- |
| **72 条声明式 YAML 规则引擎（`BenchmarkRuleEngineEvaluate`）** | **69.5 µs** | 12.4 KB | 153 | 单核每秒处理超 14,300 个资产 |
| **五层攻击图 + Brandes 中心性 + 反事实边影响力 + 最小割（`BenchmarkGraphAndMinCut`）** | **11.5 µs** | 21.0 KB | 228 | 网页端勾选 What-If 实时毫秒响应 |
| **全生态端到端扫描（`BenchmarkFullScanVulnerableFixtures`）** | **15.4 ms** | 14.27 MB | 109,625 | 本地与 IDE 瞬时体检 |
| **1,000 文件大型 Monorepo 压测（`BenchmarkLargeMonorepo1000Files`）** | **37.6 ms** | 13.45 MB | 117,204 | 无痛接入 `pre-commit` 与 CI（0% 误报） |

---

## 3. 工程稳定性、Fuzz 模糊测试与质量门禁

- **竞态检查语句覆盖率**：全仓 **52 个 Go 包总覆盖率 86.3%**，配合 **28 个原生 Go Fuzz 模糊测试目标（0 崩溃）**、`proxy`/`hub` 并发竞态压测与 **32+ 项 6 主题 & Go WASM 靶场自动化 Headless Chrome CDP 视觉回归测试**。
- **零风险红队对抗靶场（`tricut redteam`）**：**<1 ms** 实测拦截 **64 / 64（100.0%）** 组全栈、蜜罐/零密钥/意图对齐、Ed25519 回执与 2026 CVE 攻击，且 **SHA-256 哈希存证链校验完整**。
- **Go 原生 Fuzz 模糊测试（累计 1,270,968+ 次执行，0 崩溃 / 0 Panic）**：
  - `FuzzStripJSONC`（`322,894` 次）：验证任意畸形 JSONC 输入下绝不膨胀、绝不崩溃。
  - `FuzzUnicodeAnalyzeAndStrip`（`207,253` 次）：验证任意 Unicode Tag / BiDi 隐写字节流的严格幂等性。
  - `FuzzDecodeSuspiciousPayloads`（`236,240` 次）：验证 Base64/Hex 反混淆的安全边界与抗 DoS 能力。
  - `FuzzProxyInspect`（`504,581` 次）：验证运行时零信任防火墙在任意畸形 JSON-RPC 流量下的稳定性。

---

## 4. 与同类工具的核心能力对比

| 核心能力 | 传统 SAST / 密钥扫描器 | 单点 MCP 扫描小工具 | **Tricut（`v1.0.0`）** |
| :--- | :---: | :---: | :---: |
| 12 大 AI 生态（含 DeepSeek Harness / WorkBuddy / Qwen / Kimi / Qoder） | 仅部分支持 | 仅限 MCP | **全栈原生适配** |
| 跨工具五层能力攻击图（`Lethal Trifecta` 致命三角） | 不支持 | 不支持 | **完整攻击图 + 四步剧本 + 自动聚焦缩放** |
| 最优最小割加固求解器（精确分支定界 / Chvátal 贪心） | 不支持 | 不支持 | **精确最优 + 交互式 What-If 推演** |
| 多跳污点 + 作用域感知 MCP 漂移 + 仿冒包识别 + 可选 LLM 裁判 | 不支持 | 罕见 | **全内置（`TAINT / DRIFT / SUPPLY / LLM`）** |
| 双协议零信任 MCP 运行时防火墙（`stdio` + `HTTP/SSE`）+ **HITL 审批** | 不支持 | 罕见 | **一体化集成（`tricut proxy --policy approve`）** |
| 操作系统 / 容器最小权限沙箱生成器（`Seatbelt` / `bwrap` / `Docker`） | 不支持 | 不支持 | **开箱即用（`tricut sandbox`）** |
| 自托管只读 MCP 服务（“用 MCP 保护 MCP”） | 不支持 | 不支持 | **内置（4 个只读自检工具）** |
| 快照可回滚行级 Unified Diff 自动加固（14 项修复器） | 不支持 | 不支持 | **内置 + 字节级无损回滚** |
| 标准导出（SARIF 2.1.0 + CycloneDX 1.6 AI-BOM + Mermaid/DOT/SVG/PNG/徽章） | 仅 SARIF | 仅 JSON | **全 8 种标准格式** |
| 零依赖中英双语 Google M3 控制台 + 48 规则库浏览 + 离线 Demo | 不支持 | 不支持 | **内置单二进制零外链** |

---

## 5. 一键本地复现全部数据

```bash
make all      # go vet + 竞态测试与覆盖率 + 72 条严格规则校验 + 自身 100/100 A 级自检
make bench    # 微基准 + 1,000 文件 Monorepo 压测
make demo     # 重新生成免安装离线交互 Demo（docs/demo/index.html）
./bin/tricut batch ./benchmarks/vulnerable-fixtures ./benchmarks/benign-fixtures . --html batch-leaderboard.html
```
