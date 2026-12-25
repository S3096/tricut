<p align="right">
  <a href="RULE_DSL.md">English</a> · <strong>简体中文</strong> · <a href="../README_CN.md">← 返回首页</a>
</p>

# 5 分钟写出一条 Tricut 双语安全规则（完全不用写 Go！）

Tricut 在 `rules/` 目录下内置了 **48 条 Nuclei 风格中英双语 YAML 规则**（按 `cve/`、`mcp/`、`skills/`、`hardening/`、`docker/`、`agents/`、`cicd/` 分类）。无论你刚发现了一个新的 MCP CVE、一种隐蔽提示词注入手法，还是 DeepSeek Harness / WorkBuddy 的高危配置，都可以在 5 分钟内用纯 YAML 写成一条工业级检测规则并提 PR。

---

## 第一步：1 秒生成双语规则脚手架

直接用内置命令生成规范模板，不用手动抄字段：

```bash
./bin/tricut rules new TRICUT-MCP-011 --category mcp --severity high --owasp ASI04 --lang zh
```

命令会自动在 `rules/mcp/tricut-mcp-011.yaml` 生成带中英双语结构的规则文件。

---

## 第二步：看懂规则结构（附真实 DeepSeek Harness 示例）

下面是一条真实内置规则：精准捕获 **DeepSeek Harness**（`cordis.patch.yml`）里利用 `!!js` 标签执行任意代码的风险，同时对正常的 `!!js process.env.TOKEN` 保持 **0% 误报**：

```yaml
id: TRICUT-AGENT-007-dsh-js-tag-rce
info:
  name: DeepSeek Harness Unsafe !!js Tag Arbitrary Code Execution
  name_zh: DeepSeek Harness 配置文件 !!js 标签存在任意代码执行风险
  author: your-github-handle
  severity: critical        # critical | high | medium | low | info
  cvss: 9.6                 # 0.0 - 10.0
  owasp_asi: [ASI04, ASI05] # 映射 OWASP Agentic Top 10 (ASI01 - ASI10)
  cwe: [CWE-94, CWE-502]
  cve: []                   # 可选：如 [CVE-2026-XXXXX]
  description: >
    DeepSeek Harness supports YAML !!js expressions intended only for process.env lookups.
    Embedding require(), child_process, execSync, eval(), or fetch() triggers RCE on load.
  description_zh: >
    DeepSeek Harness 的 cordis.patch.yml 支持 YAML !!js 标签，正常仅用于读取环境变量。
    若植入 require()、child_process、execSync、eval() 或 fetch()，加载时将直接触发任意代码执行。
target:
  # 支持全部 12 大生态适配器：
  # claudecode, cursor, windsurf, openclaw, agents, ide-extras, cn-agents,
  # githooks, workflow, container, agentcode, cicd
  adapters: [cn-agents]
  # 支持全部资产类型：
  # agent, mcp_server, mcp_tool, skill, hook, config, rule_file,
  # git_hook, workflow, container, secret_file, port_listener
  asset_kinds: [config, mcp_server]
  # 可选作用域：scopes: [host, repo]
  # 可选路径通配：file_globs: ["**/cordis.patch.yml"]
match:
  condition: or             # "and"（全部命中）或 "or"（命中任一）
  clauses:
    - type: regex           # Go RE2 线性正则（绝无 ReDoS 卡死；排除条件请写进 exclude_patterns）
      pattern: '!!js[^\n]*(?:require\s*\(|child_process|execSync|spawnSync|\beval\s*\(|fetch\s*\()'
exclude_patterns:
  - 'safe-example-only'
remediation:
  autofix_id: ""            # 可选：绑定内置一键自动修复器 ID
  fix_cost: 1               # 最小割求解权重（1 = 改动最轻松，2-3 = 改动代价更高）
  summary: Restrict !!js tags strictly to read-only process.env.<VAR> lookups.
  summary_zh: 将 !!js 严格限制为只读 process.env.<VAR> 环境变量引用，立即移除任意代码执行逻辑。
```

---

## 支持的全部匹配算子（Clause Types）

| 算子类型 | 必填字段 | 能力说明 |
| :--- | :--- | :--- |
| `regex` | `pattern` | 线性时间 Go RE2 正则匹配，自动精确回溯命中的源码行号 |
| `contains` / `icontains` | `pattern` | 高速字面量子串匹配（区分大小写 / 忽略大小写） |
| `jsonpath_exists` | `expr` | 检查 JSON / JSONC 节点路径是否存在（支持 `*` 与 `[*]`） |
| `jsonpath_equals` / `jsonpath_not_equals` | `expr`, `value` | 对 JSON / JSONC 叶子值执行忽略大小写的相等 / 不等判断 |
| `jsonpath_regex` | `expr`, `pattern` | 对 JSON / JSONC 叶子值执行 RE2 正则校验 |
| `yamlpath_exists` / `yamlpath_equals` / `yamlpath_not_equals` / `yamlpath_regex` | `expr`（及 `value` / `pattern`） | 结构化 YAML AST 路径评估（适用于 Docker Compose、Dify DSL、GitHub Actions） |
| `capability` | `value` | 匹配归一化能力标签（`untrusted_input`、`private_data`、`exfiltration`、`code_exec`、`persistence`、`network_listen`） |

> **Go RE2 小贴士**：为了彻底杜绝正则回溯拒绝服务（ReDoS），Go 的 RE2 引擎不支持前瞻 `(?=...)` 和后顾 `(?<=...)`。如果你需要表达“匹配 X 但排除安全特例 Y”，直接把 Y 放进 `exclude_patterns` 列表里就行，既优雅又快！

---

## 第三步：本地严格校验并验证零误报

提交 PR 前，在本地跑通以下三条命令（与我们自动化 PR 校验机器人 `.github/workflows/rule-pr-check.yml` 完全一致）：

```bash
# 1. 严格校验 Schema、RE2 正则编译、OWASP 映射及中英双语字段完整性
./bin/tricut rules validate --strict ./rules

# 2. 验证脆弱样例 100% 召回 + 良性样例 0% 误报
go test -race -v ./benchmarks ./internal/analyzer/ruleengine

# 3. 确认 Tricut 自身代码库自检维持 100/100 A 级
make self-scan
```
