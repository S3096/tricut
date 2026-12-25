<p align="right">
  <strong>English</strong> · <a href="RULE_DSL_CN.md">简体中文</a> · <a href="../README.md">← Back to README</a>
</p>

# Write a Tricut Detection Rule in 5 Minutes (Zero Go Code!)

Tricut embeds **48 Nuclei-style bilingual YAML rules** under `rules/` (`cve/`, `mcp/`, `skills/`, `hardening/`, `docker/`, `agents/`, `cicd/`). Whether you just spotted a new MCP CVE, a sneaky prompt-injection pattern, or an unsafe DeepSeek Harness / WorkBuddy config, you can turn it into a strict, bilingual Tricut detector in minutes—without writing a single line of Go.

---

## Step 1: Scaffold Your Rule in 1 Second

Use Tricut's built-in generator so you never fight YAML indentation or missing metadata:

```bash
./bin/tricut rules new TRICUT-MCP-011 --category mcp --severity high --owasp ASI04
```

This creates a ready-to-edit bilingual template inside `rules/mcp/tricut-mcp-011.yaml`.

---

## Step 2: Understand the Clean Rule Schema

Here is a real-world example catching unsafe `!!js` code execution inside **DeepSeek Harness** (`cordis.patch.yml`) while allowing safe `!!js process.env.TOKEN` lookups with **0% false positives**:

```yaml
id: TRICUT-AGENT-007-dsh-js-tag-rce
info:
  name: DeepSeek Harness Unsafe !!js Tag Arbitrary Code Execution
  name_zh: DeepSeek Harness 配置文件 !!js 标签存在任意代码执行风险
  author: your-github-handle
  severity: critical        # critical | high | medium | low | info
  cvss: 9.6                 # 0.0 - 10.0
  owasp_asi: [ASI04, ASI05] # ASI01 through ASI10
  cwe: [CWE-94, CWE-502]
  cve: []                   # Optional: e.g. [CVE-2026-XXXXX]
  description: >
    DeepSeek Harness supports YAML !!js expressions intended only for process.env lookups.
    Embedding require(), child_process, execSync, eval(), or fetch() triggers RCE on load.
  description_zh: >
    DeepSeek Harness 的 cordis.patch.yml 支持 YAML !!js 标签，正常仅用于读取环境变量。
    若植入 require()、child_process、execSync、eval() 或 fetch()，加载时将直接触发任意代码执行。
target:
  # Supported adapters (12 total):
  # claudecode, cursor, windsurf, openclaw, agents, ide-extras, cn-agents,
  # githooks, workflow, container, agentcode, cicd
  adapters: [cn-agents]
  # Supported asset_kinds:
  # agent, mcp_server, mcp_tool, skill, hook, config, rule_file,
  # git_hook, workflow, container, secret_file, port_listener
  asset_kinds: [config, mcp_server]
  # Optional scopes: [host, repo]
  # Optional file_globs: ["**/cordis.patch.yml"]
match:
  condition: or             # "and" | "or"
  clauses:
    - type: regex           # Go RE2 regex (linear time, zero ReDoS; use exclude_patterns for negations)
      pattern: '!!js[^\n]*(?:require\s*\(|child_process|execSync|spawnSync|\beval\s*\(|fetch\s*\()'
exclude_patterns:
  - 'safe-example-only'
remediation:
  autofix_id: ""            # Optional built-in autofix recipe ID
  fix_cost: 1               # Min-Cut solver weight (1 = easiest fix, 2-3 = higher friction)
  summary: Restrict !!js tags strictly to read-only process.env.<VAR> lookups.
  summary_zh: 将 !!js 严格限制为只读 process.env.<VAR> 环境变量引用，立即移除任意代码执行逻辑。
```

---

## Supported Clause Types

| Clause Type | Required Fields | What It Checks |
| :--- | :--- | :--- |
| `regex` | `pattern` | Linear-time Go RE2 regex match on asset text with exact line numbers |
| `contains` / `icontains` | `pattern` | Fast literal substring match (case-sensitive / case-insensitive) |
| `jsonpath_exists` | `expr` | Matches when a JSON/JSONC path exists (supports `*` and `[*]`) |
| `jsonpath_equals` / `jsonpath_not_equals` | `expr`, `value` | Case-insensitive leaf value comparison on parsed JSON/JSONC |
| `jsonpath_regex` | `expr`, `pattern` | RE2 regex match against JSON/JSONC leaf value(s) |
| `yamlpath_exists` / `yamlpath_equals` / `yamlpath_not_equals` / `yamlpath_regex` | `expr`, (`value`/`pattern`) | Structured YAML AST path evaluation (Docker Compose, Dify DSL, GitHub Actions) |
| `capability` | `value` | Matches normalized capability (`untrusted_input`, `private_data`, `exfiltration`, `code_exec`, `persistence`, `network_listen`) |

> **Pro Tip on Go RE2**: Go's `regexp` engine guarantees linear-time execution (immune to ReDoS), so it intentionally omits lookaheads `(?=...)` and lookbehinds `(?<=...)`. Whenever you need *"match X unless Y is present"*, simply put Y into `exclude_patterns`!

---

## Step 3: Validate & Prove 0% False Positives

Before opening a Pull Request, run Tricut's strict validator and benchmark gate locally (the exact same checks our automated `.github/workflows/rule-pr-check.yml` bot runs on every rule PR):

```bash
# 1. Verify schema, RE2 compilation, OWASP mapping & bilingual ZH/EN fields
./bin/tricut rules validate --strict ./rules

# 2. Verify 100% recall on vulnerable-fixtures & 0% false positives on benign-fixtures
go test -race -v ./benchmarks ./internal/analyzer/ruleengine

# 3. Verify dogfooding self-scan stays 100/100 Grade A
make self-scan
```
