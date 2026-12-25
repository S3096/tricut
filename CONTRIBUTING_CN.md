<p align="right">
  <a href="CONTRIBUTING.md">English</a> · <strong>简体中文</strong> · <a href="README_CN.md">← 返回首页</a>
</p>

# 参与贡献 Tricut 开源社区

无论你是安全研究员、AI 工具重度玩家、规则猎手还是 Go 开发者，都非常欢迎一起把 AI Agent 安全做得更扎实！**即使你完全不会写 Go，也能在 5 分钟内提交一个高质量 PR。**

---

## 3 种最受欢迎的贡献方式

### 方式 1：贡献一条双语 YAML 检测规则（5 分钟上手，零 Go 代码！）
刚发现一个新的 MCP CVE、某种绕过技巧，或是 DeepSeek Harness / WorkBuddy / Cursor / OpenClaw 的新危险配置？

1. 用脚手架 1 秒生成标准双语模板：
   ```bash
   ./bin/tricut rules new TRICUT-MCP-011 --category mcp --severity high --owasp ASI04 --lang zh
   ```
2. 补齐中英双语标题/原理/修复建议，以及 RE2 / JSONPath / YAMLPath 匹配条件（完整写法见 [docs/RULE_DSL_CN.md](docs/RULE_DSL_CN.md)）。
3. 在 `benchmarks/vulnerable-fixtures/` 放入最小脆弱样例，并在 `benchmarks/benign-fixtures/` 放入安全对照样例，证明 **100% 召回 + 0% 误报**。
4. 本地跑通校验（与我们自动 PR 校验机器人 `.github/workflows/rule-pr-check.yml` 完全一致）：
   ```bash
   ./bin/tricut rules validate --strict ./rules
   go test -race -v ./benchmarks ./internal/analyzer/ruleengine
   ```

### 方式 2：扩展新的 AI 智能体 / IDE 生态适配器（`internal/adapter/`）
想让 Tricut 支持最新冒出来的国产或国际 AI 编程工具、桌面 Agent 或编排框架？
- 只需实现极简的 `adapter.Adapter` 接口（`Name() string` 与 `Discover(ctx Context) ([]model.Asset, error)`）。
- 注册到 `internal/discovery/discovery.go` 并补齐 `--repo` 与 `--host` 单元测试。
- 严格遵守**零执行原则**（绝不运行被扫脚本或 MCP）与 JSONC/YAML 容错原则。

### 方式 3：贡献一键自动加固器（`internal/remediate/`）或新沙箱目标（`internal/sandbox/`）
所有自动修复器需满足：
- **幂等且友好**：重复运行不破坏原有配置结构与注释。
- 支持 `--dry-run` 行级 Unified Diff 预览，并提供完整中英双语 `Description` / `DescriptionZH`。
- 覆盖端到端 `fix → verify → restore` 字节级无损回滚单测。

---

## 提交 PR 前的自检清单

在发起 Pull Request 前，请执行一键全量门禁：

```bash
make all      # go vet + 全仓竞态测试与覆盖率 + 48 条规则严格校验 + 100/100 自身自检
```

- Fork 仓库后建立清晰的功能分支（如 `rule/tricut-mcp-011`、`feat/adapter-xyz`、`fix/...`）。
- 保持 Commit 原子且语义清晰（例如 `feat(rules): add WorkBuddy sandbox bypass rule`）。
- 记得保持中英文双语文案与文档同步更新！
