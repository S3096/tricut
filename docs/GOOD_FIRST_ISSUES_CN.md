<p align="right">
  <a href="GOOD_FIRST_ISSUES.md">English</a> · <strong>简体中文</strong> · <a href="../CONTRIBUTING_CN.md">← 贡献指南</a>
</p>

# 新手友好任务清单（Good First Issues · 不会写 Go 也能 5 分钟提 PR！）

欢迎加入 Tricut 开源社区！以下 12 个任务均已精准拆解，耗时约 **15–45 分钟**，提交 PR 后自动由 CI（`rule-pr-check.yml` + `go test -race`）校验。

## 赛道 A — 5 分钟贡献双语 YAML 安全规则（无需写任何 Go 代码！）

执行 `./bin/tricut rules new <规则ID>` 生成模板 → 填写中英双语说明与匹配条件 → 运行 `./bin/tricut rules validate --strict <文件>` 即可提交 PR：

1. **`TRICUT-PACK-CLOUD-001`**：检测 Terraform / Pulumi MCP 开启 `-auto-approve` 自动变更生产基础设施。
2. **`TRICUT-PACK-DB-002`**：检测 MongoDB / Redis MCP 连接串未鉴权或暴露公网地址。
3. **`TRICUT-PACK-RAG-002`**：检测 RAG / 向量库入库管道无域名白名单抓取任意外部 URL。
4. **`TRICUT-PACK-GIT-002`**：检测 GitHub / GitLab MCP 令牌过度授予 `delete_repo` / `admin:org` 权限。
5. **`TRICUT-PACK-CN-002`**：检测飞书 / 钉钉 / 企业微信机器人 MCP 缺少加签密钥校验（`sign_secret`）。
6. **`TRICUT-PACK-DOCKER-002`**：检测 AI 容器挂载 `/var/run/containerd/containerd.sock` 或宿主机 `/etc`。

## 赛道 B — 新增 AI 生态适配器（`internal/adapter/`）

7. **Zed 编辑器 AI / MCP 适配器**：解析 `~/.config/zed/settings.json` 中的 `context_servers`。
8. **Continue.dev 适配器**：解析 `~/.continue/config.yaml` 与 `.continue/mcpServers/*.yaml`。
9. **JetBrains AI Assistant / Junie 适配器**：自动发现 `.junie/guidelines.md` 与 JetBrains MCP 配置。
10. **OpenHands / SWE-Agent 适配器**：审计 `config.toml` 中的沙箱与执行逃逸配置。

## 赛道 C — IDE 与合规策略生态

11. **VS Code / Cursor 插件 CodeLens**：在 [editors/vscode/src/extension.ts](../editors/vscode/src/extension.ts) 中为 `.mcp.json` 的 `mcpServers` 块添加行内评分与最小割提示。
12. **自定义合规基线加载**：让 `tricut compliance` 支持从 `.tricut-compliance.yaml` 读取企业内部安全控制项映射。
