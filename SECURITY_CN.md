<p align="right">
  <a href="SECURITY.md">English</a> · <strong>简体中文</strong> · <a href="README_CN.md">← 返回首页</a>
</p>

# Tricut 安全策略与底线承诺

一款直接运行在开发者个人电脑和不可信陌生仓库上的安全工具，绝不能自己成为新的隐患。以下是 Tricut 在代码层面强制执行、而非停留在口头上的 7 条安全底线：

---

## Tricut 自身的 7 条硬性安全保证

1. **扫描全程零代码执行**：
   扫描过程中绝不启动、加载或执行任何被扫仓库里的 `stdio` MCP 服务、Git Hook、Shell 脚本或 DeepSeek `!!js` 标签表达式；单文件读取上限严格限制在 2 MiB 且自动过滤二进制文件。
2. **在线 MCP 探测严格只读（`--probe-mcp`）**：
   只有当你显式开启 `--probe-mcp` 时才会连接 HTTP MCP 服务，且仅发送只读 JSON-RPC 2.0 `initialize` 与 `tools/list` 请求，**绝不触发 `tools/call`**。
3. **默认 100% 纯离线（零遥测、零静默联网）**：
   除非你显式传入 `--probe-mcp` 或 `--llm-judge`，否则 Tricut 运行期间不会发起任何外网连接。
4. **绝不读取宿主机私钥内容（`--host`）**：
   对 `~/.ssh`、`~/.aws/credentials`、`~/.kube/config`、`~/.npmrc` 等宿主机核心敏感资产，仅通过 `os.Stat` 检查路径是否存在以构建攻击图——**绝不打开、读取或序列化私钥明文**。
5. **本地控制台强防 CSRF 与 DNS 重绑定（`tricut ui`）**：
   严格绑定 `127.0.0.1`，强制返回 `X-Frame-Options: DENY` 与 `X-Content-Type-Options: nosniff`，拒绝非回环 `Origin` 请求，并在所有写接口（`/api/rescan`、`/api/fix/*`、`/api/restore`、`/api/proxy/approve`）强制校验每会话随机 `X-Tricut-Token`（常量时间比对）。
6. **HITL 防火墙默认 Fail-Closed 与字节级快照回滚**：
   - 在 `tricut proxy --policy approve` 模式下，若人工未在 `--approval-timeout` 内审批，防火墙**默认安全阻断（Fail-Closed，返回 `-32002`）**。
   - `tricut fix` 支持行级 Unified Diff 预览，并在写入任何配置文件前自动创建字节级快照，随时可通过 `tricut restore` 无损回滚。
7. **极致精简的自身供应链**：
   核心二进制仅依赖 2 个直接 Go 库（`github.com/spf13/cobra`、`gopkg.in/yaml.v3`），前端控制台 100% 离线零外部 CDN。

---

## 报告 Tricut 自身的安全漏洞

如果你在 Tricut 自身发现了安全缺陷、检测绕过或解析崩溃，**请不要直接提交公开的 GitHub Issue**：

- 请通过 **GitHub Security Advisories** 私密提交漏洞详情、最小复现步骤以及受影响版本（可通过 `tricut version` 查看）。
- **响应承诺**：我们承诺在 **48 小时内**确认收到，并在 **7 天内**完成修复与安全通告发布。
- 经确认的负责任披露者均会在发布日志中公开致谢（尊重匿名需求）。
