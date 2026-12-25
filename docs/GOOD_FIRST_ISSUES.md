<p align="right">
  <strong>English</strong> · <a href="GOOD_FIRST_ISSUES_CN.md">简体中文</a> · <a href="../CONTRIBUTING.md">← Contributing Guide</a>
</p>

# Good First Issues & Community Roadmap (Zero Go Experience Required for Rules!)

Welcome! Every contribution below is scoped to take **15–45 minutes** and is tested automatically by our CI (`rule-pr-check.yml` + `go test -race`).

## Track A — 5-Minute Bilingual YAML Rule PRs (No Go Required!)

Run `./bin/tricut rules new <ID>` → fill in bilingual metadata & regex/JSONPath/YAMLPath → validate with `./bin/tricut rules validate --strict <file>`:

1. **`TRICUT-PACK-CLOUD-001`**: Detect Terraform / Pulumi MCP servers configured with `auto-approve` (`-auto-approve`).
2. **`TRICUT-PACK-DB-002`**: Detect MongoDB / Redis MCP URIs lacking authentication credentials or binding public IPs.
3. **`TRICUT-PACK-RAG-002`**: Detect vector-DB / RAG ingestion pipelines pulling arbitrary unauthenticated URLs without domain allowlists.
4. **`TRICUT-PACK-GIT-002`**: Detect GitHub / GitLab MCP servers granted `delete_repo` or `admin:org` scopes.
5. **`TRICUT-PACK-CN-002`**: Detect Feishu / DingTalk / WeCom bot MCP configs missing HMAC signing secret verification (`sign_secret`).
6. **`TRICUT-PACK-DOCKER-002`**: Detect AI agent containers mounting `/var/run/containerd/containerd.sock` or host `/etc`.

## Track B — New Ecosystem Adapters (`internal/adapter/`)

7. **Zed Editor AI / MCP Adapter**: Parse `~/.config/zed/settings.json` `context_servers` entries.
8. **Continue.dev Adapter**: Parse `~/.continue/config.yaml` and `.continue/mcpServers/*.yaml`.
9. **JetBrains AI Assistant / Junie Adapter**: Discover `.junie/guidelines.md` and JetBrains MCP configs.
10. **OpenHands / SWE-Agent Adapter**: Audit sandbox/container escape flags in `config.toml`.

## Track C — IDE & Policy Ecosystem

11. **VS Code Extension CodeLens**: Show inline `Tricut: Risk Score & Min-Cut Status` CodeLens directly above `mcpServers` blocks in [editors/vscode/src/extension.ts](../editors/vscode/src/extension.ts).
12. **Custom Compliance Profile Loader**: Load organization-specific compliance mappings from `.tricut-compliance.yaml` in `tricut compliance`.
