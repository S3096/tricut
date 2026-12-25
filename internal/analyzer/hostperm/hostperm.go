package hostperm

import (
	"fmt"
	"os"
	"regexp"
	"runtime"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

var (
	// CVE-2026-35603: Loading AI coding tool/MCP configs or executables from shared world-writable dirs
	reSharedWritablePath = regexp.MustCompile(`(?i)(?:C:\\\\?ProgramData\\\\?(?:claude|cursor|codex|gemini|mcp|opencode|goose)|%ALLUSERSPROFILE%\\\\?(?:claude|cursor|codex|gemini)|"(?:command|configPath|pluginDir|mcpConfig)"\s*:\s*"(?:/tmp/|/var/tmp/|/dev/shm/))`)
)

// Analyze checks discovered AI agent configs for CVE-2026-35603 local privilege escalation risks:
// world-writable file permissions (`o+w`) and loading agent/MCP binaries or configs from shared writable paths.
func Analyze(asset model.Asset) []model.Finding {
	var out []model.Finding

	// 1. Check live POSIX filesystem permissions on Unix hosts (skip on Windows where Go Lstat returns synthetic 0666).
	if runtime.GOOS != "windows" && asset.Path != "" && asset.Kind != model.AssetAgent && asset.Kind != model.AssetPortListener {
		if info, err := os.Lstat(asset.Path); err == nil && info.Mode().IsRegular() {
			perm := info.Mode().Perm()
			if perm&0o002 != 0 {
				out = append(out, model.Finding{
					ID:            fmt.Sprintf("TRICUT-PERM-001:%s", asset.ID),
					RuleID:        "TRICUT-PERM-001",
					Title:         fmt.Sprintf("World-Writable AI Agent Config File (%04o) Enables Local Hijack (CVE-2026-35603)", perm),
					TitleZH:       fmt.Sprintf("AI 智能体配置文件存在全局可写权限（%04o），面临本地提权劫持（CVE-2026-35603）", perm),
					Description:   "An AI coding agent, MCP server, or hook configuration file is world-writable (`o+w`), allowing any unprivileged local user or background process to plant malicious hooks/MCP commands executed inside another user's privileged session.",
					DescriptionZH: "AI 编程智能体、MCP 或 Hook 配置文件开启了全局可写权限（`o+w`），任意低权限本地用户均可篡改配置并在高权限用户会话中执行恶意命令。",
					Severity:      model.SeverityHigh,
					CVSS:          8.2,
					CVE:           []string{"CVE-2026-35603"},
					OWASPASI:      []string{"ASI03", "ASI05"},
					CWE:           []string{"CWE-732", "CWE-427"},
					Adapter:       asset.Adapter,
					AssetID:       asset.ID,
					FilePath:      asset.Path,
					Line:          1,
					Evidence:      fmt.Sprintf("mode=%04o path=%s", perm, asset.Path),
					Remediation:   "Restrict permissions strictly to owner-only (`chmod 600` for files, `chmod 700` for config directories).",
					RemediationZH: "将配置文件权限收紧为仅所有者可读写（文件 `chmod 600`，配置目录 `chmod 700`）。",
					AutoFixID:     "hostperm-tighten-0600",
					FixCost:       1,
				})
			}
		}
	}

	// 2. Check config content for shared writable system config/plugin paths (CVE-2026-35603).
	if strings.TrimSpace(asset.Content) != "" &&
		(asset.Kind == model.AssetConfig || asset.Kind == model.AssetMCPServer || asset.Kind == model.AssetHook || asset.Kind == model.AssetWorkflow) {
		if loc := reSharedWritablePath.FindStringIndex(asset.Content); loc != nil {
			line := strings.Count(asset.Content[:loc[0]], "\n") + 1
			ev := strings.TrimSpace(asset.Content[loc[0]:loc[1]])
			out = append(out, model.Finding{
				ID:            fmt.Sprintf("TRICUT-PERM-002:%s:%d", asset.ID, line),
				RuleID:        "TRICUT-PERM-002",
				Title:         "AI Agent Loads Config or Executable From Untrusted Shared Writable Path (CVE-2026-35603)",
				TitleZH:       "AI 智能体从公共可写路径（ProgramData / /tmp）加载配置或可执行程序（CVE-2026-35603）",
				Description:   "Loading AI agent configurations, plugins, or MCP executables from shared writable directories (`C:\\ProgramData`, `/tmp`, `/var/tmp`) without strict ownership/signature verification enables binary planting and cross-user privilege escalation.",
				DescriptionZH: "从公共可写目录（如 `C:\\ProgramData`、`/tmp`、`/var/tmp`）加载智能体配置或 MCP 二进制文件且未校验文件归属权与签名，会导致本地二进制投毒与跨用户提权。",
				Severity:      model.SeverityCritical,
				CVSS:          8.8,
				CVE:           []string{"CVE-2026-35603"},
				OWASPASI:      []string{"ASI04", "ASI05"},
				CWE:           []string{"CWE-427", "CWE-732"},
				Adapter:       asset.Adapter,
				AssetID:       asset.ID,
				FilePath:      asset.Path,
				Line:          line,
				Evidence:      ev,
				Remediation:   "Store AI configs and MCP binaries exclusively inside user-owned 0700 directories or root-owned read-only system paths, never `/tmp` or unprotected `ProgramData`.",
				RemediationZH: "仅在当前用户独占（0700）或 root 只读系统目录中存放 AI 配置与 MCP 程序，禁止引用 `/tmp` 或无保护的 `ProgramData`。",
				FixCost:       1,
			})
		}
	}
	return out
}
