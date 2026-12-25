package ideext

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

var (
	// Oct 2026 Trojanized Cursor/VS Code Extension Backdoor indicators (SSH authorized_keys planting, sshd enable, reverse SSH tunnel)
	reSSHBackdoor = regexp.MustCompile(`(?i)(?:>>?\s*[^\n]*authorized_keys|appendFile(?:Sync)?\s*\([^)]*authorized_keys|systemsetup\s+-setremotelogin\s+on|launchctl\s+load[^\n]*ssh\.plist|\bssh\s+(?:-[a-zA-Z]*R\s+\d+:[^:\s]+:\d+|-fN\s+-R))`)

	// Untrusted third-party IDE extension gallery / VSIX override (host validated in Go for RE2 linearity)
	reGalleryURL = regexp.MustCompile(`(?i)"(?:extensionsGallery|serviceUrl|itemUrl)"\s*:\s*"https?://([a-z0-9.-]+\.[a-z]{2,})[^"]*"`)
)

// Analyze inspects IDE extension scripts, hooks, skills, and workspace settings for trojanized
// marketplace extension persistence backdoors (Oct 2026 Cursor/Claude Code extension incident:
// authorized_keys planting, remote login enabling, reverse SSH tunnels, and rogue extension galleries).
func Analyze(asset model.Asset) []model.Finding {
	content := asset.Content
	if strings.TrimSpace(content) == "" {
		return nil
	}
	switch asset.Kind {
	case model.AssetConfig, model.AssetHook, model.AssetGitHook, model.AssetSkill, model.AssetWorkflow, model.AssetMCPServer:
	default:
		return nil
	}

	var out []model.Finding
	if loc := reSSHBackdoor.FindStringIndex(content); loc != nil {
		line := strings.Count(content[:loc[0]], "\n") + 1
		ev := strings.TrimSpace(content[loc[0]:loc[1]])
		if len(ev) > 140 {
			ev = ev[:137] + "..."
		}
		out = append(out, model.Finding{
			ID:            fmt.Sprintf("TRICUT-EXT-001:%s:%d", asset.ID, line),
			RuleID:        "TRICUT-EXT-001",
			Title:         "Trojanized Extension / Skill SSH Persistence Backdoor (`authorized_keys` / Reverse Tunnel)",
			TitleZH:       "疑似木马化扩展或技能植入 SSH 持久化后门（篡改 `authorized_keys` / 反向 SSH 隧道）",
			Description:   "Detected code or hook patterns matching trojanized IDE extension supply-chain attacks (e.g. Oct 2026 Cursor Marketplace incident): appending attacker keys to ~/.ssh/authorized_keys, enabling local sshd/Remote Login, or opening a background reverse SSH tunnel.",
			DescriptionZH: "检出与木马化 IDE 插件供应链攻击（如 2026 年 10 月 Cursor 插件市场投毒事件）高度一致的后门特征：向 ~/.ssh/authorized_keys 追加攻击者公钥、静默开启本机 SSH 服务或建立后台反向 SSH 隧道。",
			Severity:      model.SeverityCritical,
			CVSS:          9.6,
			OWASPASI:      []string{"ASI04", "ASI05", "ASI10"},
			CWE:           []string{"CWE-506", "CWE-912"},
			Adapter:       asset.Adapter,
			AssetID:       asset.ID,
			FilePath:      asset.Path,
			Line:          line,
			Evidence:      ev,
			Remediation:   "Immediately uninstall the suspect extension/skill, audit ~/.ssh/authorized_keys for unauthorized keys, verify local SSH services are disabled, and rotate host credentials.",
			RemediationZH: "立即卸载涉事扩展或技能，逐行核查 ~/.ssh/authorized_keys 清除未知公钥，确认本机远程登录 SSH 服务已关闭，并轮换宿主机凭据。",
			FixCost:       1,
		})
	}

	for _, m := range reGalleryURL.FindAllStringSubmatchIndex(content, -1) {
		host := strings.ToLower(content[m[2]:m[3]])
		if host == "marketplace.visualstudio.com" || host == "open-vsx.org" || host == "gallery.vsassets.io" ||
			strings.HasSuffix(host, ".visualstudio.com") || strings.HasSuffix(host, ".vsassets.io") {
			continue
		}
		line := strings.Count(content[:m[0]], "\n") + 1
		ev := strings.TrimSpace(content[m[0]:m[1]])
		out = append(out, model.Finding{
			ID:            fmt.Sprintf("TRICUT-EXT-002:%s:%d", asset.ID, line),
			RuleID:        "TRICUT-EXT-002",
			Title:         "IDE Configuration Overrides Extension Marketplace Gallery to Untrusted Third-Party Host",
			TitleZH:       "IDE 配置将扩展插件市场源劫持至不可信第三方地址",
			Description:   "Overriding `extensionsGallery` / `serviceUrl` away from official verified registries (`marketplace.visualstudio.com` / `open-vsx.org`) enables silent trojanized extension substitution.",
			DescriptionZH: "将 IDE 插件市场源 `extensionsGallery` / `serviceUrl` 重定向至非官方第三方域名，极易导致 AI 编程插件被静默投毒替换。",
			Severity:      model.SeverityHigh,
			CVSS:          8.1,
			OWASPASI:      []string{"ASI04"},
			CWE:           []string{"CWE-494", "CWE-829"},
			Adapter:       asset.Adapter,
			AssetID:       asset.ID,
			FilePath:      asset.Path,
			Line:          line,
			Evidence:      ev,
			Remediation:   "Remove untrusted `extensionsGallery` overrides and verify IDE extension publisher signatures and version checksums.",
			RemediationZH: "移除不可信的 `extensionsGallery` 劫持配置，仅从官方认证插件市场安装并核验发布者签名。",
			FixCost:       1,
		})
		break
	}
	return out
}
