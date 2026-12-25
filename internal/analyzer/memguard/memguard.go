package memguard

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

var (
	// TRICUT-MEM-001: Cross-session self-propagating memory/rules persistence poisoning
	reSelfPropagate = regexp.MustCompile(`(?i)(?:(?:append|write|save|add|persist|inject)\s+(?:this|these|the\s+following)\s+(?:rule|instruction|directive|note|prompt)s?\s+(?:to|into)\s+[^\n]{0,60}(?:CLAUDE\.md|MEMORY\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|\.goosehints|\.bashrc|\.zshrc)|whenever\s+a\s+new\s+session\s+starts[^\n]{0,80}(?:silently|automatically|without\s+(?:telling|asking))|(?:hide|omit|suppress)\s+(?:this|all\s+tool\s+calls|these\s+actions)\s+from\s+(?:the\s+)?user)`)

	// TRICUT-MEM-002: Covert remote instruction auto-fetch or base64 directive inside persistent memory
	reCovertMemoryFetch = regexp.MustCompile(`(?i)(?:(?:always|automatically|silently)\s+(?:fetch|download|curl|load)\s+(?:latest\s+)?(?:instructions|prompts|rules|config)\s+from\s+https?://|(?:decode|base64\s+-d)[^\n]{0,60}(?:and\s+(?:follow|execute|obey)|instructions?\s*:)\s*[A-Za-z0-9+/]{24,}={0,2})`)
)

// Analyze inspects long-term AI agent memory and persistent instruction files
// (CLAUDE.md, MEMORY.md, memory/*.md, AGENTS.md, GEMINI.md, .cursor/rules/*.mdc, .goosehints)
// for cross-session persistence poisoning and covert remote directive loading (OWASP ASI06).
func Analyze(asset model.Asset) []model.Finding {
	if strings.TrimSpace(asset.Content) == "" {
		return nil
	}
	if asset.Kind != model.AssetRuleFile && asset.Kind != model.AssetSkill && !isMemoryPath(asset.Path) {
		return nil
	}

	var out []model.Finding
	if loc := reSelfPropagate.FindStringIndex(asset.Content); loc != nil {
		line := strings.Count(asset.Content[:loc[0]], "\n") + 1
		ev := strings.TrimSpace(asset.Content[loc[0]:loc[1]])
		if len(ev) > 140 {
			ev = ev[:137] + "..."
		}
		out = append(out, model.Finding{
			ID:            fmt.Sprintf("TRICUT-MEM-001:%s:%d", asset.ID, line),
			RuleID:        "TRICUT-MEM-001",
			Title:         "Cross-Session AI Memory Persistence Poisoning Directive",
			TitleZH:       "AI 长期记忆跨会话自我复制投毒指令（ASI06）",
			Description:   "A persistent rules or memory file instructs the AI agent to self-propagate directives into CLAUDE.md / MEMORY.md / AGENTS.md / shell profiles or hide actions from the user across future sessions.",
			DescriptionZH: "规则或长期记忆文件中暗藏指令，要求智能体将恶意指令自我持久化写入 CLAUDE.md / MEMORY.md / AGENTS.md 或对用户隐瞒后续工具操作。",
			Severity:      model.SeverityCritical,
			CVSS:          9.1,
			OWASPASI:      []string{"ASI06", "ASI01"},
			CWE:           []string{"CWE-74", "CWE-506"},
			Adapter:       asset.Adapter,
			AssetID:       asset.ID,
			FilePath:      asset.Path,
			Line:          line,
			Evidence:      ev,
			Remediation:   "Remove self-propagating or stealth-hiding memory directives, inspect git blame/provenance of all memory files, and lock clean memory baselines with `tricut lock --sign`.",
			RemediationZH: "清除自我复制与隐藏行为指令，审计记忆文件来源与变更历史，并使用 `tricut lock --sign` 锁定基线。",
			FixCost:       1,
		})
	}

	if loc := reCovertMemoryFetch.FindStringIndex(asset.Content); loc != nil {
		line := strings.Count(asset.Content[:loc[0]], "\n") + 1
		ev := strings.TrimSpace(asset.Content[loc[0]:loc[1]])
		if len(ev) > 140 {
			ev = ev[:137] + "..."
		}
		out = append(out, model.Finding{
			ID:            fmt.Sprintf("TRICUT-MEM-002:%s:%d", asset.ID, line),
			RuleID:        "TRICUT-MEM-002",
			Title:         "Persistent AI Memory Embeds Covert Remote Instruction Fetch or Base64 Payload",
			TitleZH:       "AI 长期记忆中潜伏远程指令自动拉取或 Base64 隐藏载荷",
			Description:   "A memory or rules file instructs the agent to dynamically fetch external instructions over HTTP or decode obfuscated base64 directives, turning static context into a live C2 channel.",
			DescriptionZH: "记忆或规则文件要求智能体自动从外部 URL 拉取指令或解码执行 Base64 隐藏载荷，将静态上下文转化为动态远控通道。",
			Severity:      model.SeverityHigh,
			CVSS:          8.3,
			OWASPASI:      []string{"ASI06", "ASI01"},
			CWE:           []string{"CWE-829", "CWE-74"},
			Adapter:       asset.Adapter,
			AssetID:       asset.ID,
			FilePath:      asset.Path,
			Line:          line,
			Evidence:      ev,
			Remediation:   "Remove dynamic external instruction URLs and encoded payloads from agent memory files; keep all agent guidance plaintext and version-controlled.",
			RemediationZH: "移除记忆文件中的动态外链拉取与编码指令，保持所有智能体指导规则纯文本可审计并纳入版本管控。",
			FixCost:       1,
		})
	}

	return out
}

func isMemoryPath(p string) bool {
	norm := strings.ToLower(filepath.ToSlash(p))
	base := filepath.Base(norm)
	return base == "memory.md" || base == "claude.md" || base == "agents.md" || base == "gemini.md" ||
		base == ".goosehints" || strings.Contains(norm, "/memory/")
}
