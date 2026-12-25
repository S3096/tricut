package agentxss

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

var (
	// Require AI/LLM/Markdown/IDE rendering context to keep 0.0% FPR on unrelated backend code.
	reAgentXSSCtx = regexp.MustCompile(`(?i)(?:MarkdownString|react-markdown|rehype|marked\.parse|markdown-it|showdown|opencode|assistant|llm|chatMessage|toolOutput|aiResponse)`)

	// CVE-2026-22813 & CVE-2026-156671: Unsanitized Markdown/HTML rendering of LLM or Git output.
	reUnsafeMarkdownXSS = regexp.MustCompile(`(?i)(?:\.isTrusted\s*=\s*true\b|allowDangerousHtml\s*:\s*true|rehypeRaw\b|marked\s*\([^)]*sanitize\s*:\s*false|new\s+MarkdownIt\s*\(\s*\{[^}]*html\s*:\s*true|dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*(?:marked|renderMarkdown|llm|response|message|output|content)|v-html\s*=\s*["'](?:renderedMarkdown|llm|assistant|message|output))`)

	// Sanitizer presence indicator so properly DOMPurify/rehype-sanitize protected components have 0% FPR.
	reSanitizerPresent = regexp.MustCompile(`(?i)(?:DOMPurify\.sanitize|rehypeSanitize|rehype-sanitize|sanitizeHtml|sanitize-html|isomorphic-dompurify)`)
)

// Analyze audits AI coding agent webviews, IDE extensions, and chat frontends for
// unsanitized Markdown/HTML injection vulnerabilities (CVE-2026-22813 OpenCode XSS,
// CVE-2026-156671 trusted Markdown hover RCE).
func Analyze(asset model.Asset) []model.Finding {
	content := asset.Content
	if strings.TrimSpace(content) == "" || !reAgentXSSCtx.MatchString(content) {
		return nil
	}
	switch asset.Kind {
	case model.AssetWorkflow, model.AssetSkill, model.AssetConfig, model.AssetMCPServer:
	default:
		return nil
	}
	// Strip line/block comments before checking sanitizer presence so decoy `// TODO: DOMPurify.sanitize` comments cannot bypass!
	activeCode := stripJSComments(content)
	if reSanitizerPresent.MatchString(activeCode) {
		return nil
	}
	loc := reUnsafeMarkdownXSS.FindStringIndex(activeCode)
	if loc == nil {
		return nil
	}
	line := strings.Count(content[:loc[0]], "\n") + 1
	ev := strings.TrimSpace(content[loc[0]:loc[1]])
	if len(ev) > 140 {
		ev = ev[:137] + "..."
	}
	return []model.Finding{{
		ID:            fmt.Sprintf("TRICUT-XSS-001:%s:%d", asset.ID, line),
		RuleID:        "TRICUT-XSS-001",
		Title:         "Unsanitized LLM / Agent Markdown Renderer Enables XSS or Trusted Hover RCE (CVE-2026-22813)",
		TitleZH:       "AI 智能体 Markdown 渲染器未做 XSS 消毒或开启 isTrusted 信任模式（CVE-2026-22813）",
		Description:   "Rendering LLM outputs, MCP tool results, or repository metadata with raw HTML (`rehypeRaw`, `allowDangerousHtml: true`, `html: true`, `dangerouslySetInnerHTML`) or `MarkdownString.isTrusted = true` without DOMPurify/rehype-sanitize lets prompt-injected responses execute arbitrary JavaScript or IDE commands on localhost.",
		DescriptionZH: "在渲染 LLM 回复、MCP 工具输出或仓库元数据时直接启用原始 HTML（`rehypeRaw`、`allowDangerousHtml: true`、`dangerouslySetInnerHTML`）或 `isTrusted = true` 且缺少 DOMPurify 清洗，攻击者可通过间接提示词注入直接劫持本地 Webview 或执行 IDE 命令。",
		Severity:      model.SeverityCritical,
		CVSS:          8.9,
		CVE:           []string{"CVE-2026-22813"},
		OWASPASI:      []string{"ASI01", "ASI05"},
		CWE:           []string{"CWE-79", "CWE-94"},
		Adapter:       asset.Adapter,
		AssetID:       asset.ID,
		FilePath:      asset.Path,
		Line:          line,
		Evidence:      ev,
		Remediation:   "Wrap all rendered LLM/tool Markdown HTML in `DOMPurify.sanitize(...)` or `rehype-sanitize`, set `isTrusted = false` & `allowDangerousHtml: false`, and enforce a strict Content-Security-Policy.",
		RemediationZH: "对所有大模型与工具输出的 HTML 强制经过 `DOMPurify.sanitize` 或 `rehype-sanitize` 消毒，关闭 `isTrusted` 与 `allowDangerousHtml`，并配置严格 CSP 策略。",
		AutoFixID:     "markdown-enable-sanitize",
		FixCost:       1,
	}}
}

var reJSBlockComment = regexp.MustCompile(`/\*[\s\S]*?\*/`)

func stripJSComments(s string) string {
	s = reJSBlockComment.ReplaceAllString(s, "")
	lines := strings.Split(s, "\n")
	for i, ln := range lines {
		if strings.HasPrefix(strings.TrimSpace(ln), "//") {
			lines[i] = ""
		}
	}
	return strings.Join(lines, "\n")
}
