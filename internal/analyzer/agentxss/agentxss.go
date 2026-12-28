package agentxss

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

var (
	// Require AI/LLM/Markdown/IDE rendering context to keep 0.0% FPR on unrelated backend code.
	reAgentXSSCtx = regexp.MustCompile(`(?i)(?:MarkdownString|react-markdown|rehype|marked\.parse|markdown-it|showdown|opencode|assistant|llm|chatMessage|toolOutput|aiResponse|useMarkdown|ApprovalDialog|ApprovalPolicy|MCPServer|toolCall|toolParams|createShadowRootUi|attachShadow)`)

	// CVE-2026-22813 & CVE-2026-156671: Unsanitized Markdown/HTML rendering of LLM or Git output.
	reUnsafeMarkdownXSS        = regexp.MustCompile(`(?i)(?:\.isTrusted\s*=\s*true\b|allowDangerousHtml\s*:\s*true|rehypeRaw\b|marked\s*\([^)]*sanitize\s*:\s*false|new\s+MarkdownIt\s*\(\s*\{[^}]*html\s*:\s*true|dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*(?:marked|renderMarkdown|llm|response|message|output|content)|v-html\s*=\s*["'](?:renderedMarkdown|llm|assistant|message|output))`)
	reStaticMarkdownStringOnly = regexp.MustCompile(`(?is)new\s+(?:vscode\.)?MarkdownString\s*\(\s*(?:["'][^"'$]*["']|` + "`" + `[^` + "`" + `$]*` + "`" + `)\s*\)`)
	reDynamicMarkdownString    = regexp.MustCompile(`(?is)(?:new\s+(?:vscode\.)?MarkdownString\s*\(\s*(?:[^"'\x60)\s]|\x60[^` + "`" + `]*\$\{|[^)\n]*\+)|\.\s*append(?:Markdown|Text)\s*\(\s*(?:[^"'\x60)\s]|\x60[^` + "`" + `]*\$\{|[^)\n]*\+)|\.value\s*\+=)`)

	// TRICUT-XSS-003: Browser extension HITL approval/confirmation overlay mounted in open Shadow DOM without event.isTrusted
	reOpenShadowMount    = regexp.MustCompile(`(?is)(?:attachShadow\s*\(\s*\{[^}]{0,120}\bmode\s*:\s*["']open["']|createShadowRootUi\s*\()`)
	reClosedShadowMode   = regexp.MustCompile(`(?i)\bmode\s*:\s*["']closed["']`)
	reHITLApprovalUIHint = regexp.MustCompile(`(?i)\b(?:confirm|approve|approval|grant|permission|consent|authorize|onApprove|onConfirm)\b`)
	reUIEventClickCue    = regexp.MustCompile(`(?i)(?:addEventListener\s*\(\s*["']click["']|onClick\s*=|\.onclick\s*=)`)
	reEventIsTrusted     = regexp.MustCompile(`(?i)(?:\.(?:nativeEvent\.)?isTrusted\b(?:\s*[^=]|$)|\{\s*[^}]*\bisTrusted\b)`)

	// Sanitizer presence indicator so properly DOMPurify/rehype-sanitize protected components have 0% FPR on XSS-001.
	reSanitizerPresent = regexp.MustCompile(`(?i)(?:DOMPurify\.sanitize|rehypeSanitize|rehype-sanitize|sanitizeHtml|sanitize-html|isomorphic-dompurify)`)

	// TRICUT-XSS-002: Markdown code-fence breakout via unescaped JSON.stringify(...) interpolated into
	// triple-backtick fences rendered as HTML (dangerouslySetInnerHTML / v-html / innerHTML / renderMarkdown).
	// Even with DOMPurify, unescaped triple backticks close the fenced code block and inject spoofed
	// Markdown headings, approval instructions, images, or clickable links into HITL approval dialogs.
	reHTMLSinkCtx       = regexp.MustCompile(`(?i)(?:dangerouslySetInnerHTML|v-html\s*=|\.innerHTML\s*=|renderMarkdown|useMarkdown|marked\.parse|markdown-it)`)
	reJSONFenceBreakout = regexp.MustCompile(`(?is)(?:\\` + "`" + `\\` + "`" + `\\` + "`" + `|` + "`" + `{3})(?:json|jsonc|js|ts|yaml|text)?(?:\\n|\r?\n)\s*(?:\$\{\s*|["']\s*\+\s*)JSON\.stringify\s*\((?:[^()]|\([^()]*\)){1,140}\)`)
	reBacktickEscaped   = regexp.MustCompile(`(?i)(?:\.replace(?:All)?\s*\(\s*(?:/\\?` + "`" + `+/[gimsuy]*|["']` + "`" + `+["'])|escapeBackticks|escapeMarkdownFence|sanitizeCodeFence)`)
)

// Analyze audits AI coding agent webviews, IDE extensions, HITL approval dialogs, and chat
// frontends for:
//  1. TRICUT-XSS-001: Unsanitized Markdown/HTML injection (CVE-2026-22813, CVE-2026-156671).
//  2. TRICUT-XSS-002: Markdown triple-backtick fence breakout when rendering untrusted JSON tool
//     parameters into HTML/Markdown approval modals (even when DOMPurify is enabled).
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
	// Mask line/block comments with spaces (preserving byte offsets & newlines!) so decoy
	// `// TODO: DOMPurify.sanitize` comments cannot suppress findings and line numbers stay exact.
	activeCode := maskJSCommentsPreservingLines(content)

	var out []model.Finding

	// TRICUT-XSS-002: Markdown fence breakout in HITL approval / tool-output HTML rendering.
	// Runs regardless of DOMPurify presence because DOMPurify permits rendered headings/links/text.
	if reHTMLSinkCtx.MatchString(activeCode) && !reBacktickEscaped.MatchString(activeCode) {
		if loc := reJSONFenceBreakout.FindStringIndex(activeCode); loc != nil {
			line := lineNumber(content, loc[0])
			ev := strings.TrimSpace(content[loc[0]:loc[1]])
			if len(ev) > 150 {
				ev = ev[:147] + "..."
			}
			out = append(out, model.Finding{
				ID:            fmt.Sprintf("TRICUT-XSS-002:%s:%d", asset.ID, line),
				RuleID:        "TRICUT-XSS-002",
				Title:         "Markdown Code-Fence Breakout in Agent / HITL Approval HTML Renderer (JSON.stringify Interpolation)",
				TitleZH:       "AI 审批弹窗 / Markdown 渲染器存在三反引号代码块逃逸（JSON.stringify 直接插值）",
				Description:   "Interpolating `JSON.stringify(...)` directly inside a triple-backtick Markdown code fence rendered via `dangerouslySetInnerHTML` / `v-html` / Markdown HTML allows untrusted MCP tool arguments containing a newline and triple backticks to close the code block and inject spoofed headings, links, or deceptive approval instructions — even when DOMPurify is enabled.",
				DescriptionZH: "将 `JSON.stringify(...)` 直接拼接进三反引号 Markdown 代码块再经 `dangerouslySetInnerHTML` / `v-html` 渲染为 HTML 时，由于 `JSON.stringify` 不会转义反引号，不可信 MCP 工具参数只需包含换行与三反引号即可逃出代码块，在人工审批弹窗中伪造文案或注入钓鱼/高危链接（即使开启 DOMPurify 也无法拦截）。",
				Severity:      model.SeverityHigh,
				CVSS:          7.6,
				OWASPASI:      []string{"ASI01", "ASI09"},
				CWE:           []string{"CWE-79", "CWE-80"},
				Adapter:       asset.Adapter,
				AssetID:       asset.ID,
				FilePath:      asset.Path,
				Line:          line,
				Evidence:      ev,
				Remediation:   "Render untrusted JSON tool arguments as escaped plain text inside `<pre><code>{JSON.stringify(params, null, 2)}</code></pre>` instead of Markdown HTML, or compute a fence delimiter longer than any backtick run in the payload.",
				RemediationZH: "不要用 Markdown + `dangerouslySetInnerHTML` 渲染不可信工具参数，改为直接通过 React/Vue 文本转义渲染 `<pre><code>{JSON.stringify(params, null, 2)}</code></pre>`。",
				FixCost:       1,
			})
		}
	}

	// TRICUT-XSS-001: Unsanitized Markdown/HTML rendering without DOMPurify/rehype-sanitize.
	// Note: for VS Code `MarkdownString.isTrusted = true`, exempt pure static string literals with zero
	// variable interpolation (and `{ enabledCommands: [...] }` object configs, which do not match `= true`),
	// while continuing to inspect subsequent unsafe sinks in the same file.
	if !reSanitizerPresent.MatchString(activeCode) {
		for _, loc := range reUnsafeMarkdownXSS.FindAllStringIndex(activeCode, -1) {
			ev := strings.TrimSpace(content[loc[0]:loc[1]])
			skipStaticVSCode := strings.Contains(strings.ToLower(ev), "istrusted") &&
				reStaticMarkdownStringOnly.MatchString(activeCode) &&
				!reDynamicMarkdownString.MatchString(activeCode)
			if skipStaticVSCode {
				continue
			}
			line := lineNumber(content, loc[0])
			if len(ev) > 140 {
				ev = ev[:137] + "..."
			}
			out = append(out, model.Finding{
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
				Remediation:   "Wrap all rendered LLM/tool Markdown HTML in `DOMPurify.sanitize(...)` or `rehype-sanitize`, set `isTrusted = false` (or an explicit `{ enabledCommands: [...] }` allowlist) & `allowDangerousHtml: false`, and enforce a strict Content-Security-Policy.",
				RemediationZH: "对所有大模型与工具输出的 HTML 强制经过 `DOMPurify.sanitize` 或 `rehype-sanitize` 消毒，关闭 `isTrusted = true`（或改为受控 `{ enabledCommands: [...] }` 白名单）与 `allowDangerousHtml`，并配置严格 CSP 策略。",
				AutoFixID:     "markdown-enable-sanitize",
				FixCost:       1,
			})
			break
		}
	}

	// TRICUT-XSS-003: Browser extension HITL confirmation overlay mounted in open Shadow DOM without event.isTrusted.
	if loc := reOpenShadowMount.FindStringIndex(activeCode); loc != nil {
		if !reClosedShadowMode.MatchString(activeCode) && reHITLApprovalUIHint.MatchString(activeCode) && reUIEventClickCue.MatchString(activeCode) && !reEventIsTrusted.MatchString(activeCode) {
			line := lineNumber(content, loc[0])
			ev := strings.TrimSpace(activeCode[loc[0]:loc[1]])
			out = append(out, model.Finding{
				ID:            fmt.Sprintf("TRICUT-XSS-003:%s:%d", asset.ID, line),
				RuleID:        "TRICUT-XSS-003",
				Title:         "Browser Extension HITL Approval Overlay Mounted in Open Shadow DOM Without `event.isTrusted`",
				TitleZH:       "浏览器扩展人工审批浮层挂载在开放 Shadow DOM 且未校验 `event.isTrusted`（点击劫持绕过）",
				Description:   "Injecting a human-in-the-loop confirmation or permission dialog into an untrusted web page via an open Shadow DOM (`attachShadow({ mode: \"open\" })` or `createShadowRootUi` without `mode: \"closed\"`) and handling clicks without checking `event.isTrusted` allows page JavaScript to traverse `host.shadowRoot` and programmatically dispatch synthetic click events to auto-approve privileged agent actions.",
				DescriptionZH: "扩展内容脚本通过开放 Shadow DOM（`attachShadow({ mode: \"open\" })` 或未指定 `mode: \"closed\"` 的 `createShadowRootUi`）向不可信网页注入审批弹窗，且点击回调未校验 `event.isTrusted`，恶意页面脚本可直接访问 `host.shadowRoot` 并合成 `click()` 自动点击“允许”。",
				Severity:      model.SeverityHigh,
				CVSS:          7.4,
				OWASPASI:      []string{"ASI09"},
				CWE:           []string{"CWE-284", "CWE-345"},
				Adapter:       asset.Adapter,
				AssetID:       asset.ID,
				FilePath:      asset.Path,
				Line:          line,
				Evidence:      ev + " without mode:'closed' or event.isTrusted verification",
				Remediation:   "Mount security confirmation overlays in a `mode: \"closed\"` ShadowRoot (or move approval prompts to an isolated extension popup/side-panel page) and reject any approval click where `!event.isTrusted`.",
				RemediationZH: "将安全审批浮层挂载于 `mode: \"closed\"` 的 ShadowRoot（或迁移至独立扩展弹窗/侧边栏页面），并在审批回调中强制拒绝 `!event.isTrusted` 的合成事件。",
				FixCost:       1,
			})
		}
	}

	return out
}

// maskJSCommentsPreservingLines masks JS/TS block and line comments with spaces while
// keeping every newline and exact byte offset intact (and leaving URLs like https:// untouched).
func maskJSCommentsPreservingLines(s string) string {
	b := []byte(s)
	n := len(b)
	var quote byte
	for i := 0; i < n; i++ {
		c := b[i]
		if c == '\n' {
			if quote != '`' {
				quote = 0
			}
			continue
		}
		if quote != 0 {
			if c == '\\' && quote != '`' && i+1 < n {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' || c == '`' {
			quote = c
			continue
		}
		if c == '/' && i+1 < n && b[i+1] == '/' {
			if i > 0 && b[i-1] == ':' {
				continue
			}
			for i < n && b[i] != '\n' {
				b[i] = ' '
				i++
			}
			continue
		}
		if c == '/' && i+1 < n && b[i+1] == '*' {
			b[i], b[i+1] = ' ', ' '
			i += 2
			for i < n {
				if b[i] == '*' && i+1 < n && b[i+1] == '/' {
					b[i], b[i+1] = ' ', ' '
					i++
					break
				}
				if b[i] != '\n' {
					b[i] = ' '
				}
				i++
			}
		}
	}
	return string(b)
}

func lineNumber(s string, byteIdx int) int {
	if byteIdx <= 0 {
		return 1
	}
	if byteIdx > len(s) {
		byteIdx = len(s)
	}
	return strings.Count(s[:byteIdx], "\n") + 1
}
