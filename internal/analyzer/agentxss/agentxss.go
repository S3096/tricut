package agentxss

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
	"github.com/S3096/tricut/internal/sourcemask"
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
	reSanitizingFnDecl = regexp.MustCompile(`(?m)(?:export\s+)?(?:function\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\(|(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*(?:async\s+)?(?:\([^)\n]*\)|[a-zA-Z_$][a-zA-Z0-9_$]*)\s*=>)`)
	reDangerouslyFnRef = regexp.MustCompile(`(?i)dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\(`)

	// TRICUT-XSS-002: Markdown code-fence breakout via unescaped JSON.stringify(...) interpolated into
	// triple-backtick fences rendered as HTML (dangerouslySetInnerHTML / v-html / innerHTML / renderMarkdown).
	// Even with DOMPurify, unescaped triple backticks close the fenced code block and inject spoofed
	// Markdown headings, approval instructions, images, or clickable links into HITL approval dialogs.
	reHTMLSinkCtx       = regexp.MustCompile(`(?i)(?:dangerouslySetInnerHTML|v-html\s*=|\.innerHTML\s*=|renderMarkdown|useMarkdown|marked\.parse|markdown-it)`)
	reJSONFenceBreakout = regexp.MustCompile(`(?is)(?:\\` + "`" + `\\` + "`" + `\\` + "`" + `|` + "`" + `{3})(?:json|jsonc|js|ts|yaml|text)?(?:\\n|\r?\n)\s*(?:\$\{\s*|["']\s*\+\s*)JSON\.stringify\s*\((?:[^()]|\([^()]*\)){1,140}\)`)
	reBacktickEscaped   = regexp.MustCompile(`(?i)(?:\.replace(?:All)?\s*\(\s*(?:/\\?` + "`" + `+/[gimsuy]*|["']` + "`" + `+["'])|escapeBackticks|escapeMarkdownFence|sanitizeCodeFence)`)
)

// AnalyzeAssets runs Agent XSS & HITL approval checks across a repository so 1-hop local
// sanitizer wrappers (e.g. `renderMarkdown` calling `DOMPurify.sanitize` in a sibling module)
// cleanly suppress false positives on `dangerouslySetInnerHTML={{ __html: renderMarkdown(...) }}`.
func AnalyzeAssets(assets []model.Asset) []model.Finding {
	sanitizingByRepo := map[string]map[string]bool{}
	for _, a := range assets {
		if strings.TrimSpace(a.Content) == "" {
			continue
		}
		ext := strings.ToLower(filepath.Ext(a.Path))
		switch ext {
		case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs":
		default:
			continue
		}
		active := sourcemask.MaskComments(a.Content, ext)
		if !reSanitizerPresent.MatchString(active) {
			continue
		}
		repoKey := xssRepoScopeKey(a)
		for _, m := range reSanitizingFnDecl.FindAllStringSubmatchIndex(active, -1) {
			fnName := ""
			if m[2] >= 0 && m[3] > m[2] {
				fnName = active[m[2]:m[3]]
			} else if len(m) >= 6 && m[4] >= 0 && m[5] > m[4] {
				fnName = active[m[4]:m[5]]
			}
			if fnName == "" {
				continue
			}
			body := extractJSFuncBody(active, m[1], ext)
			if body != "" && reSanitizerPresent.MatchString(body) {
				if sanitizingByRepo[repoKey] == nil {
					sanitizingByRepo[repoKey] = map[string]bool{}
				}
				sanitizingByRepo[repoKey][strings.ToLower(fnName)] = true
			}
		}
	}
	var out []model.Finding
	for _, a := range assets {
		sf := sanitizingByRepo[xssRepoScopeKey(a)]
		out = append(out, analyzeAssetWithSanitizers(a, sf)...)
		out = append(out, checkWebviewDiagramAndLiveDOMXSS(a, sf)...)
	}
	return out
}

func extractJSFuncBody(active string, declEnd int, ext string) string {
	n := len(active)
	if declEnd < 0 || declEnd >= n {
		return ""
	}
	// If declEnd stopped after `function foo(`, scan past the parameter list `(...)` + optional return type to `{`.
	pos := declEnd
	if declEnd > 0 && active[declEnd-1] == '(' {
		pDepth := 1
		limit := minInt(n, declEnd+400)
		for pos < limit && pDepth > 0 {
			switch active[pos] {
			case '(':
				pDepth++
			case ')':
				pDepth--
			}
			pos++
		}
	}
	// Skip optional TypeScript return type annotation up to `{` or expression end.
	scanLimit := minInt(n, pos+160)
	braceIdx := -1
	for i := pos; i < scanLimit; i++ {
		if active[i] == '{' {
			braceIdx = i
			break
		}
		if active[i] == ';' || active[i] == '\n' {
			break
		}
	}
	if braceIdx >= 0 {
		endIdx := sourcemask.FindMatchingBrace(active, braceIdx, 4096, ext)
		if endIdx > braceIdx {
			return active[braceIdx:endIdx]
		}
		return active[braceIdx:minInt(n, braceIdx+512)]
	}
	// Concise arrow expression `const renderMarkdown = (s) => DOMPurify.sanitize(marked(s));`
	exprEnd := minInt(n, pos+260)
	for i := pos; i < exprEnd; i++ {
		if active[i] == ';' || active[i] == '\n' {
			exprEnd = i
			break
		}
	}
	return active[pos:exprEnd]
}

func xssRepoScopeKey(a model.Asset) string {
	if a.Metadata != nil {
		if root, ok := a.Metadata["repo_root"].(string); ok && strings.TrimSpace(root) != "" {
			return filepath.Clean(root)
		}
	}
	p := filepath.ToSlash(strings.ReplaceAll(strings.TrimSpace(a.Path), `\`, "/"))
	isWinDrive := len(p) >= 3 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' && p[2] == '/'
	if !strings.HasPrefix(p, "/") && !isWinDrive {
		return "virtual-repo"
	}
	parts := strings.Split(p, "/")
	for i := len(parts) - 1; i >= 1; i-- {
		seg := strings.ToLower(parts[i])
		if seg == "src" || seg == "web" || seg == "app" || seg == "packages" || seg == "frontend" || seg == "ui" || seg == "client" {
			prefix := strings.Join(parts[:i], "/")
			if prefix != "" && !(isWinDrive && i == 1) {
				return prefix
			}
		}
	}
	return filepath.Dir(filepath.Clean(a.Path))
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// Analyze audits AI coding agent webviews, IDE extensions, HITL approval dialogs, and chat
// frontends for:
//  1. TRICUT-XSS-001: Unsanitized Markdown/HTML injection (CVE-2026-22813, CVE-2026-156671).
//  2. TRICUT-XSS-002: Markdown triple-backtick fence breakout when rendering untrusted JSON tool
//     parameters into HTML/Markdown approval modals (even when DOMPurify is enabled).
func Analyze(asset model.Asset) []model.Finding {
	return AnalyzeAssets([]model.Asset{asset})
}

func analyzeAssetWithSanitizers(asset model.Asset, sanitizingFns map[string]bool) []model.Finding {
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
	ext := strings.ToLower(filepath.Ext(asset.Path))
	if ext == "" {
		ext = ".js"
	}
	activeCode := sourcemask.MaskComments(content, ext)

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
			// 1-hop wrapper check: exempt `dangerouslySetInnerHTML={{ __html: renderMarkdown(...) }}`
			// when `renderMarkdown` is defined in the same repo and unconditionally applies DOMPurify/sanitizeHtml.
			callProbe := activeCode[loc[0]:minInt(len(activeCode), loc[1]+24)]
			if mFn := reDangerouslyFnRef.FindStringSubmatch(callProbe); len(mFn) >= 2 && sanitizingFns[strings.ToLower(mFn[1])] {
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

func lineNumber(s string, byteIdx int) int {
	if byteIdx <= 0 {
		return 1
	}
	if byteIdx > len(s) {
		byteIdx = len(s)
	}
	return strings.Count(s[:byteIdx], "\n") + 1
}
