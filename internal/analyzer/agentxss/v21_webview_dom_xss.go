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
	// --- TRICUT-XSS-004A: Diagram Renderer `securityLevel: 'loose'` ---
	reDiagramLooseSecurity = regexp.MustCompile(`(?i)\bsecurityLevel\s*:\s*["']loose["']`)
	reDiagramOrSVGSink     = regexp.MustCompile(`(?i)(?:mermaid|\.innerHTML\s*=|dangerouslySetInnerHTML|v-html|svg|diagram|webview)`)
	reSVGSanitizerPresent  = regexp.MustCompile(`(?i)(?:DOMPurify\.sanitize|sanitizeSvg|sanitizeHtml|sanitize-html|isomorphic-dompurify)`)

	// --- TRICUT-XSS-004B: IDE Webview `enableCommandUris: true` Without CSP ---
	reEnableCommandUrisTrue = regexp.MustCompile(`(?i)\benableCommandUris\s*:\s*true\b`)
	reWebviewContextCue     = regexp.MustCompile(`(?i)(?:createWebviewPanel|webview\.options|webview\.html|WebviewView|vscode|registerWebviewViewProvider)`)
	reCSPMetaPresent        = regexp.MustCompile(`(?i)(?:Content-Security-Policy|default-src\s+['"]none['"]|script-src\s+)`)

	// --- TRICUT-XSS-004C: Live-Document `document.createElement('div')` + `.innerHTML = <dynamic>` ---
	reCreateElementAssign = regexp.MustCompile(`\b(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*document\.createElement\s*\(\s*["'](?:div|span|p|section|article|main|body|td|li|pre)["']\s*\)`)
	reDOMParserSafe       = regexp.MustCompile(`\bnew\s+DOMParser\s*\(\s*\)\s*\.parseFromString\s*\(`)
	reSafeHTMLEscapeCall  = regexp.MustCompile(`(?i)^(?:DOMPurify\.sanitize|sanitizeHtml|sanitizeSvg|escapeHtml|he\.encode|encodeHTML)\s*\(`)
	reStaticStringRHS     = regexp.MustCompile(`^(?:["'][^"']*["']|\x60[^` + "`" + `$]*\x60)\s*;?$`)

	// --- TRICUT-XSS-004D: Unsanitized `marked` HTML Document Export ---
	reMarkedHTMLCall       = regexp.MustCompile(`\b(?:marked\.parse|marked)\s*\(`)
	reHTMLExportDocCue     = regexp.MustCompile(`(?i)(?:<!DOCTYPE\s+html>|type\s*:\s*["']text/html["']|\b(?:exportHtml|exportToHtml|buildHtmlDocument|generateHtmlReport|renderHtmlDocument)\b|writeFile(?:Sync)?\s*\([^)\n]*\.html)`)
	reMarkedRendererSanit  = regexp.MustCompile(`(?i)(?:DOMPurify\.sanitize|sanitizeHtml|sanitize-html|isomorphic-dompurify|renderer\.html\s*=|renderer\.link\s*=|javascript:)`)
)

// checkWebviewDiagramAndLiveDOMXSS detects TRICUT-XSS-004 across JS/TS files:
//   - 4A: Diagram renderers initialized with `securityLevel: 'loose'` without DOMPurify/SVG sanitization.
//   - 4B: IDE Webviews enabling `enableCommandUris: true` without a Content-Security-Policy meta tag.
//   - 4C: Live-document `document.createElement('div'); div.innerHTML = dynamic` parsing untrusted HTML
//     in the active DOM (executing inline event handlers immediately) instead of `DOMParser` or `DOMPurify`.
//   - 4D: `marked` HTML document exports omitting HTML/link/image sanitization.
func checkWebviewDiagramAndLiveDOMXSS(asset model.Asset, sanitizingFns map[string]bool) []model.Finding {
	content := asset.Content
	if strings.TrimSpace(content) == "" {
		return nil
	}
	switch asset.Kind {
	case model.AssetWorkflow, model.AssetSkill, model.AssetConfig, model.AssetMCPServer:
	default:
		return nil
	}
	ext := strings.ToLower(filepath.Ext(asset.Path))
	switch ext {
	case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs":
	default:
		return nil
	}

	active := sourcemask.MaskComments(content, ext)
	var out []model.Finding

	// 4A: Diagram renderer `securityLevel: 'loose'` without sanitizer.
	if loc := reDiagramLooseSecurity.FindStringIndex(active); loc != nil {
		if reDiagramOrSVGSink.MatchString(active) && !reSVGSanitizerPresent.MatchString(active) {
			line := lineNumber(content, loc[0])
			out = append(out, model.Finding{
				ID:            fmt.Sprintf("TRICUT-XSS-004:%s:%d", asset.ID, line),
				RuleID:        "TRICUT-XSS-004",
				Title:         "Diagram Renderer Configures `securityLevel: 'loose'` Without HTML/SVG Sanitization (XSS / Webview RCE)",
				TitleZH:       "图表渲染器启用 `securityLevel: 'loose'` 且未消毒 SVG/HTML（Webview XSS/RCE）",
				Description:   "Initializing a diagram renderer (e.g., Mermaid) with `securityLevel: 'loose'` permits inline HTML tags, event handlers (`<img onerror=...>`), and `javascript:` click callbacks inside rendered SVGs. Without `DOMPurify.sanitize` and a strict CSP, prompt-injected diagrams achieve XSS or IDE/Electron Webview RCE.",
				DescriptionZH: "将图表渲染器（如 Mermaid）配置为 `securityLevel: 'loose'` 会允许渲染产物中包含原始 HTML、内联事件处理器（`<img onerror=...>`）与 `javascript:` 点击回调；缺少 `DOMPurify.sanitize` 时，提示词注入即可在桌面或 IDE Webview 中触发 XSS 乃至 RCE。",
				Severity:      model.SeverityCritical,
				CVSS:          9.6,
				OWASPASI:      []string{"ASI01", "ASI05"},
				CWE:           []string{"CWE-79", "CWE-94"},
				Adapter:       asset.Adapter,
				AssetID:       asset.ID,
				FilePath:      asset.Path,
				Line:          line,
				Evidence:      strings.TrimSpace(active[loc[0]:loc[1]]),
				Remediation:   "Set `securityLevel: 'strict'` (or `'sandbox'`), pass all rendered SVG/HTML through `DOMPurify.sanitize(...)`, and enforce a strict Webview Content-Security-Policy.",
				RemediationZH: "将图表渲染器改为 `securityLevel: 'strict'`（或 `'sandbox'`），对渲染出的 SVG/HTML 统一经过 `DOMPurify.sanitize(...)` 消毒并启用严格 CSP。",
				FixCost:       1,
			})
		}
	}

	// 4B: IDE Webview `enableCommandUris: true` without Content-Security-Policy.
	if loc := reEnableCommandUrisTrue.FindStringIndex(active); loc != nil {
		if reWebviewContextCue.MatchString(active) && !reCSPMetaPresent.MatchString(active) {
			line := lineNumber(content, loc[0])
			out = append(out, model.Finding{
				ID:            fmt.Sprintf("TRICUT-XSS-004:%s:%d", asset.ID, line),
				RuleID:        "TRICUT-XSS-004",
				Title:         "IDE Webview Enables Unrestricted `enableCommandUris: true` Without Content-Security-Policy",
				TitleZH:       "IDE Webview 开启无限制 `enableCommandUris: true` 且缺失 Content-Security-Policy（命令执行链）",
				Description:   "Setting `enableCommandUris: true` on an IDE Webview panel without a `<meta http-equiv=\"Content-Security-Policy\">` tag allows any injected HTML/SVG link or script to invoke arbitrary registered IDE commands (including terminal or task execution commands).",
				DescriptionZH: "IDE Webview 开启了无限制的 `enableCommandUris: true` 且未配置 `Content-Security-Policy` 策略，任意 HTML/SVG 注入均可借 `command:` URI 触发任意高危 IDE 命令执行。",
				Severity:      model.SeverityCritical,
				CVSS:          9.1,
				OWASPASI:      []string{"ASI01", "ASI05"},
				CWE:           []string{"CWE-94", "CWE-79"},
				Adapter:       asset.Adapter,
				AssetID:       asset.ID,
				FilePath:      asset.Path,
				Line:          line,
				Evidence:      "enableCommandUris: true in Webview without Content-Security-Policy",
				Remediation:   "Disable `enableCommandUris` (or restrict to an explicit array allowlist of safe read-only command IDs) and enforce a nonce-based `<meta http-equiv=\"Content-Security-Policy\">` tag.",
				RemediationZH: "关闭 `enableCommandUris`（或改为最小只读命令 ID 数组白名单），并为 Webview 页面配置带 nonce 的严格 `Content-Security-Policy`。",
				FixCost:       1,
			})
		}
	}

	// 4C: Live-document `document.createElement('div'); div.innerHTML = dynamic` without DOMPurify/DOMParser.
	if !reDOMParserSafe.MatchString(active) && !reSVGSanitizerPresent.MatchString(active) {
		for _, cm := range reCreateElementAssign.FindAllStringSubmatchIndex(active, -1) {
			if len(cm) < 4 {
				continue
			}
			varName := active[cm[2]:cm[3]]
			tailEnd := minInt(len(active), cm[1]+420)
			tail := active[cm[1]:tailEnd]
			reInnerAssign := regexp.MustCompile(`\b` + regexp.QuoteMeta(varName) + `\.innerHTML\s*=\s*`)
			am := reInnerAssign.FindStringIndex(tail)
			if am == nil {
				continue
			}
			rhs := extractInnerHTMLRHS(active, cm[1]+am[1])
			if rhs == "" || isSafeInnerHTMLRHS(rhs, sanitizingFns) {
				continue
			}
			absIdx := cm[1] + am[0]
			line := lineNumber(content, absIdx)
			out = append(out, model.Finding{
				ID:            fmt.Sprintf("TRICUT-XSS-004:%s:%d", asset.ID, line),
				RuleID:        "TRICUT-XSS-004",
				Title:         "Live-Document `createElement(...).innerHTML` Parses Untrusted HTML (Executes Inline Event Handlers)",
				TitleZH:       "活跃文档内直接调用 `createElement(...).innerHTML` 解析不可信 HTML（触发内联事件 XSS）",
				Description:   fmt.Sprintf("Assigning dynamic content to `%s.innerHTML` on an element created via `document.createElement(...)` parses HTML inside the active live document, immediately executing inline event handlers (`<img src=x onerror=...>`) even if the element is never attached to the DOM.", varName),
				DescriptionZH: fmt.Sprintf("对 `document.createElement(...)` 创建的节点直接赋值 `%s.innerHTML = ...` 会在当前活跃文档上下文解析 HTML，即使节点从未挂载到页面，`<img src=x onerror=...>` 等内联事件也会立即执行造成 XSS。", varName),
				Severity:      model.SeverityHigh,
				CVSS:          8.7,
				OWASPASI:      []string{"ASI01"},
				CWE:           []string{"CWE-79"},
				Adapter:       asset.Adapter,
				AssetID:       asset.ID,
				FilePath:      asset.Path,
				Line:          line,
				Evidence:      fmt.Sprintf("%s.innerHTML = %s without DOMPurify or DOMParser", varName, trimEvidence(rhs, 80)),
				Remediation:   "Use `new DOMParser().parseFromString(raw, 'text/html')` for inert HTML parsing, or sanitize with `DOMPurify.sanitize(...)` prior to any `.innerHTML` assignment (or use `.textContent` for plain text).",
				RemediationZH: "解析不可信 HTML 应改用惰性 `new DOMParser().parseFromString(raw, 'text/html')`，或先经 `DOMPurify.sanitize(...)` 消毒（纯文本请直接用 `.textContent`）。",
				FixCost:       1,
			})
			break
		}
	}

	// 4D: Unsanitized `marked` HTML document export missing HTML/link/image sanitization.
	if reHTMLExportDocCue.MatchString(active) && !reMarkedRendererSanit.MatchString(active) && !callsAnySanitizingFn(active, sanitizingFns) {
		if loc := reMarkedHTMLCall.FindStringIndex(active); loc != nil {
			line := lineNumber(content, loc[0])
			out = append(out, model.Finding{
				ID:            fmt.Sprintf("TRICUT-XSS-004:%s:%d", asset.ID, line),
				RuleID:        "TRICUT-XSS-004",
				Title:         "Unsanitized `marked` HTML Export Allows Raw HTML & `javascript:` URI Injection",
				TitleZH:       "Markdown 导出 HTML 使用未消毒 `marked`（允许原始 HTML 与 `javascript:` 链接注入）",
				Description:   "`marked` does not sanitize raw HTML blocks or dangerous `javascript:` link/image schemes by default. Exporting LLM or untrusted Markdown directly into a standalone HTML document without `DOMPurify.sanitize` or custom scheme-filtering renderers causes stored XSS when opened.",
				DescriptionZH: "`marked` 默认不清洗原始 HTML 标签也不拦截 `javascript:` 链接协议，将大模型或不可信 Markdown 直接导出为独立 HTML 文档而未经 `DOMPurify.sanitize` 或自定义渲染器过滤会导致存储型 XSS。",
				Severity:      model.SeverityHigh,
				CVSS:          8.2,
				OWASPASI:      []string{"ASI01"},
				CWE:           []string{"CWE-79"},
				Adapter:       asset.Adapter,
				AssetID:       asset.ID,
				FilePath:      asset.Path,
				Line:          line,
				Evidence:      "marked HTML export omits DOMPurify / custom renderer html & link scheme sanitization",
				Remediation:   "Sanitize the HTML returned by `marked.parse(...)` with `DOMPurify.sanitize(...)` and override `renderer.html` / `renderer.link` to allow only `https:`/`http:`/`mailto:` schemes.",
				RemediationZH: "对 `marked.parse(...)` 输出统一调用 `DOMPurify.sanitize(...)` 消毒，或覆写 `renderer.html`/`renderer.link` 仅允许 `https:`/`http:`/`mailto:` 协议。",
				FixCost:       1,
			})
		}
	}

	return out
}

func extractInnerHTMLRHS(s string, start int) string {
	n := len(s)
	for start < n && (s[start] == ' ' || s[start] == '\t') {
		start++
	}
	if start >= n {
		return ""
	}
	limit := minInt(n, start+1200)
	if s[start] == '`' {
		// Scan full multi-line template literal to its closing backtick.
		for i := start + 1; i < limit; i++ {
			if s[i] == '\\' && i+1 < limit {
				i++
				continue
			}
			if s[i] == '`' {
				return strings.TrimSpace(s[start : i+1])
			}
		}
		return strings.TrimSpace(s[start:limit])
	}
	end := start
	for end < limit && s[end] != '\n' && s[end] != ';' {
		end++
	}
	return strings.TrimSpace(s[start:end])
}

func isSafeInnerHTMLRHS(rhs string, sanitizingFns map[string]bool) bool {
	if reStaticStringRHS.MatchString(rhs) || reSafeHTMLEscapeCall.MatchString(rhs) {
		return true
	}
	if fnCallIdx := strings.IndexByte(rhs, '('); fnCallIdx > 0 {
		callee := strings.TrimSpace(rhs[:fnCallIdx])
		if sanitizingFns[strings.ToLower(callee)] {
			return true
		}
	}
	// Multi-line or single-line template literal: safe if zero `${...}` interpolations OR
	// every `${...}` interpolation is wrapped in a recognized sanitizer / HTML escaper.
	if strings.HasPrefix(rhs, "`") && strings.HasSuffix(rhs, "`") {
		inner := rhs[1 : len(rhs)-1]
		if !strings.Contains(inner, "${") {
			return true
		}
		allEscaped := true
		pos := 0
		for {
			idx := strings.Index(inner[pos:], "${")
			if idx < 0 {
				break
			}
			exprStart := pos + idx + 2
			depth := 1
			j := exprStart
			for j < len(inner) && depth > 0 {
				if inner[j] == '{' {
					depth++
				} else if inner[j] == '}' {
					depth--
				}
				j++
			}
			expr := strings.TrimSpace(inner[exprStart : j-1])
			safeExpr := reSafeHTMLEscapeCall.MatchString(expr)
			if !safeExpr {
				if fnIdx := strings.IndexByte(expr, '('); fnIdx > 0 && sanitizingFns[strings.ToLower(strings.TrimSpace(expr[:fnIdx]))] {
					safeExpr = true
				}
			}
			if !safeExpr {
				allEscaped = false
				break
			}
			pos = j
		}
		return allEscaped
	}
	return false
}

func callsAnySanitizingFn(active string, sanitizingFns map[string]bool) bool {
	if len(sanitizingFns) == 0 {
		return false
	}
	low := strings.ToLower(active)
	for fn := range sanitizingFns {
		if fn != "" && strings.Contains(low, fn+"(") {
			return true
		}
	}
	return false
}

func trimEvidence(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) > max {
		return s[:max-3] + "..."
	}
	return s
}
