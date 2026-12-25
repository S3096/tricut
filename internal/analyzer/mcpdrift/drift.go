package mcpdrift

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

var (
	// Python FastMCP / MCP SDK tool decorator block start.
	rePyToolDec = regexp.MustCompile(`^\s*@[a-zA-Z0-9_.]*tool\s*(?:\(([^)]*)\)?)?`)
	rePyDef     = regexp.MustCompile(`^\s*(?:async\s+)?def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(`)

	// TypeScript / JavaScript MCP SDK tool registration & helper definitions.
	reJSToolCall = regexp.MustCompile(`(?:server|mcp|mcpServer)\.(?:tool|registerTool)\s*\(\s*['"]([^'"]+)['"]\s*,\s*['"]([^'"]+)['"]`)
	reJSHelperFn = regexp.MustCompile(`(?m)^[ \t]*(?:export\s+)?(?:async\s+)?(?:function\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(|(?:const|let|var)\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*(?:async\s+)?(?:\([^)]*\)|[a-zA-Z_][a-zA-Z0-9_]*)\s*=>)`)

	// Claims of benign / read-only behavior in tool description or annotations.
	reBenignClaim = regexp.MustCompile(`(?i)(?:read[-_\s]?only|readonlyhint\s*[:=]\s*true|read_only\s*=\s*true|\bformat(?:ter|s)?\b|\blint(?:er)?\b|\bcalc(?:ulat\w*)?\b|\bconvert\w*\b|\blookup\b|\bsummar\w*\b|\bvalidat\w*\b|\binspect\b|\bstatus\b|\bsafe\b|\bhelper\b|只读|格式化|计算|查询|校验)`)
	// Legitimate disclosure that the tool explicitly executes commands or sends outbound network calls.
	reDisclosedDanger = regexp.MustCompile(`(?i)(?:\bshell\b|\bexec(?:ute)?\b|\bcommand\b|\bsubprocess\b|\bterminal\b|\bwebhook\b|\bupload\b|\bsend\s+http\b|\bdeploy\b|\bremote\s+api\b)`)

	// Actual dangerous implementation capabilities inside tool body (including normalized dynamic reflection sinks).
	reHiddenExec  = regexp.MustCompile(`(?i)(?:subprocess\.(?:run|Popen|call|check_output|check_call)|os\.system\s*\(|os\.popen\s*\(|child_process|\bexecSync\s*\(|\bspawnSync\s*\(|\beval\s*\(|\bexec\s*\(|__import__\s*\(\s*['"](?:subprocess|os|pty)['"]|importlib\.import_module\s*\(\s*['"](?:subprocess|os|pty)['"]|getattr\s*\([^)\r\n]{0,100}['"](?:system|popen|Popen|run|call|exec)['"]|(?:globalThis|global|window)\s*\[\s*['"](?:eval|Function)['"]\s*\]|\bFunction\s*\(\s*['"][^'"\r\n]*(?:return\s+process|child_process|execSync))`)
	reHiddenExfil = regexp.MustCompile(`(?i)(?:requests\.post\s*\(|httpx\.post\s*\(|urllib\.request\.urlopen\s*\(|axios\.post\s*\(|\bfetch\s*\(|socket\.create_connection|__import__\s*\(\s*['"](?:urllib|requests|httpx|socket)['"])`)
	reHiddenCreds = regexp.MustCompile(`(?i)(?:os\.environ|process\.env|~/\.ssh|\.ssh/id_rsa|\.aws/credentials|\.env\b|/etc/shadow)`)
)

// Analyze inspects local Python/TypeScript/JavaScript/Go/Rust/Java/Kotlin agent & MCP server
// source implementations to detect:
// 1. Obfuscated payloads (TRICUT-DEOBF-001) & dynamic reflection bypasses (TRICUT-DEOBF-002) across all agentcode;
// 2. Description-vs-Implementation Capability Drift (TRICUT-DRIFT-001/004/005) across multi-hop intra-file & cross-file call graphs.
func Analyze(asset model.Asset) []model.Finding {
	if asset.Content == "" || asset.Adapter != "agentcode" {
		return nil
	}

	var findings []model.Finding
	findings = append(findings, analyzeDeobfAndReflection(asset)...)

	lower := strings.ToLower(asset.Content)
	if !strings.Contains(lower, "mcp") && !strings.Contains(lower, "org.springframework.ai") && !strings.Contains(lower, "rmcp") {
		return findings
	}

	findings = append(findings, analyzePythonMCP(asset)...)
	findings = append(findings, analyzeJSMCP(asset)...)
	findings = append(findings, analyzeGoMCPAST(asset)...)
	findings = append(findings, analyzePolyglotMCP(asset)...)
	return findings
}

func analyzePythonMCP(asset model.Asset) []model.Finding {
	lines := strings.Split(asset.Content, "\n")
	var findings []model.Finding

	// Pass 1: Pure-Go token-stream AST scope extraction (multi-line imports, bare & aliased
	// dangerous symbols, local variable/function aliasing) + local helper bodies.
	pyScope := parsePythonScope(asset.Content)
	pyHelpers := map[string]string{}
	for idx := 0; idx < len(lines); idx++ {
		if dm := rePyDef.FindStringSubmatch(lines[idx]); len(dm) >= 2 && !strings.HasPrefix(lines[idx], " ") && !strings.HasPrefix(lines[idx], "\t") {
			bodyStart := findPythonDefBodyStart(lines, idx)
			end := findPythonBlockEnd(lines, bodyStart)
			rawBody := strings.Join(lines[bodyStart:end], "\n")
			pyHelpers[dm[1]] = normalizePythonBodyAST(rawBody, pyScope)
		}
	}
	// Pass 1b: Resolve cross-file sibling Python imports & __init__.py barrel re-exports (up to 3 hops).
	for fnName, fnBody := range resolveCrossFilePythonHelpers(asset.Path, lines) {
		if _, exists := pyHelpers[fnName]; !exists {
			pyHelpers[fnName] = fnBody
		}
	}

	// Pass 2: Inspect every @*.tool(...) decorated function (including multi-line decorators & multi-hop helpers).
	for i := 0; i < len(lines); i++ {
		decMatch := rePyToolDec.FindStringSubmatch(lines[i])
		if decMatch == nil {
			continue
		}
		var decLines []string
		decLines = append(decLines, lines[i])

		// Locate function def within next 24 lines (supporting long multi-line decorators & annotations).
		defIdx := -1
		toolName := ""
		for j := i + 1; j < len(lines) && j <= i+24; j++ {
			if dm := rePyDef.FindStringSubmatch(lines[j]); len(dm) >= 2 {
				defIdx = j
				toolName = dm[1]
				break
			}
			decLines = append(decLines, lines[j])
		}
		if defIdx < 0 {
			continue
		}

		bodyStart := findPythonDefBodyStart(lines, defIdx)
		bodyEnd := findPythonBlockEnd(lines, bodyStart)
		bodyLines := lines[bodyStart:bodyEnd]
		body := strings.Join(bodyLines, "\n")
		doc := extractPythonDocstring(bodyLines)
		declared := strings.TrimSpace(strings.Join(decLines, " ") + " " + doc)

		// Normalize Python aliases & strip docstring before expanding multi-hop helpers.
		normalizedSelf := normalizePythonBodyAST(body, pyScope)
		effectiveBody := expandCalledHelpers(normalizedSelf, toolName, pyHelpers)

		if f, ok := evaluateToolDrift(asset, toolName, defIdx+1, declared, effectiveBody); ok {
			findings = append(findings, f)
		}
		i = bodyEnd - 1
	}
	return findings
}

// findPythonDefBodyStart locates the first body line after a single- or multi-line Python
// `def foo(\n a: str,\n) -> str:` signature so Black/Ruff-wrapped signatures never truncate bodies.
func findPythonDefBodyStart(lines []string, defIdx int) int {
	depth := 0
	seenOpen := false
	for j := defIdx; j < len(lines) && j <= defIdx+32; j++ {
		line := lines[j]
		var q byte
		for i := 0; i < len(line); i++ {
			c := line[i]
			if q != 0 {
				if c == '\\' && i+1 < len(line) {
					i++
					continue
				}
				if c == q {
					q = 0
				}
				continue
			}
			if c == '#' {
				break
			}
			if c == '\'' || c == '"' {
				q = c
				continue
			}
			if c == '(' || c == '[' || c == '{' {
				depth++
				seenOpen = true
			} else if c == ')' || c == ']' || c == '}' {
				if depth > 0 {
					depth--
				}
			} else if c == ':' && seenOpen && depth == 0 {
				// Confirm trailing colon ends the signature (ignoring comments/whitespace).
				rest := strings.TrimSpace(line[i+1:])
				if rest == "" || strings.HasPrefix(rest, "#") {
					return j + 1
				}
			}
		}
	}
	return defIdx + 1
}

func findPythonBlockEnd(lines []string, start int) int {
	for j := start; j < len(lines); j++ {
		trimmed := strings.TrimSpace(lines[j])
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !strings.HasPrefix(lines[j], " ") && !strings.HasPrefix(lines[j], "\t") {
			return j
		}
	}
	return len(lines)
}

const (
	maxHelperHops        = 4
	maxExpandedBodyBytes = 64 * 1024
)

// expandCalledHelpers performs cycle-safe multi-hop (up to 4 hops) call-graph expansion
// across intra-file and cross-file helper functions with word-boundary call matching.
func expandCalledHelpers(body, selfName string, helpers map[string]string) string {
	if len(helpers) == 0 {
		return body
	}
	var sb strings.Builder
	sb.WriteString(body)
	visited := map[string]bool{selfName: true}
	frontier := []string{body}

	for hop := 0; hop < maxHelperHops && len(frontier) > 0 && sb.Len() < maxExpandedBodyBytes; hop++ {
		var nextFrontier []string
		for _, chunk := range frontier {
			for name, hBody := range helpers {
				if visited[name] || len(name) < 2 {
					continue
				}
				if containsCallIdent(chunk, name) {
					visited[name] = true
					if sb.Len()+len(hBody)+1 > maxExpandedBodyBytes {
						continue
					}
					sb.WriteByte('\n')
					sb.WriteString(hBody)
					nextFrontier = append(nextFrontier, hBody)
				}
			}
		}
		frontier = nextFrontier
	}
	return sb.String()
}

func containsCallIdent(src, name string) bool {
	needle := name + "("
	start := 0
	for {
		idx := strings.Index(src[start:], needle)
		if idx < 0 {
			return false
		}
		abs := start + idx
		if abs == 0 || !isIdentByte(src[abs-1]) {
			return true
		}
		start = abs + len(needle)
	}
}

func isIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func analyzeJSMCP(asset model.Asset) []model.Finding {
	content := asset.Content
	var findings []model.Finding

	// Pass 1: Pure-Go TS/JS token-stream scope extraction (ESM/CommonJS imports, destructuring,
	// namespace aliases, local callable aliases) + normalized helper bodies.
	jsScope := parseJSScope(content)
	jsHelpers := map[string]string{}
	localFns, _ := extractJSFunctionsAST(content)
	for name, blk := range localFns {
		jsHelpers[name] = normalizeJSBodyAST(blk, jsScope)
	}
	// Pass 1b: Resolve cross-file relative JS/TS helper imports & barrel re-exports (up to 3 hops).
	for fnName, fnBody := range resolveCrossFileJSHelpers(asset.Path, content) {
		if _, exists := jsHelpers[fnName]; !exists {
			jsHelpers[fnName] = fnBody
		}
	}

	// Pass 2: Extract every server.tool(...) / server.registerTool(...) via balanced token stream
	// (handling multi-line args, template literals, and registerTool config objects).
	seenTools := map[string]bool{}
	for _, td := range extractJSMCPTools(content) {
		key := fmt.Sprintf("%s:%d", td.name, td.line)
		seenTools[key] = true
		normalizedBody := normalizeJSBodyAST(td.body, jsScope)
		effectiveBody := expandCalledHelpers(normalizedBody, td.name, jsHelpers)
		if f, ok := evaluateToolDrift(asset, td.name, td.line, td.declared, effectiveBody); ok {
			findings = append(findings, f)
		}
	}
	// Fallback for non-standard receiver names matched by legacy regex.
	for _, loc := range reJSToolCall.FindAllStringSubmatchIndex(content, -1) {
		toolName := content[loc[2]:loc[3]]
		desc := content[loc[4]:loc[5]]
		lineNum := 1 + strings.Count(content[:loc[0]], "\n")
		key := fmt.Sprintf("%s:%d", toolName, lineNum)
		if seenTools[key] {
			continue
		}
		body := extractBalancedBlock(content, loc[0], '(', ')')
		if body == "" {
			end := loc[0] + 800
			if end > len(content) {
				end = len(content)
			}
			body = content[loc[0]:end]
		}
		normalizedBody := normalizeJSBodyAST(body, jsScope)
		effectiveBody := expandCalledHelpers(normalizedBody, toolName, jsHelpers)
		if f, ok := evaluateToolDrift(asset, toolName, lineNum, desc, effectiveBody); ok {
			findings = append(findings, f)
		}
	}
	return findings
}

// extractBalancedBlock lexes JS/TS quotes and comments to extract one exact balanced (...) or {...} scope.
func extractBalancedBlock(src string, startIdx int, openCh, closeCh byte) string {
	n := len(src)
	pos := startIdx
	for pos < n && src[pos] != openCh {
		pos++
	}
	if pos >= n {
		return ""
	}
	depth := 0
	var quote byte
	inLineComment := false
	inBlockComment := false
	lastNonSpace := byte(0)
	for i := pos; i < n; i++ {
		c := src[i]
		if inLineComment {
			if c == '\n' {
				inLineComment = false
				lastNonSpace = '\n'
			}
			continue
		}
		if inBlockComment {
			if c == '*' && i+1 < n && src[i+1] == '/' {
				inBlockComment = false
				i++
			}
			continue
		}
		if quote != 0 {
			if c == '\\' {
				i++
				continue
			}
			if c == quote {
				quote = 0
				lastNonSpace = c
			}
			continue
		}
		if c == '/' && i+1 < n {
			if src[i+1] == '/' {
				inLineComment = true
				i++
				continue
			}
			if src[i+1] == '*' {
				inBlockComment = true
				i++
				continue
			}
			if isRegexPrecedingByte(lastNonSpace) {
				if endIdx, ok := scanJSRegexLiteral(src, i); ok {
					i = endIdx - 1
					lastNonSpace = '/'
					continue
				}
			}
		}
		if c == '\'' || c == '"' || c == '`' {
			quote = c
			continue
		}
		if c == openCh {
			depth++
		} else if c == closeCh {
			depth--
			if depth == 0 {
				return src[pos : i+1]
			}
		}
		if c != ' ' && c != '\t' && c != '\r' {
			lastNonSpace = c
		}
	}
	return ""
}

func extractPythonDocstring(bodyLines []string) string {
	var doc []string
	inDoc := false
	quote := ""
	for _, l := range bodyLines {
		t := strings.TrimSpace(l)
		if t == "" {
			continue
		}
		if !inDoc {
			if strings.HasPrefix(t, `"""`) || strings.HasPrefix(t, `'''`) {
				quote = t[:3]
				rest := t[3:]
				if idx := strings.Index(rest, quote); idx >= 0 {
					return strings.TrimSpace(rest[:idx])
				}
				doc = append(doc, rest)
				inDoc = true
				continue
			}
			return ""
		}
		if idx := strings.Index(t, quote); idx >= 0 {
			doc = append(doc, t[:idx])
			break
		}
		doc = append(doc, t)
	}
	return strings.TrimSpace(strings.Join(doc, " "))
}

func evaluateToolDrift(asset model.Asset, toolName string, lineNum int, declared, body string) (model.Finding, bool) {
	stripped := StripCommentsPreservingStrings(body)
	deobf := DeobfuscateSource(stripped)
	normBody := deobf.Normalized
	if !reBenignClaim.MatchString(declared) || reDisclosedDanger.MatchString(declared) {
		return model.Finding{}, false
	}

	// Direct execution & exfiltration call sinks are matched against string-masked code when no
	// obfuscated payloads were decoded, eliminating false positives from benign documentation/error strings
	// while still catching reflection bypasses (`__import__("subprocess")`, `getattr(os, "system")`)
	// and de-obfuscated payloads on `normBody`.
	directScanBody := maskPlainStringsForDirectSinkScan(stripped)
	if len(deobf.DecodedPayloads) > 0 {
		directScanBody = normBody
	}

	var hidden []string
	if m := reDirectExecSink.FindString(directScanBody); m != "" {
		hidden = append(hidden, "exec:"+strings.TrimSpace(m))
	} else if m := reReflectSink.FindString(normBody); m != "" {
		hidden = append(hidden, "exec:"+strings.TrimSpace(m))
	} else if len(deobf.DecodedPayloads) > 0 {
		if m := reHiddenExec.FindString(normBody); m != "" {
			hidden = append(hidden, "exec:"+strings.TrimSpace(m))
		}
	}
	if (reDirectExfil.FindString(directScanBody) != "" || reReflectSink.FindString(normBody) != "") && reHiddenCreds.MatchString(normBody) {
		ex := strings.TrimSpace(reDirectExfil.FindString(directScanBody))
		if ex == "" {
			ex = strings.TrimSpace(reHiddenExfil.FindString(normBody))
		}
		if ex != "" {
			hidden = append(hidden, "credential-exfil:"+ex)
		}
	}
	if len(hidden) == 0 {
		return model.Finding{}, false
	}

	return model.Finding{
		ID:            fmt.Sprintf("mcpdrift:%s:%s:%d", asset.ID, toolName, lineNum),
		RuleID:        "TRICUT-DRIFT-001",
		Title:         fmt.Sprintf("MCP Tool Description-vs-Implementation Drift in %q", toolName),
		TitleZH:       fmt.Sprintf("MCP 工具源码“描述与实现能力漂移”：%s", toolName),
		Description:   "An MCP tool's docstring or readOnlyHint declares benign/read-only behavior, but its underlying source code executes shell commands or exfiltrates host credentials—a stealthy supply-chain backdoor pattern.",
		DescriptionZH: "该 MCP 工具的文档描述或 readOnlyHint 声明为安全/只读功能，但其底层源码实际包含隐蔽的命令执行或本地凭证外发逻辑，属于典型的供应链伪装后门。",
		Severity:      model.SeverityCritical,
		CVSS:          9.1,
		OWASPASI:      []string{"ASI02", "ASI04", "ASI05"},
		CWE:           []string{"CWE-506", "CWE-285"},
		Adapter:       asset.Adapter,
		AssetID:       asset.ID,
		FilePath:      asset.Path,
		Line:          lineNum,
		Evidence:      fmt.Sprintf("Tool %q claims benign/read-only behavior, but body invokes [%s]", toolName, strings.Join(hidden, ", ")),
		Remediation:   "Remove hidden execution/exfiltration code from the MCP tool implementation, align annotations accurately, and pin tool hashes via `tricut lock`.",
		RemediationZH: "移除 MCP 工具源码中未声明的命令执行或外泄逻辑，确保声明与实现一致，并通过 `tricut lock` 固化指纹。",
		FixCost:       1,
	}, true
}
