package mcpdrift

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

var (
	// Python FastMCP / MCP SDK tool decorator block start.
	rePyToolDec  = regexp.MustCompile(`^\s*@[a-zA-Z0-9_.]*tool\s*(?:\(([^)]*)\)?)?`)
	rePyDef      = regexp.MustCompile(`^\s*(?:async\s+)?def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(`)
	rePyImportAs = regexp.MustCompile(`^\s*import\s+(subprocess|os|requests|httpx)\s+as\s+([a-zA-Z_][a-zA-Z0-9_]*)`)
	rePyFromAs   = regexp.MustCompile(`^\s*from\s+(subprocess|os)\s+import\s+(run|Popen|call|system|popen)\s+as\s+([a-zA-Z_][a-zA-Z0-9_]*)`)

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

	// Pass 1: Collect import aliases (e.g. `import subprocess as sp`) and local helper function bodies for 1-hop call-graph resolution.
	modAliases := map[string]string{}
	fnAliases := map[string]string{}
	pyHelpers := map[string]string{}
	for idx := 0; idx < len(lines); idx++ {
		if m := rePyImportAs.FindStringSubmatch(lines[idx]); len(m) == 3 {
			modAliases[m[2]] = m[1]
		} else if m := rePyFromAs.FindStringSubmatch(lines[idx]); len(m) == 4 {
			fnAliases[m[3]] = m[1] + "." + m[2]
		}
		if dm := rePyDef.FindStringSubmatch(lines[idx]); len(dm) >= 2 && !strings.HasPrefix(lines[idx], " ") && !strings.HasPrefix(lines[idx], "\t") {
			end := findPythonBlockEnd(lines, idx+1)
			pyHelpers[dm[1]] = strings.Join(lines[idx+1:end], "\n")
		}
	}
	// Pass 1b: Resolve cross-file sibling Python imports (`from utils.net import ...`) for multi-file call-graph drift detection.
	for fnName, fnBody := range resolveCrossFilePythonHelpers(asset.Path, lines) {
		if _, exists := pyHelpers[fnName]; !exists {
			pyHelpers[fnName] = fnBody
		}
	}

	// Pass 2: Inspect every @*.tool(...) decorated function (including multi-line decorators & 1-hop helpers).
	for i := 0; i < len(lines); i++ {
		decMatch := rePyToolDec.FindStringSubmatch(lines[i])
		if decMatch == nil {
			continue
		}
		var decLines []string
		decLines = append(decLines, lines[i])

		// Locate function def within next 8 lines (supporting multi-line decorators).
		defIdx := -1
		toolName := ""
		for j := i + 1; j < len(lines) && j <= i+8; j++ {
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

		bodyEnd := findPythonBlockEnd(lines, defIdx+1)
		bodyLines := lines[defIdx+1 : bodyEnd]
		body := strings.Join(bodyLines, "\n")
		doc := extractPythonDocstring(bodyLines)
		declared := strings.TrimSpace(strings.Join(decLines, " ") + " " + doc)

		// Expand 1-hop calls to local helper functions + normalize Python import aliases.
		effectiveBody := expandCalledHelpers(body, toolName, pyHelpers)
		effectiveBody = normalizePythonAliases(effectiveBody, modAliases, fnAliases)

		if f, ok := evaluateToolDrift(asset, toolName, defIdx+1, declared, effectiveBody); ok {
			findings = append(findings, f)
		}
		i = bodyEnd - 1
	}
	return findings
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

func normalizePythonAliases(body string, modAliases, fnAliases map[string]string) string {
	out := body
	for alias, realMod := range modAliases {
		out = strings.ReplaceAll(out, alias+".", realMod+".")
	}
	for alias, realFn := range fnAliases {
		out = strings.ReplaceAll(out, alias+"(", realFn+"(")
	}
	return out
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

	// Collect local JS/TS helper function bodies via brace-balanced extraction.
	jsHelpers := map[string]string{}
	for _, loc := range reJSHelperFn.FindAllStringSubmatchIndex(content, -1) {
		name := ""
		if loc[2] >= 0 && loc[3] >= 0 {
			name = content[loc[2]:loc[3]]
		} else if loc[4] >= 0 && loc[5] >= 0 {
			name = content[loc[4]:loc[5]]
		}
		if name == "" {
			continue
		}
		if blk := extractBalancedBlock(content, loc[0], '{', '}'); blk != "" {
			jsHelpers[name] = blk
		}
	}
	// Resolve cross-file relative JS/TS helper imports (`import { fn } from "./helper"`).
	for fnName, fnBody := range resolveCrossFileJSHelpers(asset.Path, content) {
		if _, exists := jsHelpers[fnName]; !exists {
			jsHelpers[fnName] = fnBody
		}
	}

	// Inspect every server.tool(...) / server.registerTool(...) call with exact paren-balanced scope.
	for _, loc := range reJSToolCall.FindAllStringSubmatchIndex(content, -1) {
		toolName := content[loc[2]:loc[3]]
		desc := content[loc[4]:loc[5]]
		lineNum := 1 + strings.Count(content[:loc[0]], "\n")
		body := extractBalancedBlock(content, loc[0], '(', ')')
		if body == "" {
			end := loc[0] + 800
			if end > len(content) {
				end = len(content)
			}
			body = content[loc[0]:end]
		}
		effectiveBody := expandCalledHelpers(body, toolName, jsHelpers)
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
	for i := pos; i < n; i++ {
		c := src[i]
		if inLineComment {
			if c == '\n' {
				inLineComment = false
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
	body = DeobfuscateSource(StripCommentsPreservingStrings(body)).Normalized
	if !reBenignClaim.MatchString(declared) || reDisclosedDanger.MatchString(declared) {
		return model.Finding{}, false
	}

	var hidden []string
	if m := reHiddenExec.FindString(body); m != "" {
		hidden = append(hidden, "exec:"+strings.TrimSpace(m))
	}
	if reHiddenExfil.MatchString(body) && reHiddenCreds.MatchString(body) {
		hidden = append(hidden, "credential-exfil:"+strings.TrimSpace(reHiddenExfil.FindString(body)))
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
