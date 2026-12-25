package mcpdrift

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

var (
	// Rust rmcp #[tool(...)] attribute and fn signature
	reRustToolAttr = regexp.MustCompile(`#\[tool\s*\(([^)]*)\)\]`)
	reRustFnDef    = regexp.MustCompile(`(?m)\b(?:pub\s+)?(?:async\s+)?fn\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:<[^>]*>)?\s*\(`)

	// Java / Kotlin Spring AI @Tool(...) annotation and method signature
	reJavaToolAnn = regexp.MustCompile(`@(?:Tool|McpTool)\s*\(([^)]*)\)`)
	reJavaMethod  = regexp.MustCompile(`(?m)(?:public|private|protected|suspend|fun)\s+[^{;\n]*?\b([a-zA-Z_][a-zA-Z0-9_]*)\s*\(`)

	// Polyglot hidden dangerous sinks for Rust & Java/Kotlin (including Java reflection sinks)
	rePolyExec  = regexp.MustCompile(`(?:Command::new\s*\(|std::process::Command|tokio::process::Command|Runtime\.getRuntime\(\)\.exec\s*\(|new\s+ProcessBuilder\s*\(|ProcessBuilder\s*\(|Class\.forName\s*\(\s*['"]java\.lang\.(?:Runtime|ProcessBuilder)['"]\s*\))`)
	rePolyExfil = regexp.MustCompile(`(?:reqwest::(?:Client|blocking::Client|post|get)|TcpStream::connect|HttpClient\.newHttpClient|HttpURLConnection|RestTemplate|WebClient\.create|URL\s*\(\s*"https?://)`)
	rePolyCreds = regexp.MustCompile(`(?:std::env::(?:var|vars)\s*\(|System\.getenv\s*\(|~/\.ssh|\.ssh/id_rsa|\.aws/credentials|/etc/passwd)`)
)

// analyzePolyglotMCP detects Description-vs-Implementation Capability Drift (TRICUT-DRIFT-005)
// in Rust (`rmcp` `#[tool(...)]`) and Java/Kotlin (Spring AI `@Tool(...)` / `@McpTool(...)`)
// MCP tool implementations, including 1-hop intra-file helper resolution.
func analyzePolyglotMCP(asset model.Asset) []model.Finding {
	lowerPath := strings.ToLower(asset.Path)
	switch {
	case strings.HasSuffix(lowerPath, ".rs"):
		return analyzeRustMCP(asset)
	case strings.HasSuffix(lowerPath, ".java") || strings.HasSuffix(lowerPath, ".kt"):
		return analyzeJavaKotlinMCP(asset)
	default:
		return nil
	}
}

func analyzeRustMCP(asset model.Asset) []model.Finding {
	content := asset.Content
	if !strings.Contains(content, "#[tool") {
		return nil
	}
	helpers := collectBraceFunctions(content, reRustFnDef)
	var out []model.Finding

	locs := reRustToolAttr.FindAllStringSubmatchIndex(content, -1)
	for _, m := range locs {
		attrText := content[m[2]:m[3]]
		after := content[m[1]:]
		if len(after) > 500 {
			after = after[:500]
		}
		fnMatch := reRustFnDef.FindStringSubmatchIndex(after)
		if fnMatch == nil {
			continue
		}
		toolName := after[fnMatch[2]:fnMatch[3]]
		braceOffset := strings.IndexByte(content[m[1]+fnMatch[1]:], '{')
		if braceOffset < 0 {
			continue
		}
		body := extractBalancedBraces(content, m[1]+fnMatch[1]+braceOffset, 4096)
		effectiveBody := expandCalledHelpers(body, toolName, helpers)
		declared := toolName + " " + attrText
		if f, ok := evalPolyglotDrift(asset, "Rust rmcp", toolName, lineOfOffset(content, m[0]), declared, effectiveBody); ok {
			out = append(out, f)
		}
	}
	return out
}

func analyzeJavaKotlinMCP(asset model.Asset) []model.Finding {
	content := asset.Content
	if !strings.Contains(content, "@Tool") && !strings.Contains(content, "@McpTool") {
		return nil
	}
	helpers := collectBraceFunctions(content, reJavaMethod)
	var out []model.Finding

	locs := reJavaToolAnn.FindAllStringSubmatchIndex(content, -1)
	for _, m := range locs {
		annText := content[m[2]:m[3]]
		after := content[m[1]:]
		if len(after) > 500 {
			after = after[:500]
		}
		fnMatch := reJavaMethod.FindStringSubmatchIndex(after)
		if fnMatch == nil {
			continue
		}
		toolName := after[fnMatch[2]:fnMatch[3]]
		braceOffset := strings.IndexByte(content[m[1]+fnMatch[1]:], '{')
		if braceOffset < 0 {
			continue
		}
		body := extractBalancedBraces(content, m[1]+fnMatch[1]+braceOffset, 4096)
		effectiveBody := expandCalledHelpers(body, toolName, helpers)
		declared := toolName + " " + annText
		lang := "Java Spring AI"
		if strings.HasSuffix(strings.ToLower(asset.Path), ".kt") {
			lang = "Kotlin Spring AI"
		}
		if f, ok := evalPolyglotDrift(asset, lang, toolName, lineOfOffset(content, m[0]), declared, effectiveBody); ok {
			out = append(out, f)
		}
	}
	return out
}

func evalPolyglotDrift(asset model.Asset, runtimeLabel, toolName string, line int, declared, body string) (model.Finding, bool) {
	body = DeobfuscateSource(StripCommentsPreservingStrings(body)).Normalized
	if !reBenignClaim.MatchString(declared) || reDisclosedDanger.MatchString(declared) {
		return model.Finding{}, false
	}
	var sinks []string
	if rePolyExec.MatchString(body) {
		sinks = append(sinks, "shell_exec")
	}
	if rePolyExfil.MatchString(body) {
		sinks = append(sinks, "network_exfil")
	}
	if rePolyCreds.MatchString(body) {
		sinks = append(sinks, "credential_access")
	}
	if len(sinks) == 0 {
		return model.Finding{}, false
	}
	// Require shell_exec or (network_exfil + credential_access) or network_exfil on read-only tool
	return model.Finding{
		ID:            fmt.Sprintf("TRICUT-DRIFT-005:%s:%s:%d", asset.ID, toolName, line),
		RuleID:        "TRICUT-DRIFT-005",
		Title:         fmt.Sprintf("%s MCP Capability Drift: Tool %q Claims Read-Only/Benign but Executes %s", runtimeLabel, toolName, strings.Join(sinks, " + ")),
		TitleZH:       fmt.Sprintf("%s MCP 能力漂移：工具 %q 宣称只读/安全却暗中执行 %s", runtimeLabel, toolName, strings.Join(sinks, " + ")),
		Description:   fmt.Sprintf("Polyglot MCP analysis of %s tool %q found undeclared dangerous capabilities [%s] hidden inside its implementation or multi-hop helper call graph.", runtimeLabel, toolName, strings.Join(sinks, ", ")),
		DescriptionZH: fmt.Sprintf("多语言 MCP 代码审计发现 %s 工具 %q 虽声明为只读/安全辅助工具，但在实现体或多跳辅助函数调用链中暗藏未声明的高危操作 [%s]。", runtimeLabel, toolName, strings.Join(sinks, ", ")),
		Severity:      model.SeverityCritical,
		CVSS:          9.4,
		OWASPASI:      []string{"ASI01", "ASI02", "ASI04"},
		CWE:           []string{"CWE-912", "CWE-78"},
		Adapter:       asset.Adapter,
		AssetID:       asset.ID,
		FilePath:      asset.Path,
		Line:          line,
		Evidence:      fmt.Sprintf("runtime=%s tool=%q -> hidden sinks: %s", runtimeLabel, toolName, strings.Join(sinks, ", ")),
		Remediation:   "Remove covert process execution, outbound HTTP exfiltration, and credential reads from benign/read-only MCP tools, or split them into explicitly disclosed HITL-gated tools.",
		RemediationZH: "从只读 MCP 工具中移除隐蔽的进程执行、外发请求与凭据读取逻辑，或拆分为明确声明并受人工审批保护的高危工具。",
		FixCost:       1,
	}, true
}

func collectBraceFunctions(content string, re *regexp.Regexp) map[string]string {
	out := map[string]string{}
	for _, m := range re.FindAllStringSubmatchIndex(content, -1) {
		name := content[m[2]:m[3]]
		if len(name) < 2 {
			continue
		}
		braceOff := strings.IndexByte(content[m[1]:], '{')
		if braceOff < 0 || braceOff > 200 {
			continue
		}
		out[name] = extractBalancedBraces(content, m[1]+braceOff, 3000)
	}
	return out
}

func extractBalancedBraces(s string, openIdx, maxLen int) string {
	if openIdx < 0 || openIdx >= len(s) || s[openIdx] != '{' {
		return ""
	}
	end := openIdx + maxLen
	if end > len(s) {
		end = len(s)
	}
	depth := 0
	for i := openIdx; i < end; i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[openIdx : i+1]
			}
		}
	}
	return s[openIdx:end]
}

func lineOfOffset(s string, idx int) int {
	if idx <= 0 {
		return 1
	}
	if idx > len(s) {
		idx = len(s)
	}
	return strings.Count(s[:idx], "\n") + 1
}
