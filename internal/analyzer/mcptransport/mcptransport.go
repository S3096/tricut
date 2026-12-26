package mcptransport

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

var (
	// Strict MCP HTTP/SSE transport context guard to maintain 0.0% FPR on unrelated web code.
	reMCPTransportCtx = regexp.MustCompile(`(?i)(?:streamable[-_]?http|mcp-session-id|StreamableHTTPServerTransport|StreamableHTTP|SSEServerTransport|FastMCP|mcp\.server|modelcontextprotocol|mark3labs/mcp-go|NewStreamableHTTPServer|NewSSEServer|transport\s*[:=]\s*["'](?:sse|streamable-http|http)["'])`)

	// TRICUT-TRANS-001: Permissive CORS + credentials or explicitly disabled DNS rebinding protection (CVE-2026-48989)
	reCORSWildcardCreds = regexp.MustCompile(`(?is)(?:allow_origins\s*=\s*\[\s*["']\*["']\s*\][^)\n}]{0,160}allow_credentials\s*=\s*True|allow_credentials\s*=\s*True[^)\n}]{0,160}allow_origins\s*=\s*\[\s*["']\*["']\s*\]|origin\s*:\s*(?:true|["']\*["'])\s*,[^}]{0,120}credentials\s*:\s*true|credentials\s*:\s*true\s*,[^}]{0,120}origin\s*:\s*(?:true|["']\*["'])|Access-Control-Allow-Origin["']?\s*[:=,]\s*["']\*["'][^\n]{0,120}Access-Control-Allow-Credentials["']?\s*[:=,]\s*["']true["']|enable_dns_rebinding_protection\s*[:=]\s*(?:False|false)|check_origin\s*[:=]\s*(?:False|false))`)

	// TRICUT-TRANS-002: Predictable/unbound Mcp-Session-Id fixation or unbounded stateful session DoS (CVE-2026-152932 / CVE-2026-59951)
	reSessionFixationOrDoS = regexp.MustCompile(`(?i)(?:sessionIdGenerator\s*:\s*(?:\(\)\s*=>\s*["'][A-Za-z0-9_-]{1,32}["']|\(\)\s*=>\s*` + "`" + `[^` + "`" + `]*\+\+|function\s*\(\)\s*\{\s*return\s*["'][^"']+["'])|session_id_generator\s*=\s*lambda[^:\n]*:\s*(?:["'][^"']+["']|str\()|uuid\.uuid1\s*\(|(?:bind_session_to_user|validate_session_owner|verify_session_binding)\s*[:=]\s*(?:False|false)|max_sessions\s*[:=]\s*(?:None|0|-1)|session_ttl\s*[:=]\s*(?:None|0|-1))`)

	// TRICUT-TRANS-003: Unauthenticated MCP Streamable HTTP / SSE server bound to 0.0.0.0 / ::
	reBindAllInterfaces = regexp.MustCompile(`(?i)(?:\bhost\s*[:=]\s*["'](?:0\.0\.0\.0|::)["']|ListenAndServe\s*\(\s*["'](?:0\.0\.0\.0|):[0-9]{2,5}["']|\.listen\s*\(\s*[0-9]{2,5}\s*,\s*["'](?:0\.0\.0\.0|::)["'])`)

	// Auth presence indicator so authenticated remote MCP servers are not falsely flagged by TRANS-003.
	reAuthPresent = regexp.MustCompile(`(?i)(?:BearerAuth|OAuth|oauth2|JWTAuth|TokenVerifier|AuthMiddleware|BasicAuth|verifyToken|require_auth|auth_middleware|authenticate|Authorization|APIKeyHeader|x-api-key|Depends\s*\([^)]*auth|Middleware\s*\([^)]*auth)`)
)

// Analyze inspects MCP Streamable HTTP / SSE servers and configs for 2025-2026 transport-layer
// vulnerabilities: wildcard CORS with credentials or disabled DNS rebinding (CVE-2026-48989),
// predictable/unbound Mcp-Session-Id fixation & unbounded session DoS (CVE-2026-152932 / CVE-2026-59951),
// and unauthenticated 0.0.0.0 bindings.
func Analyze(asset model.Asset) []model.Finding {
	content := asset.Content
	if strings.TrimSpace(content) == "" || !reMCPTransportCtx.MatchString(content) {
		return nil
	}
	switch asset.Kind {
	case model.AssetMCPServer, model.AssetMCPTool, model.AssetConfig, model.AssetSkill, model.AssetWorkflow, model.AssetContainer:
	default:
		return nil
	}

	var out []model.Finding
	add := func(ruleID, title, titleZH, desc, descZH string, sev model.Severity, cvss float64, asi, cwe []string, ev, rem, remZH string, line int) {
		if len(ev) > 160 {
			ev = ev[:157] + "..."
		}
		out = append(out, model.Finding{
			ID:            fmt.Sprintf("%s:%s:%d", ruleID, asset.ID, line),
			RuleID:        ruleID,
			Title:         title,
			TitleZH:       titleZH,
			Description:   desc,
			DescriptionZH: descZH,
			Severity:      sev,
			CVSS:          cvss,
			OWASPASI:      asi,
			CWE:           cwe,
			Adapter:       asset.Adapter,
			AssetID:       asset.ID,
			FilePath:      asset.Path,
			Line:          line,
			Evidence:      ev,
			Remediation:   rem,
			RemediationZH: remZH,
			FixCost:       1,
			References: []string{
				"https://modelcontextprotocol.io/specification/2025-03-26/basic/transports#streamable-http",
			},
		})
	}

	if loc := reCORSWildcardCreds.FindStringIndex(content); loc != nil {
		line := lineNumber(content, loc[0])
		ev := strings.TrimSpace(content[loc[0]:loc[1]])
		add(
			"TRICUT-TRANS-001",
			"MCP Streamable HTTP Wildcard CORS+Credentials or Disabled DNS Rebinding Protection",
			"MCP Streamable HTTP 开启通配符 CORS+凭证或关闭 DNS 重绑定防护",
			"Combining wildcard/reflected CORS origins with credentials or disabling MCP DNS rebinding / Origin validation allows any malicious browser tab to invoke local MCP tools and read responses cross-origin (CVE-2026-48989).",
			"在 MCP Streamable HTTP 服务中同时开启通配符/反射 Origin 与凭证携带，或显式关闭 DNS 重绑定与 Origin 校验，会导致任意恶意网页直接跨域调用本地 MCP 工具并窃取响应（CVE-2026-48989）。",
			model.SeverityCritical, 9.1,
			[]string{"ASI07", "ASI02"}, []string{"CWE-942", "CWE-346"},
			ev,
			"Enable DNS rebinding protection, validate exact Origin/Host headers, and restrict CORS allow_origins to an explicit trusted allowlist without wildcard credentials.",
			"开启 DNS 重绑定防护，严格校验 Origin/Host 请求头，并将 CORS allow_origins 收紧为受控显式白名单，禁止通配符携带凭证。",
			line,
		)
	}

	if loc := reSessionFixationOrDoS.FindStringIndex(content); loc != nil {
		line := lineNumber(content, loc[0])
		ev := strings.TrimSpace(content[loc[0]:loc[1]])
		add(
			"TRICUT-TRANS-002",
			"MCP Streamable HTTP Session Fixation, Unbound Mcp-Session-Id, or Unbounded Session DoS",
			"MCP Streamable HTTP 会话固定、未绑定用户身份的 Mcp-Session-Id 或无上限会话 DoS",
			"Using predictable/static Mcp-Session-Id generators, disabling session-to-principal binding, or omitting max_sessions/session_ttl bounds exposes MCP HTTP servers to cross-user session hijacking (CVE-2026-152932) and memory exhaustion DoS (CVE-2026-59951).",
			"使用可预测/静态的 Mcp-Session-Id 生成器、禁用会话与主体绑定，或关闭 max_sessions/session_ttl 上限，会使 MCP HTTP 面临跨用户会话劫持（CVE-2026-152932）与内存耗尽 DoS（CVE-2026-59951）。",
			model.SeverityHigh, 8.4,
			[]string{"ASI03", "ASI07"}, []string{"CWE-384", "CWE-770"},
			ev,
			"Generate cryptographically random 128-bit+ Mcp-Session-Id tokens (CSPRNG/UUIDv4), bind every session to the authenticated subject, and enforce finite max_sessions and idle TTL caps.",
			"使用密码学安全的 128 位以上随机数（CSPRNG/UUIDv4）生成 Mcp-Session-Id，将会话严格绑定至认证主体，并设置有限的 max_sessions 与空闲超时 TTL。",
			line,
		)
	}

	// Container Dockerfiles require binding 0.0.0.0 inside the container namespace; skip TRANS-003 on Dockerfiles.
	baseLower := strings.ToLower(filepath.Base(asset.Path))
	isDockerfile := asset.Kind == model.AssetContainer && strings.Contains(baseLower, "dockerfile")
	if !isDockerfile && !reAuthPresent.MatchString(content) {
		for _, loc := range reBindAllInterfaces.FindAllStringIndex(content, -1) {
			lineStart := strings.LastIndex(content[:loc[0]], "\n") + 1
			lineEnd := strings.Index(content[loc[1]:], "\n")
			if lineEnd < 0 {
				lineEnd = len(content)
			} else {
				lineEnd += loc[1]
			}
			lineText := strings.TrimSpace(content[lineStart:lineEnd])
			if strings.HasPrefix(lineText, "#") || strings.HasPrefix(lineText, "//") || strings.HasPrefix(lineText, "*") {
				continue
			}
			line := lineNumber(content, loc[0])
			ev := strings.TrimSpace(content[loc[0]:loc[1]])
			add(
				"TRICUT-TRANS-003",
				"Unauthenticated MCP Streamable HTTP / SSE Server Exposed on All Interfaces (0.0.0.0)",
				"未鉴权的 MCP Streamable HTTP / SSE 服务暴露在全网接口（0.0.0.0）",
				"Binding an MCP Streamable HTTP or SSE server to 0.0.0.0 / :: without OAuth 2.1 or Bearer authentication middleware lets any LAN or cloud peer invoke tools and hijack the agent environment.",
				"将 MCP Streamable HTTP 或 SSE 服务端绑定到 0.0.0.0 / :: 且未配置 OAuth 2.1 或 Bearer 鉴权中间件，局域网或云内任意主机均可直接调用高危工具接管智能体环境。",
				model.SeverityHigh, 8.6,
				[]string{"ASI07", "ASI03"}, []string{"CWE-668", "CWE-306"},
				ev,
				"Bind local MCP HTTP/SSE servers strictly to 127.0.0.1, or enforce OAuth 2.1 / Bearer token authentication middleware before exposing on network interfaces.",
				"将本地 MCP HTTP/SSE 服务严格绑定至 127.0.0.1；若确需网络暴露，必须前置 OAuth 2.1 或 Bearer Token 鉴权中间件。",
				line,
			)
			break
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
