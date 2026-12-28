package mcptransport

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

var (
	// Strict MCP HTTP/SSE/Bridge transport context guard to maintain 0.0% FPR on unrelated web code.
	reMCPTransportCtx = regexp.MustCompile(`(?i)(?:streamable[-_]?http|mcp-session-id|StreamableHTTPServerTransport|StreamableHTTP|SSEServerTransport|FastMCP|mcp\.server|mcp\.client|modelcontextprotocol|mark3labs/mcp-go|NewStreamableHTTPServer|NewSSEServer|ClientSession|StdioServerParameters|stdio_client|sse_client|streamablehttp_client|\bMCPServer\b|\bmcp_server\b|transport\s*[:=]\s*["'](?:sse|streamable-http|http)["'])`)

	// TRICUT-TRANS-005: OAuth 2.1 Dynamic Client Registration redirect_uri missing http/https scheme allowlist
	// (accepting AnyUrl/javascript: URIs) or SPA consent flow passing redirect_url directly into window.location.replace/assign()
	reOAuthDCRAnyURL       = regexp.MustCompile(`(?i)\bredirect_uris\s*:\s*(?:(?:Optional|Annotated)\s*\[\s*)*(?:list|List|Sequence)\s*\[\s*(?:pydantic\.)?AnyUrl\s*\]`)
	reOAuthSPALocationSink = regexp.MustCompile(`(?i)window\.location\.(?:replace|assign)\s*\(\s*[a-zA-Z0-9_$.]*redirect_?url\b`)
	reOAuthSchemeAllowlist = regexp.MustCompile(`(?i)(?:\.scheme\s+(?:in|not\s+in)\s*[\(\[\{][^)\]\}\n]*(?:https|http)|\.protocol\s*(?:===|!==|==|!=)\s*["']https?:["']|\.(?:includes|has)\s*\([^)\n]*\.protocol\b|/\^https\?:/|startsWith\s*\(\s*["']https?://["']|HttpUrl\b|AnyHttpUrl\b)`)

	// TRICUT-TRANS-001 (direct patterns): raw wildcard CORS+Credentials headers vs disabled DNS rebinding protection.
	reRawWildcardCORSHeader = regexp.MustCompile(`(?i)Access-Control-Allow-Origin["']?\s*[:=,]\s*["']\*["'][^\n]{0,120}Access-Control-Allow-Credentials["']?\s*[:=,]\s*["']true["']`)
	reDisabledDNSRebind     = regexp.MustCompile(`(?i)(?:enable_dns_rebinding_protection\s*[:=]\s*(?:False|false)|check_origin\s*[:=]\s*(?:False|false))`)
	reCustomOriginHostGuard = regexp.MustCompile(`(?i)(?:HostOriginGuard|OriginGuard|HostGuard|TRUSTED_HOSTS|ALLOWED_HOSTS|validate_origin|verify_origin_header|require_mcp_transport_security)`)
	reWildcardHostBranch    = regexp.MustCompile(`(?i)if\s+[^\n]{0,80}(?:0\.0\.0\.0|::)[^\n]*:\s*(?:\n[ \t]+[^\n]*){0,4}enable_dns_rebinding_protection\s*[:=]\s*(?:False|false)`)
	reEnabledDNSRebind      = regexp.MustCompile(`(?i)enable_dns_rebinding_protection\s*[:=]\s*(?:True|true)`)
	reCookieAuthHint        = regexp.MustCompile(`(?i)(?:\bcookies?\b|SessionMiddleware|session_cookie)`)

	// Multi-line CORSMiddleware(...) / cors(...) invocation extractors
	rePyCORSMiddlewareCall = regexp.MustCompile(`(?i)(?:add_middleware\s*\(\s*CORSMiddleware\b|CORSMiddleware\s*\()`)
	reJSCORSCall           = regexp.MustCompile(`(?i)\bcors\s*\(`)
	rePyAllowOriginsWild   = regexp.MustCompile(`(?is)\ballow_origins\s*=\s*(?:[a-zA-Z_][a-zA-Z0-9_.]*\s+or\s+)?\[\s*["']\*["']\s*\]`)
	rePyAllowOriginsVar    = regexp.MustCompile(`(?i)\ballow_origins\s*=\s*([a-zA-Z_][a-zA-Z0-9_]*)`)
	rePyAllowCredsTrue     = regexp.MustCompile(`(?i)\ballow_credentials\s*=\s*True\b`)
	reJSOriginWild         = regexp.MustCompile(`(?i)\borigin\s*:\s*(?:true|["']\*["']|\[\s*["']\*["']\s*\])`)
	reJSCredsTrue          = regexp.MustCompile(`(?i)\bcredentials\s*:\s*true\b`)

	// TRICUT-TRANS-002: Predictable/unbound Mcp-Session-Id fixation or unbounded stateful session DoS (CVE-2026-152932 / CVE-2026-59951)
	reSessionFixationOrDoS = regexp.MustCompile(`(?i)(?:sessionIdGenerator\s*:\s*(?:\(\)\s*=>\s*["'][A-Za-z0-9_-]{1,32}["']|\(\)\s*=>\s*` + "`" + `[^` + "`" + `]*\+\+|function\s*\(\)\s*\{\s*return\s*["'][^"']+["'])|session_id_generator\s*=\s*lambda[^:\n]*:\s*(?:["'][^"']+["']|str\()|uuid\.uuid1\s*\(|(?:bind_session_to_user|validate_session_owner|verify_session_binding)\s*[:=]\s*(?:False|false)|max_sessions\s*[:=]\s*(?:None|0|-1)|session_ttl\s*[:=]\s*(?:None|0|-1))`)

	// TRICUT-TRANS-003: Unauthenticated MCP Streamable HTTP / SSE server bound to 0.0.0.0 / ::
	reBindAllInterfaces = regexp.MustCompile(`(?i)(?:\bhost\s*[:=]\s*["'](?:0\.0\.0\.0|::)["']|ListenAndServe\s*\(\s*["'](?:0\.0\.0\.0|):[0-9]{2,5}["']|\.listen\s*\(\s*[0-9]{2,5}\s*,\s*["'](?:0\.0\.0\.0|::)["'])`)

	// TRICUT-TRANS-004: Wildcard CORS (even without credentials) on MCP HTTP gateway exposing tool-call routes
	reMCPHTTPMutationRoute = regexp.MustCompile(`(?i)(?:@(?:app|router|sub_app)\.(?:post|put|patch|delete)\s*\(|\binclude_router\s*\(|\bapp\.(?:post|put|patch|delete)\s*\(|call_tool|handle_tool_call)`)
	reOriginHostProtection = regexp.MustCompile(`(?i)(?:enable_dns_rebinding_protection\s*[:=]\s*(?:True|true)|require_mcp_transport_security|TransportSecurityMiddleware|validate_origin|check_origin\s*[:=]\s*(?:True|true)|Sec-Fetch-Site)`)

	// Auth presence indicator so authenticated remote MCP servers are not falsely flagged by TRANS-003.
	reAuthPresent = regexp.MustCompile(`(?i)(?:BearerAuth|OAuth|oauth2|JWTAuth|TokenVerifier|AuthMiddleware|BasicAuth|verifyToken|require_auth|auth_middleware|authenticate|Authorization|APIKeyHeader|x-api-key|Depends\s*\([^)]*auth|Middleware\s*\([^)]*auth)`)
)

// Analyze inspects MCP Streamable HTTP / SSE servers and HTTP-to-MCP bridges for transport-layer
// vulnerabilities: wildcard CORS with credentials (including multi-line middleware & default-wildcard
// variables) or disabled DNS rebinding (CVE-2026-48989), predictable/unbound Mcp-Session-Id fixation
// & unbounded session DoS (CVE-2026-152932 / CVE-2026-59951), unauthenticated 0.0.0.0 bindings,
// and unauthenticated MCP HTTP gateways exposing tool routes with global wildcard CORS.
func Analyze(asset model.Asset) []model.Finding {
	content := asset.Content
	if strings.TrimSpace(content) == "" {
		return nil
	}
	hasMCPCtx := reMCPTransportCtx.MatchString(content)
	hasOAuthDCRHint := reOAuthDCRAnyURL.MatchString(content) || reOAuthSPALocationSink.MatchString(content)
	if !hasMCPCtx && !hasOAuthDCRHint {
		return nil
	}
	switch asset.Kind {
	case model.AssetMCPServer, model.AssetMCPTool, model.AssetConfig, model.AssetSkill, model.AssetWorkflow, model.AssetContainer:
	default:
		return nil
	}

	active := maskCommentsPreservingNewlines(content, strings.EqualFold(filepath.Ext(asset.Path), ".py"))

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

	trans001Hit := false
	if hasMCPCtx {
		if idx, ev := detectCORSWildcardCredsOrDisabledRebind(active); idx >= 0 {
			trans001Hit = true
			line := lineNumber(content, idx)
			add(
				"TRICUT-TRANS-001",
				"MCP Streamable HTTP Wildcard CORS+Credentials or Disabled DNS Rebinding Protection",
				"MCP Streamable HTTP 开启通配符 CORS+凭证或关闭 DNS 重绑定防护",
				"Combining wildcard/reflected CORS origins with credentials (including multi-line middleware configs or default-wildcard variables) or disabling MCP DNS rebinding / Origin validation allows any malicious browser tab to invoke local or cookie-authenticated MCP tools and exfiltrate responses cross-origin (CVE-2026-48989).",
				"在 MCP Streamable HTTP 或 HTTP-to-MCP 网关中同时开启通配符/反射 Origin 与凭证携带（含多行中间件或默认通配符变量），或显式关闭 DNS 重绑定与 Origin 校验，会导致任意恶意网页直接跨域调用本地或带 Cookie 鉴权的 MCP 工具并窃取响应（CVE-2026-48989）。",
				model.SeverityCritical, 9.1,
				[]string{"ASI07", "ASI02"}, []string{"CWE-942", "CWE-346"},
				ev,
				"Enable DNS rebinding protection, validate exact Origin/Host headers, and restrict CORS allow_origins to an explicit trusted allowlist without wildcard credentials.",
				"开启 DNS 重绑定防护，严格校验 Origin/Host 请求头，并将 CORS allow_origins 收紧为受控显式白名单，禁止通配符携带凭证。",
				line,
			)
		}

		if loc := reSessionFixationOrDoS.FindStringIndex(active); loc != nil {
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
		if !isDockerfile && !reAuthPresent.MatchString(active) {
			for _, loc := range reBindAllInterfaces.FindAllStringIndex(active, -1) {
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

		// TRICUT-TRANS-004: Wildcard CORS (even without allow_credentials=True) on an MCP HTTP gateway
		// that exposes tool-execution HTTP routes without Origin/Host protection.
		if !trans001Hit && reMCPHTTPMutationRoute.MatchString(active) && !reOriginHostProtection.MatchString(active) {
			if idx, ev := detectWildcardCORSOnly(active); idx >= 0 {
				line := lineNumber(content, idx)
				add(
					"TRICUT-TRANS-004",
					"MCP HTTP Gateway Exposes Tool Invocation Routes With Wildcard CORS and No Origin/Host Validation",
					"MCP HTTP 网关开启通配符 CORS 且缺少 Origin/Host 防护，暴露跨域工具调用面",
					"Mounting global wildcard CORS (`allow_origins=[\"*\"]` or `origin: \"*\"`) on an MCP HTTP/REST bridge exposing tool-call routes without Origin/Host validation lets any untrusted browser tab invoke local MCP tools and read responses without needing DNS rebinding.",
					"在暴露 MCP 工具调用接口的 HTTP/REST 网关上配置全局通配符 CORS（`allow_origins=[\"*\"]` 或 `origin: \"*\"`）且缺少 Origin/Host 防护，任意网页无需 DNS 重绑定即可直接跨域触发本地工具并窃取返回数据。",
					model.SeverityHigh, 8.1,
					[]string{"ASI07", "ASI02"}, []string{"CWE-942", "CWE-346"},
					ev,
					"Restrict CORS allow_origins to explicit trusted local origins (never `\"*\"`), enforce Origin and Host header validation on all MCP/REST tool endpoints, and require authentication.",
					"将 CORS allow_origins 严格收紧为显式受控来源（禁止 `\"*\"`），在所有 MCP 与 REST 工具路由上强制校验 Origin/Host 头并启用鉴权。",
					line,
				)
			}
		}
	}

	// TRICUT-TRANS-005: OAuth 2.1 DCR redirect_uri missing http/https scheme allowlist (javascript: XSS).
	if !reOAuthSchemeAllowlist.MatchString(active) {
		if loc := reOAuthDCRAnyURL.FindStringIndex(active); loc != nil {
			line := lineNumber(content, loc[0])
			ev := strings.TrimSpace(content[loc[0]:loc[1]])
			add(
				"TRICUT-TRANS-005",
				"OAuth 2.1 DCR `redirect_uris` Accepts Arbitrary URL Schemes (`AnyUrl`) Without `http`/`https` Allowlist",
				"OAuth 2.1 动态注册 `redirect_uris` 使用宽泛 `AnyUrl` 且未限制 `http`/`https` 协议（可注入 `javascript:` 同源 XSS）",
				"Validating OAuth 2.1 Dynamic Client Registration `redirect_uris` with `pydantic.AnyUrl` without restricting `scheme in {\"https\", \"http\"}` allows registering `javascript:` or custom-scheme URIs that execute same-origin JavaScript in the OAuth consent/polling UI.",
				"在 OAuth 2.1 动态客户端注册（DCR）中使用 `pydantic.AnyUrl` 校验 `redirect_uris` 却未显式限制协议为 `https`/`http`，攻击者可注册 `javascript:` 回调地址并在授权同意页面触发同源 XSS。",
				model.SeverityCritical, 9.1,
				[]string{"ASI03"}, []string{"CWE-79", "CWE-601"},
				ev,
				"Replace `AnyUrl` with `AnyHttpUrl` / explicit `urlparse(uri).scheme in {\"https\", \"http\"}` validation on both DCR registration and authorization redirect responses.",
				"将 `AnyUrl` 替换为 `AnyHttpUrl` 并在 DCR 注册与授权跳转前强制校验 `scheme in {\"https\", \"http\"}`。",
				line,
			)
		} else if loc := reOAuthSPALocationSink.FindStringIndex(active); loc != nil {
			line := lineNumber(content, loc[0])
			ev := strings.TrimSpace(content[loc[0]:loc[1]])
			add(
				"TRICUT-TRANS-005",
				"OAuth Consent UI Passes Unvalidated `redirect_url` Into `window.location.replace()` (`javascript:` XSS)",
				"OAuth 授权前端未校验协议即把 `redirect_url` 传入 `window.location.replace()`（`javascript:` XSS）",
				"Passing a server-returned OAuth `redirect_url` directly into `window.location.replace()` or `assign()` without validating `new URL(url).protocol` against `http:`/`https:` enables same-origin JavaScript execution whenever DCR accepts non-HTTP redirect schemes.",
				"将 OAuth 返回的 `redirect_url` 未经 `new URL(url).protocol` 校验直接送入 `window.location.replace()` / `assign()`，当 DCR 允许非 HTTP 协议时可直接触发同源 XSS 窃取会话。",
				model.SeverityCritical, 9.1,
				[]string{"ASI03"}, []string{"CWE-79", "CWE-601"},
				ev,
				"Parse `redirect_url` with `new URL(...)` before navigation and reject any scheme outside `[\"https:\", \"http:\"]`.",
				"在跳转前使用 `new URL(...)` 解析 `redirect_url` 并严格拒绝 `https:`/`http:` 之外的任意协议。",
				line,
			)
		}
	}

	return out
}

func detectCORSWildcardCredsOrDisabledRebind(active string) (int, string) {
	if loc := reRawWildcardCORSHeader.FindStringIndex(active); loc != nil {
		return loc[0], strings.TrimSpace(active[loc[0]:loc[1]])
	}
	// Multi-line Python CORSMiddleware(...) inspection (handles `allow_origins=var or ["*"]` and default `var = ["*"]`).
	for _, loc := range rePyCORSMiddlewareCall.FindAllStringIndex(active, -1) {
		parenIdx := strings.IndexByte(active[loc[0]:], '(')
		if parenIdx < 0 {
			continue
		}
		block := extractBalancedParens(active, loc[0]+parenIdx, 600)
		if !rePyAllowCredsTrue.MatchString(block) {
			continue
		}
		if hasWildcardPyOrigins(block, active) {
			return loc[0], compactWhitespace(block)
		}
	}
	// Multi-line JS/TS cors({ ... }) inspection
	for _, loc := range reJSCORSCall.FindAllStringIndex(active, -1) {
		block := extractBalancedParens(active, loc[1]-1, 450)
		if reJSOriginWild.MatchString(block) && reJSCredsTrue.MatchString(block) {
			return loc[0], compactWhitespace(block)
		}
	}
	// Disabled DNS rebinding / check_origin=False: exempt when mandatory cookie-free Bearer/API-key auth
	// or a custom Host/Origin guard middleware is enforced, or when disabled strictly inside an explicit
	// 0.0.0.0/:: non-loopback branch while loopback enables protection.
	if loc := reDisabledDNSRebind.FindStringIndex(active); loc != nil {
		hasMandatoryBearerNoCookie := reAuthPresent.MatchString(active) && !reCookieAuthHint.MatchString(active)
		hasCustomGuard := reCustomOriginHostGuard.MatchString(active)
		isScopedWildcardBranch := reWildcardHostBranch.MatchString(active) && reEnabledDNSRebind.MatchString(active)
		if !hasMandatoryBearerNoCookie && !hasCustomGuard && !isScopedWildcardBranch {
			return loc[0], strings.TrimSpace(active[loc[0]:loc[1]])
		}
	}
	return -1, ""
}

func detectWildcardCORSOnly(active string) (int, string) {
	for _, loc := range rePyCORSMiddlewareCall.FindAllStringIndex(active, -1) {
		parenIdx := strings.IndexByte(active[loc[0]:], '(')
		if parenIdx < 0 {
			continue
		}
		block := extractBalancedParens(active, loc[0]+parenIdx, 600)
		if hasWildcardPyOrigins(block, active) {
			return loc[0], compactWhitespace(block)
		}
	}
	for _, loc := range reJSCORSCall.FindAllStringIndex(active, -1) {
		block := extractBalancedParens(active, loc[1]-1, 450)
		if reJSOriginWild.MatchString(block) {
			return loc[0], compactWhitespace(block)
		}
	}
	return -1, ""
}

func hasWildcardPyOrigins(block, fullActive string) bool {
	if rePyAllowOriginsWild.MatchString(block) {
		return true
	}
	if m := rePyAllowOriginsVar.FindStringSubmatch(block); len(m) >= 2 {
		varName := m[1]
		if varName != "" && varName != "None" && varName != "False" && varName != "True" {
			return hasPyWildcardDefault(fullActive, varName)
		}
	}
	return false
}

// hasPyWildcardDefault scans fullActive for assignments or annotated parameter defaults of `varName`
// equal to `["*"]` / `['*']`, cleanly balancing arbitrarily nested Python type annotations such as
// `cors_allow_origins: Annotated[Optional[List[str]], typer.Option(...)] = ["*"]`.
func hasPyWildcardDefault(src, varName string) bool {
	reVar := regexp.MustCompile(`\b` + regexp.QuoteMeta(varName) + `\b`)
	reWildRHS := regexp.MustCompile(`^\s*\[\s*["']\*["']\s*\]`)
	for _, loc := range reVar.FindAllStringIndex(src, -1) {
		pos := loc[1]
		limit := pos + 360
		if limit > len(src) {
			limit = len(src)
		}
		// Skip whitespace
		for pos < limit && (src[pos] == ' ' || src[pos] == '\t') {
			pos++
		}
		// Optional type annotation `: ...` with balanced brackets/parens
		if pos < limit && src[pos] == ':' {
			pos++
			bracketDepth, parenDepth := 0, 0
			var quote byte
			for pos < limit {
				c := src[pos]
				if quote != 0 {
					if c == '\\' && pos+1 < limit {
						pos += 2
						continue
					}
					if c == quote {
						quote = 0
					}
					pos++
					continue
				}
				if c == '"' || c == '\'' {
					quote = c
					pos++
					continue
				}
				if c == '[' {
					bracketDepth++
				} else if c == ']' && bracketDepth > 0 {
					bracketDepth--
				} else if c == '(' {
					parenDepth++
				} else if c == ')' && parenDepth > 0 {
					parenDepth--
				} else if c == '=' && bracketDepth == 0 && parenDepth == 0 {
					break
				} else if (c == ',' || c == '\n') && bracketDepth == 0 && parenDepth == 0 {
					break
				}
				pos++
			}
		}
		// Check for `=` (not `==`) followed by `["*"]`
		if pos < limit && src[pos] == '=' && (pos+1 >= limit || src[pos+1] != '=') {
			rhsEnd := pos + 32
			if rhsEnd > len(src) {
				rhsEnd = len(src)
			}
			if reWildRHS.MatchString(src[pos+1 : rhsEnd]) {
				return true
			}
		}
	}
	return false
}

func extractBalancedParens(s string, openIdx, maxLen int) string {
	if openIdx < 0 || openIdx >= len(s) || s[openIdx] != '(' {
		return ""
	}
	limit := openIdx + maxLen
	if limit > len(s) {
		limit = len(s)
	}
	depth := 0
	var quote byte
	for i := openIdx; i < limit; i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' && i+1 < limit {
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
		if c == '(' {
			depth++
		} else if c == ')' {
			depth--
			if depth == 0 {
				return s[openIdx : i+1]
			}
		}
	}
	return s[openIdx:limit]
}

func maskCommentsPreservingNewlines(s string, isPy bool) string {
	b := []byte(s)
	n := len(b)
	var quote byte
	for i := 0; i < n; i++ {
		c := b[i]
		if isPy && quote == 0 && i+2 < n && ((c == '"' && b[i+1] == '"' && b[i+2] == '"') || (c == '\'' && b[i+1] == '\'' && b[i+2] == '\'')) {
			q := c
			i += 3
			for i < n {
				if b[i] == '\\' && i+1 < n {
					if b[i] != '\n' {
						b[i] = ' '
					}
					if b[i+1] != '\n' {
						b[i+1] = ' '
					}
					i += 2
					continue
				}
				if i+2 < n && b[i] == q && b[i+1] == q && b[i+2] == q {
					i += 2
					break
				}
				if b[i] != '\n' {
					b[i] = ' '
				}
				i++
			}
			continue
		}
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
		if c == '"' || c == '\'' || (!isPy && c == '`') {
			quote = c
			continue
		}
		if isPy && c == '#' {
			for i < n && b[i] != '\n' {
				b[i] = ' '
				i++
			}
			continue
		}
		if !isPy && c == '/' && i+1 < n && b[i+1] == '/' {
			if i > 0 && b[i-1] == ':' {
				continue
			}
			for i < n && b[i] != '\n' {
				b[i] = ' '
				i++
			}
			continue
		}
		if !isPy && c == '/' && i+1 < n && b[i+1] == '*' {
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

func compactWhitespace(s string) string {
	return strings.Join(strings.Fields(s), " ")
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
