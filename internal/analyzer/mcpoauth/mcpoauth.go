package mcpoauth

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

var (
	reOAuthContext = regexp.MustCompile(`(?i)(?:oauth|oidc|authorization_endpoint|token_endpoint|redirect_uri|code_challenge|pkce|token_passthrough|access_token|protected-resource|mcp-auth|grant_type|client_credentials|authorization_code)`)

	// TRICUT-OAUTH-001: OAuth 2.1 violations (disabled PKCE, plain challenge, implicit/password grant, bearer token in query string)
	rePKCEDisabled      = regexp.MustCompile(`(?i)(?:["']?(?:pkce|require_?pkce|use_?pkce|enable_?pkce)["']?\s*[:=]\s*false|code_challenge_method["']?\s*[:=]\s*["']plain["']|grant_types?_supported["']?\s*[:=]\s*\[[^\]]*["'](?:implicit|password)["']|grant_type["']?\s*[:=]\s*["'](?:implicit|password)["']|[?&](?:access_token|bearer_token|oauth_token)=[^&\s"']+)`)
	reVendorQueryAPIURL = regexp.MustCompile(`(?i)(?:qyapi\.weixin\.qq\.com|api\.weixin\.qq\.com|oapi\.dingtalk\.com|open\.feishu\.cn|graph\.facebook\.com|api\.telegram\.org)`)
	// TRICUT-OAUTH-002: Wildcard or plaintext non-loopback redirect_uri / open unauthenticated DCR
	reInsecureRedirect  = regexp.MustCompile(`(?i)(?:redirect_uris?["']?\s*[:=]\s*(?:\[\s*)?["'](?:\*|https?://\*|http://(?:0\.0\.0\.0|[a-z0-9.-]+\.[a-z]{2,}))|allow_any_redirect["']?\s*[:=]\s*true|dynamic_client_registration_auth["']?\s*[:=]\s*["']none["'])`)
	// TRICUT-OAUTH-003: Forbidden Token Passthrough / Confused Deputy & missing RFC 8707 audience validation
	reTokenPassthrough  = regexp.MustCompile(`(?i)(?:token_?passthrough["']?\s*[:=]\s*true|forward_?(?:auth|authorization)_?header["']?\s*[:=]\s*true|pass_?through_?token["']?\s*[:=]\s*true|skip_?(?:aud|audience|resource)_?(?:check|validation|verify)["']?\s*[:=]\s*true|verify_?audience["']?\s*[:=]\s*false|headers\[["']Authorization["']\]\s*=\s*(?:req|request)\.headers\[["']authorization["']\])`)
	// TRICUT-OAUTH-004: Overbroad wildcard or admin OAuth scopes on MCP server/client config
	reWildcardScope     = regexp.MustCompile(`(?i)\b(?:oauth_?scopes?|scopes?_supported|scope)["']?\s*[:=]\s*(?:\[\s*)?["'](?:\*|admin:\*|write:\*|all|full_access|root)["']`)
)

// Analyze inspects MCP server configs, agent configs, and MCP server source code for
// violations of the 2025-2026 MCP Authorization Specification (OAuth 2.1, mandatory PKCE S256,
// RFC 8707 Resource Indicators, DCR redirect validation, and Confused Deputy token passthrough).
func Analyze(asset model.Asset) []model.Finding {
	content := asset.Content
	if strings.TrimSpace(content) == "" {
		return nil
	}
	// Strictly require OAuth/MCP auth context to maintain 0.0% false positive rate on unrelated files.
	if !reOAuthContext.MatchString(content) {
		return nil
	}
	// Limit to relevant asset kinds (MCP servers, configs, skills/code, workflows, containers).
	switch asset.Kind {
	case model.AssetMCPServer, model.AssetMCPTool, model.AssetConfig, model.AssetWorkflow, model.AssetSkill, model.AssetContainer:
	default:
		return nil
	}

	var out []model.Finding
	add := func(ruleID, title, titleZH, desc, descZH string, sev model.Severity, cvss float64, asi, cwe []string, ev, rem, remZH, fixID string, line int) {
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
			AutoFixID:     fixID,
			FixCost:       1,
			References: []string{
				"https://modelcontextprotocol.io/specification/draft/basic/authorization",
				"https://datatracker.ietf.org/doc/html/rfc8707",
			},
		})
	}

	for _, loc := range rePKCEDisabled.FindAllStringIndex(content, -1) {
		ev := strings.TrimSpace(content[loc[0]:loc[1]])
		// Exempt fixed third-party IM/SaaS REST APIs whose upstream specification mandates ?access_token= in client URLs.
		if strings.HasPrefix(ev, "?") || strings.HasPrefix(ev, "&") {
			lineStart := strings.LastIndex(content[:loc[0]], "\n") + 1
			lineEnd := strings.Index(content[loc[1]:], "\n")
			if lineEnd < 0 {
				lineEnd = len(content)
			} else {
				lineEnd += loc[1]
			}
			if reVendorQueryAPIURL.MatchString(content[lineStart:lineEnd]) {
				continue
			}
		}
		line := lineNumber(content, loc[0])
		add(
			"TRICUT-OAUTH-001",
			"MCP OAuth 2.1 Violation: Missing PKCE S256, Legacy Grant, or Query-String Bearer Token",
			"MCP OAuth 2.1 违规：禁用 PKCE S256、使用遗留授权模式或在 URL 查询参数传递令牌",
			"The MCP Authorization Specification mandates OAuth 2.1 with PKCE (S256) and forbids legacy implicit/password grants or bearer tokens in URL query parameters to prevent authorization code interception and log leakage.",
			"MCP 授权规范强制要求 OAuth 2.1 与 PKCE（S256），严禁使用 implicit/password 遗留授权或在 URL 查询参数中携带 Bearer Token，以防授权码劫持与日志泄密。",
			model.SeverityHigh, 8.2,
			[]string{"ASI03", "ASI07"}, []string{"CWE-287", "CWE-598"},
			ev,
			"Enforce OAuth 2.1 authorization_code flow with PKCE S256 and transmit tokens strictly via the HTTP Authorization header.",
			"强制启用 OAuth 2.1 authorization_code + PKCE S256，并仅通过 HTTP Authorization 请求头传递令牌。",
			"oauth-enable-pkce",
			line,
		)
		break
	}

	if loc := reInsecureRedirect.FindStringIndex(content); loc != nil {
		line := lineNumber(content, loc[0])
		ev := strings.TrimSpace(content[loc[0]:loc[1]])
		add(
			"TRICUT-OAUTH-002",
			"MCP OAuth Insecure Redirect URI or Unauthenticated Dynamic Client Registration (DCR)",
			"MCP OAuth 不安全回调地址（Redirect URI）或无鉴权动态客户端注册（DCR）",
			"Wildcard or plaintext non-loopback redirect URIs and open unauthenticated DCR endpoints allow malicious third-party clients to hijack authorization codes and impersonate trusted AI agents.",
			"通配符或明文非本地回调地址（Redirect URI）以及无鉴权 DCR 端点会导致恶意客户端劫持授权码并冒充受信任 AI 智能体。",
			model.SeverityCritical, 9.0,
			[]string{"ASI07", "ASI03"}, []string{"CWE-601", "CWE-346"},
			ev,
			"Require exact HTTPS (or loopback 127.0.0.1) redirect_uri matching and authenticate Dynamic Client Registration.",
			"对 redirect_uri 强制执行精确 HTTPS（或 127.0.0.1 本地回环）匹配，并为 DCR 动态注册开启鉴权。",
			"",
			line,
		)
	}

	if loc := reTokenPassthrough.FindStringIndex(content); loc != nil {
		line := lineNumber(content, loc[0])
		ev := strings.TrimSpace(content[loc[0]:loc[1]])
		add(
			"TRICUT-OAUTH-003",
			"MCP Confused Deputy: Forbidden Token Passthrough or Disabled RFC 8707 Audience Check",
			"MCP 混淆代理人风险：违规透传令牌（Token Passthrough）或关闭 RFC 8707 受众校验",
			"Forwarding an incoming MCP access token directly to downstream APIs or skipping RFC 8707 resource/audience (`aud`) validation enables cross-server token replay and Confused Deputy privilege escalation.",
			"将发给 MCP 服务器的访问令牌直接透传给下游第三方 API，或跳过 RFC 8707 resource/audience（aud）校验，会引发跨服务令牌重放与混淆代理人越权攻击。",
			model.SeverityCritical, 9.3,
			[]string{"ASI03", "ASI07"}, []string{"CWE-441", "CWE-287"},
			ev,
			"Disable token_passthrough, validate the RFC 8707 `resource`/`aud` claim strictly for this MCP server, and exchange scoped downstream tokens separately.",
			"关闭 token_passthrough，严格校验 RFC 8707 `resource`/`aud` 受众声明，并为下游 API 单独申请最小权限令牌。",
			"oauth-enable-pkce",
			line,
		)
	}

	for _, loc := range reWildcardScope.FindAllStringIndex(content, -1) {
		lineStart := strings.LastIndex(content[:loc[0]], "\n") + 1
		lineEnd := strings.Index(content[loc[1]:], "\n")
		if lineEnd < 0 {
			lineEnd = len(content)
		} else {
			lineEnd += loc[1]
		}
		lineText := strings.TrimSpace(content[lineStart:lineEnd])
		// Skip comments and TypeScript union parameter signatures like `invalidateCredentials(scope: 'all' | 'client' | 'tokens')`.
		if strings.HasPrefix(lineText, "//") || strings.HasPrefix(lineText, "#") || strings.HasPrefix(lineText, "*") ||
			strings.Contains(lineText, "'all' |") || strings.Contains(lineText, `"all" |`) ||
			strings.Contains(strings.ToLower(lineText), "invalidatecredentials") {
			continue
		}
		line := lineNumber(content, loc[0])
		ev := strings.TrimSpace(content[loc[0]:loc[1]])
		add(
			"TRICUT-OAUTH-004",
			"Overbroad Wildcard / Admin OAuth Scope Granted to MCP Server",
			"向 MCP 服务授予通配符或管理员级过宽 OAuth Scope 权限",
			"Granting wildcard (`*`, `admin:*`, `full_access`) OAuth scopes violates least privilege and dramatically amplifies blast radius when prompt injection hijacks a single MCP tool.",
			"向 MCP 服务授予通配符（`*`、`admin:*`、`full_access`）OAuth 权限违背最小权限原则，一旦单个工具遭提示词注入将导致横向爆炸半径失控。",
			model.SeverityHigh, 7.9,
			[]string{"ASI02", "ASI03"}, []string{"CWE-250", "CWE-269"},
			ev,
			"Replace wildcard/admin scopes with minimal read-only or resource-scoped OAuth permissions.",
			"将通配符/管理员级 Scope 收敛为最小只读或按资源隔离的 OAuth 权限。",
			"",
			line,
		)
		break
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
