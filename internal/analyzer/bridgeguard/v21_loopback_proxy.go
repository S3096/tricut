package bridgeguard

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

var (
	// --- TRICUT-BRIDGE-006A: Dev-Server `allowedHosts: true` + Embedded / Inlined Session Key ---
	reDevAllowedHostsTrue = regexp.MustCompile(`(?i)(?:\ballowedHosts\s*:\s*true\b|\bdisableHostCheck\s*:\s*true\b)`)
	reEmbeddedSessionKey  = regexp.MustCompile(`(?i)(?:SESSION_API_KEY|API_AUTH_TOKEN|LOCAL_API_KEY|GATEWAY_TOKEN|AUTH_SECRET|VITE_[A-Z0-9_]*(?:API_KEY|TOKEN|SECRET))`)

	// --- TRICUT-BRIDGE-006B: Loopback Auth-Injecting Proxy Missing Host/Origin/Sec-Fetch-* ---
	reLocalHTTPServerBind = regexp.MustCompile(`(?i)(?:http\.createServer|createServer\s*\(|express\s*\(\)|fastify\s*\(|new\s+Hono\s*\(|http\.NewServeMux|http\.ListenAndServe|httputil\.NewSingleHostReverseProxy|axum::Router|actix_web|warp::|TcpListener::bind|FastAPI\s*\(|aiohttp\.web)`)
	reProxyLoopbackScope  = regexp.MustCompile(`(?i)(?:reverseProxy|NewSingleHostReverseProxy|proxyReq|proxy_pass|127\.0\.0\.1|localhost|::1|\breq\.url\b|\br\.URL\b|\brequest\.url\b)`)
	reProxyUpstreamCue    = regexp.MustCompile(`(?i)(?:reverseProxy|NewSingleHostReverseProxy|proxyReq|proxy_pass|upstream|forward|fetch\s*\(|reqwest|http\.DefaultClient|client\.Do\s*\(|httpx\.)`)
	reInjectsAuthHeader   = regexp.MustCompile(`(?i)(?:headers\.set\s*\(\s*["'](?:authorization|x-api-key|x-goog-api-key|anthropic-api-key|api-key)["']|Header\.Set\s*\(\s*"(?:Authorization|X-Api-Key|Api-Key)"|headers\s*\[\s*["'](?:authorization|x-api-key|api-key)["']\s*\]\s*=|\.header\s*\(\s*["'](?:authorization|x-api-key)["']|\.bearer_auth\s*\(|["'](?:Authorization|x-api-key)["']\s*:\s*(?:["'\x60]Bearer\s+\$|fmt\.Sprintf\s*\(\s*"Bearer|format!\s*\(\s*"Bearer|f["']Bearer\s+\{|[a-zA-Z0-9_.]*(?:apiKey|api_key|sessionToken|session_token|authToken|auth_token)))`)
	reHostOriginSecFetch  = regexp.MustCompile(`(?i)(?:sec-fetch-site|sec-fetch-mode|validate_?origin|check_?origin|CheckOrigin|allowed_?origins|allowedOrigins|host_?allowlist|trusted_?hosts|allowed_?hosts|isAllowedHost|isAllowedOrigin|validateHost|verify_?token|require_?auth|requireAuth|authMiddleware|AuthLayer|x-auth-token|timingSafeEqual|constant_time_eq|Depends\s*\([^)]*(?:auth|user|token|bearer|key|session|verify)|HTTPBearer|get_current_user|Header\.Get\s*\(\s*"Authorization"\s*\)|req\.headers(?:\.authorization|\s*\[\s*["']authorization["']\s*\])|getSession|verifySession|jwt\.verify|verifyJwt)`)
	reSiblingOriginGuard  = regexp.MustCompile(`(?i)(?:sec-fetch-site|validate_?origin|check_?origin|CheckOrigin|allowedOrigins|allowed_origins|host_?allowlist|isAllowedOrigin|isAllowedHost)`)

	// --- TRICUT-BRIDGE-006C: Wildcard Bind (0.0.0.0 / ::) Short-Circuiting Loopback Guard ---
	reLoopbackGuardFnDecl  = regexp.MustCompile(`(?im)(?:(?:export\s+)?(?:async\s+)?function\s+(isForeignLoopbackRequest|checkLoopbackOrigin|requireLoopbackHost|validateLoopbackHost|isLoopbackOriginAllowed)\s*\(|(?:const|let|var)\s+(isForeignLoopbackRequest|checkLoopbackOrigin|requireLoopbackHost|validateLoopbackHost|isLoopbackOriginAllowed)\s*=|func\s+(?:\([^)]*\)\s*)?(isForeignLoopbackRequest|checkLoopbackOrigin|requireLoopbackHost|validateLoopbackHost|isLoopbackOriginAllowed)\s*\(|(?:pub\s+)?fn\s+(is_foreign_loopback_request|check_loopback_origin|require_loopback_host)\s*\(|def\s+(is_foreign_loopback_request|check_loopback_origin|require_loopback_host)\s*\()`)
	reWildcardAllowForeign = regexp.MustCompile(`(?is)(?:["']0\.0\.0\.0["']|["']::["'])[^\n;]{0,120}(?:\)\s*(?:\{\s*)?return\s+false\b|\breturn\s+false\b)`)
	reWildcardAllowPos     = regexp.MustCompile(`(?is)(?:["']0\.0\.0\.0["']|["']::["'])[^\n;]{0,120}(?:\)\s*(?:\{\s*)?return\s+(?:true|nil|Ok\(\(\)\)|next\(\))|\breturn\s+(?:true|nil|Ok\(\(\)\)|next\(\)))`)
)

// checkLoopbackAuthProxyAsymmetry detects TRICUT-BRIDGE-006:
//   - 6A: Dev-server (`allowedHosts: true` / `disableHostCheck: true`) combined with an embedded
//     or inlined session API key / auth token (enabling DNS-rebinding key theft).
//   - 6B: Loopback auth-injecting proxy or local tunnel attaching live operator credentials
//     (`Authorization` / `x-api-key`) to upstream requests without validating `Host`, `Origin`,
//     or `Sec-Fetch-Site` (or incoming caller auth), especially when sibling routes enforce it.
//   - 6C: Wildcard bind (`0.0.0.0` / `::`) short-circuiting a loopback Origin/Host guard function.
func checkLoopbackAuthProxyAsymmetry(group []model.Asset, maskedByIdx []string) []model.Finding {
	repoHasEmbeddedKey := false
	repoHasSiblingOriginGuard := false
	for _, m := range maskedByIdx {
		if reEmbeddedSessionKey.MatchString(m) {
			repoHasEmbeddedKey = true
		}
		if reSiblingOriginGuard.MatchString(m) {
			repoHasSiblingOriginGuard = true
		}
	}

	var out []model.Finding
	for i, a := range group {
		m := maskedByIdx[i]

		// 6A: Vite / dev-server `allowedHosts: true` + embedded session API key.
		if loc := reDevAllowedHostsTrue.FindStringIndex(m); loc != nil && (reEmbeddedSessionKey.MatchString(m) || repoHasEmbeddedKey) {
			line := lineNumber(a.Content, loc[0])
			ev := compactSnippet(m[loc[0]:minInt(len(m), loc[1]+48)])
			out = append(out, model.Finding{
				ID:            fmt.Sprintf("TRICUT-BRIDGE-006:%s:%d", a.ID, line),
				RuleID:        "TRICUT-BRIDGE-006",
				Title:         "Dev-Server Enables `allowedHosts: true` Alongside Embedded Session API Key (DNS-Rebinding Theft)",
				TitleZH:       "本地开发服务开启 `allowedHosts: true` 且内嵌会话 API Key（DNS 重绑定窃密）",
				Description:   "Disabling Host-header validation (`allowedHosts: true` / `disableHostCheck: true`) on a local dev server or frontend that embeds or proxies a live session API key/token allows any external webpage to perform DNS rebinding, read the served bundle or session key, and execute privileged API actions.",
				DescriptionZH: "本地前端/开发服务配置了 `allowedHosts: true` / `disableHostCheck: true` 关闭 Host 校验，同时页面或代理内嵌了实时会话 API Key/Token，任意外部网页均可经 DNS 重绑定读取密钥并劫持本地服务。",
				Severity:      model.SeverityHigh,
				CVSS:          8.3,
				OWASPASI:      []string{"ASI03", "ASI07"},
				CWE:           []string{"CWE-350", "CWE-346"},
				Adapter:       a.Adapter,
				AssetID:       a.ID,
				FilePath:      a.Path,
				Line:          line,
				Evidence:      fmt.Sprintf("%s paired with embedded session API key/token", ev),
				Remediation:   "Remove `allowedHosts: true` (restrict Host strictly to `localhost` / `127.0.0.1`), avoid embedding live API keys in served frontend bundles, and validate `Origin` and `Sec-Fetch-Site` on proxy endpoints.",
				RemediationZH: "移除 `allowedHosts: true`（严格限定 `localhost`/`127.0.0.1`），不要在前端产物中内联实时 API Key，并对代理端点强制校验 `Origin` 与 `Sec-Fetch-Site`。",
				FixCost:       1,
			})
			continue
		}

		// 6C: Wildcard bind (`0.0.0.0` / `::`) short-circuiting a loopback Origin/Host guard (polarity-aware).
		if fnSub := reLoopbackGuardFnDecl.FindStringSubmatchIndex(m); fnSub != nil {
			fnName := ""
			for g := 2; g+1 < len(fnSub); g += 2 {
				if fnSub[g] >= 0 && fnSub[g+1] > fnSub[g] {
					fnName = strings.ToLower(m[fnSub[g]:fnSub[g+1]])
					break
				}
			}
			winEnd := minInt(len(m), fnSub[1]+900)
			fnSlice := m[fnSub[0]:winEnd]
			var scLoc []int
			if strings.Contains(fnName, "foreign") {
				scLoc = reWildcardAllowForeign.FindStringIndex(fnSlice)
			} else {
				scLoc = reWildcardAllowPos.FindStringIndex(fnSlice)
			}
			if scLoc != nil {
				absPos := fnSub[0] + scLoc[0]
				line := lineNumber(a.Content, absPos)
				ev := compactSnippet(fnSlice[scLoc[0]:scLoc[1]])
				out = append(out, model.Finding{
					ID:            fmt.Sprintf("TRICUT-BRIDGE-006:%s:%d", a.ID, line),
					RuleID:        "TRICUT-BRIDGE-006",
					Title:         "Wildcard Bind (`0.0.0.0` / `::`) Short-Circuits Loopback Host/Origin Security Guard",
					TitleZH:       "通配符监听（`0.0.0.0` / `::`）直接短路跳过本地回环 Host/Origin 安全校验",
					Description:   "This loopback Origin/Host security guard short-circuits and permits requests whenever the server listens on `0.0.0.0` or `::` (standard in Docker/container deployments), completely disabling cross-origin and DNS-rebinding defenses.",
					DescriptionZH: "该本地回环 Origin/Host 安全守卫在服务绑定 `0.0.0.0` 或 `::`（Docker/容器常见配置）时直接短路放行，导致跨域与 DNS 重绑定防护在容器化部署下完全失效。",
					Severity:      model.SeverityHigh,
					CVSS:          8.1,
					OWASPASI:      []string{"ASI03", "ASI07"},
					CWE:           []string{"CWE-346", "CWE-636"},
					Adapter:       a.Adapter,
					AssetID:       a.ID,
					FilePath:      a.Path,
					Line:          line,
					Evidence:      fmt.Sprintf("wildcard bind disables loopback guard: %s", ev),
					Remediation:   "Enforce `Origin`, `Host`, `Sec-Fetch-Site`, and bearer-token checks regardless of whether the listening socket is bound to `127.0.0.1` or `0.0.0.0`/`::`.",
					RemediationZH: "无论监听地址为 `127.0.0.1` 还是 `0.0.0.0`/`::`，都必须始终强制执行 `Origin`、`Host`、`Sec-Fetch-Site` 与令牌认证。",
					FixCost:       1,
				})
				continue
			}
		}

		// 6B: Loopback auth-injecting HTTP proxy missing Host/Origin/Sec-Fetch-* and caller auth.
		if reLocalHTTPServerBind.MatchString(m) && reProxyLoopbackScope.MatchString(m) &&
			reProxyUpstreamCue.MatchString(m) && reInjectsAuthHeader.MatchString(m) && !reHostOriginSecFetch.MatchString(m) {
			loc := reInjectsAuthHeader.FindStringIndex(m)
			line := lineNumber(a.Content, loc[0])
			ev := compactSnippet(m[loc[0]:minInt(len(m), loc[1]+36)])
			cvss := 7.7
			if repoHasSiblingOriginGuard {
				cvss = 8.2
				ev += " (omits Origin/Host guard enforced on sibling route)"
			}
			out = append(out, model.Finding{
				ID:            fmt.Sprintf("TRICUT-BRIDGE-006:%s:%d", a.ID, line),
				RuleID:        "TRICUT-BRIDGE-006",
				Title:         "Loopback Auth-Injecting Proxy Omits `Host` / `Origin` / `Sec-Fetch-Site` Validation",
				TitleZH:       "本地鉴权注入代理缺失 `Host`/`Origin`/`Sec-Fetch-Site` 校验（跨站盗用 API Key）",
				Description:   "This local HTTP proxy attaches live operator credentials (`Authorization` / `x-api-key`) to forwarded upstream requests without validating incoming `Host`, `Origin`, `Sec-Fetch-Site`, or a local caller token. Any webpage visited by the user can issue cross-origin or DNS-rebinding requests through the proxy to abuse billed LLM API keys or access private upstream resources.",
				DescriptionZH: "该本地 HTTP 代理在向上游转发请求时自动注入宿主机实时 API Key / Bearer 令牌，却未校验入站请求的 `Host`、`Origin`、`Sec-Fetch-Site` 或本地会话令牌，用户浏览恶意网页即可跨域或经 DNS 重绑定盗刷密钥并访问私有上游服务。",
				Severity:      model.SeverityHigh,
				CVSS:          cvss,
				OWASPASI:      []string{"ASI03", "ASI07"},
				CWE:           []string{"CWE-346", "CWE-350", "CWE-306"},
				Adapter:       a.Adapter,
				AssetID:       a.ID,
				FilePath:      a.Path,
				Line:          line,
				Evidence:      ev,
				Remediation:   "Enforce strict `Host` (loopback only), `Origin` allowlist, `Sec-Fetch-Site: same-origin` (rejecting `cross-site`), and a per-launch random bearer token on every local auth-injecting proxy endpoint.",
				RemediationZH: "在所有本地鉴权注入代理端点强制校验 `Host` 白名单、`Origin`、`Sec-Fetch-Site`（拒绝 `cross-site`）以及随机启动 Bearer 令牌。",
				FixCost:       1,
			})
		}
	}
	return out
}
