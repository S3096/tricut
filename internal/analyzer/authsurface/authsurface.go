package authsurface

import (
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/S3096/tricut/internal/model"
	"github.com/S3096/tricut/internal/sourcemask"
)

var (
	// --- Variant A: FastAPI Raw Identity Header Auth Bypass ---
	reFastAPIDependsAuth = regexp.MustCompile(`(?i)Depends\s*\(\s*(get_current_user[a-zA-Z0-9_]*|require_auth[a-zA-Z0-9_]*|verify_user[a-zA-Z0-9_]*)\s*\)`)
	reFastAPIRouterDep   = regexp.MustCompile(`(?is)APIRouter\s*\([^)]{0,320}\bdependencies\s*=\s*\[[^\]]*Depends\s*\(`)
	reFastAPIRouteDec    = regexp.MustCompile(`(?im)@(?:app|router)\.(?:get|post|put|patch|delete)\s*\(\s*["']([^"']+)["']`)
	reRawIdentityHeader  = regexp.MustCompile(`(?i)(?:Header\s*\([^)]*alias\s*=\s*["']X-User-I[dD]["']|x_user_id\s*:\s*[^=\n]*=\s*Header\s*\(|request\.headers\.get\s*\(\s*["']x-user-id["']\s*\))`)
	reRawHeaderAssigned  = regexp.MustCompile(`(?is)(?:\b(?:user_id|uid|current_user|owner_id)\s*=\s*(?:x_user_id|raw_user_id|user_id_header|raw_header|request\.headers\.get\s*\(\s*["']x-user-id["']\s*\))|\breturn\s+[^\n]*\bx_user_id\b)`)
	reDynamicAuthVerify  = regexp.MustCompile(`(?i)(?:verify_user_header|hmac\.compare_digest|verify_signature|validate_gateway_sig)`)

	// --- Variant B: Spring MVC Partial-Prefix Interceptor Gap ---
	reSpringSecurityBean    = regexp.MustCompile(`(?i)(?:SecurityFilterChain|WebSecurityConfigurerAdapter|@EnableWebSecurity)`)
	reSpringInterceptorDecl = regexp.MustCompile(`addInterceptors\s*\([^)]*InterceptorRegistry[^)]*\)\s*\{`)
	reSpringAddInterceptor  = regexp.MustCompile(`(?i)addInterceptor\s*\(([^)]+)\)`)
	reSpringAuthInterName   = regexp.MustCompile(`(?i)(?:auth|security|jwt|token|session|login|user|rbac|perm|console)`)
	reSpringAddPathPatterns = regexp.MustCompile(`addPathPatterns\s*\(([^)]+)\)`)
	reSpringRestController  = regexp.MustCompile(`@RestController\b`)
	reSpringClassReqMapping = regexp.MustCompile(`@RequestMapping\s*\(\s*(?:(?:value|path)\s*=\s*)?(?:\{\s*)?"([^"]+)"`)
	reSpringMethodMapping   = regexp.MustCompile(`@(?:Post|Put|Delete|Patch|Get|Request)Mapping\s*\(\s*(?:(?:value|path)\s*=\s*)?(?:\{\s*)?"([^"]+)"`)
	reSpringPublicRoute     = regexp.MustCompile(`(?i)^/(?:health|ready|live|actuator|login|logout|auth|oauth|oauth2|callback|public|swagger|v3/api-docs|error)(?:/|$)`)
	reSpringStringLit       = regexp.MustCompile(`"([^"]+)"`)

	// --- Variant C: Go Proxy-Wasm Panic-to-Continue Fail-Open ---
	reProxyWasmUnnamedAction = regexp.MustCompile(`(?m)^func\s+\([^)]+\)\s+(OnHttpRequestHeaders|OnHttpRequestBody|OnHttpResponseHeaders|OnHttpResponseBody)\s*\([^)]*\)\s+types\.Action\s*\{`)
	reDeferRecoverCall       = regexp.MustCompile(`(?i)\bdefer\s+[a-zA-Z0-9_.*()]*recover[a-zA-Z0-9_]*\s*\(|\bdefer\s+func\s*\(\s*\)\s*\{[\s\S]{0,180}\brecover\s*\(\s*\)`)
	reUncheckedURLParse      = regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)\s*,\s*_\s*:=\s*url\.Parse\s*\(`)
)

// AnalyzeAssets performs cross-route authentication consistency and fail-open filter analysis
// across Python (FastAPI), Java/Kotlin (Spring MVC), and Go (Proxy-Wasm) repositories
// (TRICUT-AUTH-001).
func AnalyzeAssets(assets []model.Asset) []model.Finding {
	if len(assets) == 0 {
		return nil
	}

	groups := map[string][]model.Asset{}
	var groupOrder []string
	for _, a := range assets {
		if strings.TrimSpace(a.Content) == "" {
			continue
		}
		if a.Adapter != "agentcode" && a.Kind != model.AssetWorkflow && a.Kind != model.AssetMCPServer {
			continue
		}
		ext := strings.ToLower(filepath.Ext(a.Path))
		switch ext {
		case ".py", ".java", ".kt", ".go", ".ts", ".tsx", ".js", ".jsx", ".mjs":
		default:
			continue
		}
		key := repoScopeKey(a)
		if _, seen := groups[key]; !seen {
			groupOrder = append(groupOrder, key)
		}
		groups[key] = append(groups[key], a)
	}
	sort.Strings(groupOrder)

	var out []model.Finding
	for _, key := range groupOrder {
		g := groups[key]
		maskedByIdx := make([]string, len(g))
		for i, a := range g {
			ext := strings.ToLower(filepath.Ext(a.Path))
			maskedByIdx[i] = sourcemask.MaskComments(a.Content, ext)
		}
		out = append(out, checkFastAPIRawHeaderBypass(g, maskedByIdx)...)
		out = append(out, checkFastAPIDirectCallDependencyBypass(g, maskedByIdx)...)
		out = append(out, checkSpringPartialInterceptorGap(g, maskedByIdx)...)
		out = append(out, checkGoProxyWasmFailOpen(g, maskedByIdx)...)
		out = append(out, checkGoWebAuthConsistency(g)...)
		out = append(out, checkLoopbackSelfHopAndRPCAuthAsymmetry(g, maskedByIdx)...)
	}
	return out
}

func checkFastAPIRawHeaderBypass(group []model.Asset, maskedByIdx []string) []model.Finding {
	authDepName := ""
	authRouteCount := 0
	for i, a := range group {
		if !strings.EqualFold(filepath.Ext(a.Path), ".py") {
			continue
		}
		matches := reFastAPIDependsAuth.FindAllStringSubmatch(maskedByIdx[i], -1)
		if len(matches) > 0 {
			authRouteCount += len(matches)
			if authDepName == "" && len(matches[0]) >= 2 {
				authDepName = matches[0][1]
			}
		}
	}
	if authDepName == "" || authRouteCount < 1 {
		return nil
	}

	var out []model.Finding
	for i, a := range group {
		if !strings.EqualFold(filepath.Ext(a.Path), ".py") {
			continue
		}
		masked := maskedByIdx[i]
		// Exempt routers enforcing auth globally via APIRouter(dependencies=[Depends(...)]).
		if reFastAPIRouterDep.MatchString(masked) {
			continue
		}
		fileHasAuthDep := reFastAPIDependsAuth.MatchString(masked)
		if !fileHasAuthDep && authRouteCount < 2 {
			continue
		}
		locs := reFastAPIRouteDec.FindAllStringSubmatchIndex(masked, -1)
		for idx, loc := range locs {
			end := len(masked)
			if idx+1 < len(locs) {
				end = locs[idx+1][0]
			}
			if end-loc[0] > 2400 {
				end = loc[0] + 2400
			}
			routeSlice := masked[loc[0]:end]
			routePath := masked[loc[2]:loc[3]]
			if reFastAPIDependsAuth.MatchString(routeSlice) || reDynamicAuthVerify.MatchString(routeSlice) {
				continue
			}
			if reRawIdentityHeader.MatchString(routeSlice) && reRawHeaderAssigned.MatchString(routeSlice) {
				line := lineNumber(a.Content, loc[0])
				out = append(out, model.Finding{
					ID:            fmt.Sprintf("TRICUT-AUTH-001:%s:%d", a.ID, line),
					RuleID:        "TRICUT-AUTH-001",
					Title:         fmt.Sprintf("FastAPI Auth Dependency Bypass: Route `%s` Trusts Raw Identity Header Instead of `Depends(%s)`", routePath, authDepName),
					TitleZH:       fmt.Sprintf("FastAPI 鉴权依赖绕过：路由 `%s` 直接信任未校验身份头，绕过同仓 `Depends(%s)`", routePath, authDepName),
					Description:   fmt.Sprintf("Sibling routes enforce authentication via `Depends(%s)`, yet route `%s` omits the auth dependency and falls back to trusting a caller-supplied raw identity header (such as `X-User-ID`) directly, enabling trivial cross-tenant impersonation and unauthorized file/document access.", authDepName, routePath),
					DescriptionZH: fmt.Sprintf("同仓其他路由均通过 `Depends(%s)` 校验身份，但路由 `%s` 遗漏了鉴权依赖并回退到直接信任请求头中的原始用户标识（如 `X-User-ID`），任意攻击者伪造该请求头即可越权访问他人的工作区或知识库文档。", authDepName, routePath),
					Severity:      model.SeverityHigh,
					CVSS:          8.6,
					OWASPASI:      []string{"ASI03"},
					CWE:           []string{"CWE-287", "CWE-306"},
					Adapter:       a.Adapter,
					AssetID:       a.ID,
					FilePath:      a.Path,
					Line:          line,
					Evidence:      fmt.Sprintf("route %s omits Depends(%s) and falls back to unverified identity header", routePath, authDepName),
					Remediation:   fmt.Sprintf("Attach `Depends(%s)` to `%s` (or strictly verify a signed token without falling back to caller-supplied identity headers).", authDepName, routePath),
					RemediationZH: fmt.Sprintf("为路由 `%s` 补充 `Depends(%s)` 统一鉴权，严禁在缺少签名校验时回退信任外部传入的 `X-User-ID` 请求头。", routePath, authDepName),
					FixCost:       1,
				})
				break
			}
		}
	}
	return out
}

func checkSpringPartialInterceptorGap(group []model.Asset, maskedByIdx []string) []model.Finding {
	var protectedPrefixes []string
	interceptorFile := ""
	for i, a := range group {
		ext := strings.ToLower(filepath.Ext(a.Path))
		if ext != ".java" && ext != ".kt" {
			continue
		}
		masked := maskedByIdx[i]
		if reSpringSecurityBean.MatchString(masked) {
			return nil
		}
		for _, declLoc := range reSpringInterceptorDecl.FindAllStringIndex(masked, -1) {
			braceIdx := declLoc[1] - 1
			endIdx := findMatchingBrace(masked, braceIdx, 4096)
			if endIdx <= braceIdx {
				continue
			}
			methodBody := masked[braceIdx:endIdx]
			// Inspect each individual `addInterceptor(...)` statement so non-auth interceptors
			// (e.g., MetricsInterceptor, LocaleChangeInterceptor) are ignored and default-global
			// auth interceptors (no `addPathPatterns`) are recognized as protecting `/**`.
			for _, stmt := range strings.Split(methodBody, ";") {
				im := reSpringAddInterceptor.FindStringSubmatch(stmt)
				if len(im) < 2 || !reSpringAuthInterName.MatchString(im[1]) {
					continue
				}
				pathMatches := reSpringAddPathPatterns.FindAllStringSubmatch(stmt, -1)
				if len(pathMatches) == 0 {
					// Spring MVC addInterceptor() without addPathPatterns applies globally to /**.
					return nil
				}
				for _, m := range pathMatches {
					if len(m) < 2 {
						continue
					}
					for _, sm := range reSpringStringLit.FindAllStringSubmatch(m[1], -1) {
						if len(sm) >= 2 {
							pat := strings.TrimSpace(sm[1])
							if pat == "/**" || pat == "/*" {
								return nil
							}
							protectedPrefixes = append(protectedPrefixes, pat)
							if interceptorFile == "" {
								interceptorFile = filepath.Base(a.Path)
							}
						}
					}
				}
			}
		}
	}
	if len(protectedPrefixes) == 0 {
		return nil
	}

	var out []model.Finding
	for i, a := range group {
		ext := strings.ToLower(filepath.Ext(a.Path))
		if ext != ".java" && ext != ".kt" {
			continue
		}
		masked := maskedByIdx[i]
		ctrlLoc := reSpringRestController.FindStringIndex(masked)
		if ctrlLoc == nil {
			continue
		}

		// Determine class-level prefix (between @RestController and class body `{`, if present).
		classPrefix := ""
		classOpen := strings.IndexByte(masked[ctrlLoc[0]:], '{')
		headerEnd := len(masked)
		if classOpen > 0 {
			headerEnd = ctrlLoc[0] + classOpen
		}
		classHeader := masked[ctrlLoc[0]:headerEnd]
		if cm := reSpringClassReqMapping.FindStringSubmatch(classHeader); len(cm) >= 2 {
			classPrefix = strings.TrimSpace(cm[1])
		}

		// Collect all concrete routes exposed by this controller (combining classPrefix + every method mapping).
		var routes []string
		bodySlice := ""
		if classOpen > 0 {
			bodySlice = masked[ctrlLoc[0]+classOpen:]
		}
		for _, mm := range reSpringMethodMapping.FindAllStringSubmatch(bodySlice, -1) {
			if len(mm) >= 2 {
				routes = append(routes, joinSpringRoute(classPrefix, strings.TrimSpace(mm[1])))
			}
		}
		if len(routes) == 0 && classPrefix != "" {
			routes = append(routes, joinSpringRoute(classPrefix, ""))
		}

		for _, route := range routes {
			if !strings.HasPrefix(route, "/") || reSpringPublicRoute.MatchString(route) || springPathCovered(route, protectedPrefixes) {
				continue
			}
			line := lineNumber(a.Content, ctrlLoc[0])
			out = append(out, model.Finding{
				ID:            fmt.Sprintf("TRICUT-AUTH-001:%s:%d", a.ID, line),
				RuleID:        "TRICUT-AUTH-001",
				Title:         fmt.Sprintf("Spring MVC Auth Interceptor Prefix Gap: `@RestController` `%s` Unprotected by `%s`", route, interceptorFile),
				TitleZH:       fmt.Sprintf("Spring MVC 鉴权拦截器路径前缀覆盖缺口：`@RestController` `%s` 暴露在未鉴权路由下", route),
				Description:   fmt.Sprintf("`%s` configures `WebMvcConfigurer.addInterceptors` only on narrow prefixes (%s) with no global `SecurityFilterChain`, leaving this `@RestController` endpoint mapped at `%s` completely unauthenticated.", interceptorFile, strings.Join(protectedPrefixes, ", "), route),
				DescriptionZH: fmt.Sprintf("`%s` 中的 `WebMvcConfigurer.addInterceptors` 仅保护了窄路径前缀（%s）且工程未启用全局 `SecurityFilterChain`，导致映射在 `%s` 下的 `@RestController` 接口完全裸奔暴露。", interceptorFile, strings.Join(protectedPrefixes, ", "), route),
				Severity:      model.SeverityCritical,
				CVSS:          9.1,
				OWASPASI:      []string{"ASI03"},
				CWE:           []string{"CWE-306"},
				Adapter:       a.Adapter,
				AssetID:       a.ID,
				FilePath:      a.Path,
				Line:          line,
				Evidence:      fmt.Sprintf("@RestController %s outside addPathPatterns(%s) in %s", route, strings.Join(protectedPrefixes, ", "), interceptorFile),
				Remediation:   "Enforce a deny-by-default global `/**` authentication interceptor or Spring `SecurityFilterChain` with an explicit allowlist solely for public health/login endpoints.",
				RemediationZH: "将认证拦截器改为默认全局覆盖 `/**`（或启用 Spring `SecurityFilterChain`），仅对明确的 health/login 端点配置公开白名单。",
				FixCost:       1,
			})
			break
		}
	}
	return out
}

func joinSpringRoute(classPrefix, methodPath string) string {
	cp := strings.TrimSuffix(strings.TrimSpace(classPrefix), "/")
	mp := strings.TrimSpace(methodPath)
	if cp == "" {
		if mp != "" && !strings.HasPrefix(mp, "/") {
			return "/" + mp
		}
		return mp
	}
	if !strings.HasPrefix(cp, "/") {
		cp = "/" + cp
	}
	if mp == "" || mp == "/" {
		return cp
	}
	if !strings.HasPrefix(mp, "/") {
		mp = "/" + mp
	}
	return cp + mp
}

func springPathCovered(route string, patterns []string) bool {
	normRoute := strings.TrimSuffix(route, "/")
	for _, pat := range patterns {
		p := strings.TrimSpace(pat)
		p = strings.TrimSuffix(p, "/**")
		p = strings.TrimSuffix(p, "/*")
		p = strings.TrimSuffix(p, "/")
		if p == "" {
			return true
		}
		if normRoute == p || strings.HasPrefix(normRoute, p+"/") {
			return true
		}
	}
	return false
}

func checkGoProxyWasmFailOpen(group []model.Asset, maskedByIdx []string) []model.Finding {
	var out []model.Finding
	for i, a := range group {
		if !strings.EqualFold(filepath.Ext(a.Path), ".go") {
			continue
		}
		masked := maskedByIdx[i]
		if !strings.Contains(masked, "types.Action") {
			continue
		}
		locs := reProxyWasmUnnamedAction.FindAllStringSubmatchIndex(masked, -1)
		for _, loc := range locs {
			braceIdx := loc[1] - 1
			endIdx := findMatchingBrace(masked, braceIdx, 8000)
			if endIdx <= braceIdx {
				continue
			}
			body := masked[loc[0]:endIdx]
			fnName := masked[loc[2]:loc[3]]

			hasRecoverFailOpen := reDeferRecoverCall.MatchString(body)
			hasNilURLDeref := false
			for _, um := range reUncheckedURLParse.FindAllStringSubmatch(body, -1) {
				if len(um) < 2 {
					continue
				}
				v := um[1]
				reNilGuard := regexp.MustCompile(`\b` + regexp.QuoteMeta(v) + `\s*(?:!=|==)\s*nil\b`)
				reFieldDeref := regexp.MustCompile(`\b` + regexp.QuoteMeta(v) + `\.(?:Path|RawQuery|Host)\b`)
				if !reNilGuard.MatchString(body) && reFieldDeref.MatchString(body) {
					hasNilURLDeref = true
					break
				}
			}
			if !hasRecoverFailOpen && !hasNilURLDeref {
				continue
			}
			line := lineNumber(a.Content, loc[0])
			reason := "unnamed `types.Action` return with `defer recover()` defaults to zero-value `ActionContinue (0)` on panic"
			if hasNilURLDeref && hasRecoverFailOpen {
				reason = "ignored `url.Parse` error dereference paired with `defer recover()` on unnamed `types.Action` return fails open to `ActionContinue (0)`"
			} else if hasNilURLDeref {
				reason = "ignored `url.Parse` error followed by dereference inside Proxy-Wasm HTTP filter risks fail-open panic recovery"
			}
			out = append(out, model.Finding{
				ID:            fmt.Sprintf("TRICUT-AUTH-001:%s:%d", a.ID, line),
				RuleID:        "TRICUT-AUTH-001",
				Title:         fmt.Sprintf("Go Proxy-Wasm Filter `%s` Fail-Open Panic Recovery Bypasses Auth/Policy Enforcement", fnName),
				TitleZH:       fmt.Sprintf("Go Proxy-Wasm 过滤器 `%s` 存在 Panic 恢复默认放行（Fail-Open ActionContinue 绕过鉴权）", fnName),
				Description:   fmt.Sprintf("In Proxy-Wasm HTTP callback `%s`, %s. Malformed request URLs or unexpected inputs triggering a runtime panic silently allow the request past authentication, OPA, or AI-quota filters.", fnName, reason),
				DescriptionZH: fmt.Sprintf("在 Proxy-Wasm HTTP 回调 `%s` 中，%s。畸形请求 URL 或异常输入触发运行时 panic 后，未命名返回值将退化为零值 `ActionContinue (0)`，静默绕过鉴权、OPA 或 AI 配额网关策略。", fnName, reason),
				Severity:      model.SeverityHigh,
				CVSS:          8.6,
				OWASPASI:      []string{"ASI03", "ASI07"},
				CWE:           []string{"CWE-755", "CWE-636"},
				Adapter:       a.Adapter,
				AssetID:       a.ID,
				FilePath:      a.Path,
				Line:          line,
				Evidence:      reason,
				Remediation:   "Use a named return value `(action types.Action)` initialized to fail-closed (`types.ActionPause` + 400/500 local response inside `defer recover()`), and explicitly check `err != nil` on every `url.Parse` call.",
				RemediationZH: "改为命名返回值 `(action types.Action)` 并在 `defer recover()` 中按 Fail-Closed 返回拒绝响应（`types.ActionPause` + 400/500），同时对每次 `url.Parse` 严格检查 `err != nil`。",
				FixCost:       1,
			})
			break
		}
	}
	return out
}

func repoScopeKey(a model.Asset) string {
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
		if seg == "src" || seg == "lib" || seg == "app" || seg == "packages" || seg == "server" {
			prefix := strings.Join(parts[:i], "/")
			if prefix != "" && !(isWinDrive && i == 1) {
				return prefix
			}
		}
	}
	return filepath.Dir(filepath.Clean(a.Path))
}

func maskComments(s string, isPy bool) string {
	b := []byte(s)
	n := len(b)
	if isPy {
		for i := 0; i < n; {
			if i+2 < n && ((b[i] == '"' && b[i+1] == '"' && b[i+2] == '"') || (b[i] == '\'' && b[i+1] == '\'' && b[i+2] == '\'')) {
				q := b[i]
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
						i += 3
						break
					}
					if b[i] != '\n' {
						b[i] = ' '
					}
					i++
				}
				continue
			}
			if b[i] == '"' || b[i] == '\'' {
				q := b[i]
				i++
				for i < n && b[i] != '\n' {
					if b[i] == '\\' && i+1 < n {
						i += 2
						continue
					}
					if b[i] == q {
						i++
						break
					}
					i++
				}
				continue
			}
			if b[i] == '#' {
				for i < n && b[i] != '\n' {
					b[i] = ' '
					i++
				}
				continue
			}
			i++
		}
		return string(b)
	}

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

func findMatchingBrace(s string, openIdx, maxLen int) int {
	if openIdx < 0 || openIdx >= len(s) || s[openIdx] != '{' {
		return -1
	}
	limit := openIdx + maxLen
	if limit > len(s) {
		limit = len(s)
	}
	depth := 0
	var quote byte
	for i := openIdx; i < limit; i++ {
		c := s[i]
		if c == '\n' && quote != '`' {
			quote = 0
			continue
		}
		if quote != 0 {
			if c == '\\' && quote != '`' && i+1 < limit {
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
		if c == '{' {
			depth++
		} else if c == '}' {
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return -1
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
