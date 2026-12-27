package guardaudit

import (
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

var (
	// --- SSRF Guard Oracle & Sibling Sink Bypass (TRICUT-ASYM-001) ---
	reSSRFMetadataLiteral = regexp.MustCompile(`(?i)(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|metadata\.goog|fd00:ec2::254|100\.100\.100\.200|168\.63\.129\.16)`)
	reSSRFGuardIdent      = regexp.MustCompile(`(?i)\b((?:is_?private_?(?:ip|addr(?:ess)?|host|net)|is_?blocked_?(?:metadata|host|ip|url)|is_?public_?(?:host|ip|url)|url_?resolves_?to_?public(?:_?host)?|validate_?(?:public_?)?(?:url|target|host)|check_?ssrf|ssrf_?guard|refused_?(?:target|hop)|guarded_?(?:http|pdf|fetch|get)|fetch_?from_?page|safe_?fetch|fetch_?public_?url|block_?private_?ip)[a-zA-Z0-9_]*)\b`)

	reJSFnDecl     = regexp.MustCompile(`(?m)^[ \t]*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\(`)
	reJSArrowDecl  = regexp.MustCompile(`(?m)^[ \t]*(?:export\s+)?(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*(?:async\s+)?(?:\([^)\n]*\)|[a-zA-Z_$][a-zA-Z0-9_$]*)\s*(?::[^=\n]+)?=>\s*\{`)
	reJSMethodDecl = regexp.MustCompile(`(?m)^[ \t]{2,}(?:public\s+|private\s+|protected\s+)?(?:static\s+)?(?:async\s+)?([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\(`)
	rePyDefDecl    = regexp.MustCompile(`^([ \t]*)(?:async\s+)?def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(`)

	// Raw outbound HTTP fetch sinks (JS/TS + Python)
	reRawHTTPFetch = regexp.MustCompile(`\b(?:fetch|requests\.(?:get|post|put|patch|delete|head|request)|httpx\.(?:get|post|put|patch|delete|head|request)|urllib\.request\.urlopen|axios\.(?:get|post|put|patch|delete|request)|undici\.request)\s*\(`)

	// Safe redirect-disabled flags or inline SSRF guards inside a function body
	reRedirectDisabled = regexp.MustCompile(`(?i)(?:redirect\s*:\s*["']manual["']|allow_redirects\s*=\s*False|follow_redirects\s*=\s*False|maxRedirections\s*:\s*0)`)
	reStaticSafeURL    = regexp.MustCompile(`^\s*(?:url\s*=\s*)?(?:["']https?://(?:127\.0\.0\.1|localhost|\[::1\]|[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})(?::\d+)?(?:/[^"'${}]*)?["']|\x60https?://(?:127\.0\.0\.1|localhost|\[::1\]|[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})(?::\d+)?(?:/[^` + "`" + `${}]*)?\x60)\s*(?:,|\))`)

	// Fail-open catch/except blocks inside SSRF denylist / allowlist predicates
	reJSCatchFailFalse  = regexp.MustCompile(`(?is)\bcatch\b(?:\s*\([^)]*\))?\s*\{[^{}]{0,120}\breturn\s+false\b`)
	reJSCatchFailTrue   = regexp.MustCompile(`(?is)\bcatch\b(?:\s*\([^)]*\))?\s*\{[^{}]{0,120}\breturn\s+true\b`)
	rePyExceptFailFalse = regexp.MustCompile(`(?is)\bexcept\b[^\n:]{0,60}:\s*(?:\n[ \t]+[^\n]*){0,3}\breturn\s+False\b`)
	rePyExceptFailTrue  = regexp.MustCompile(`(?is)\bexcept\b[^\n:]{0,60}:\s*(?:\n[ \t]+[^\n]*){0,3}\breturn\s+True\b`)
	reNegativePredName  = regexp.MustCompile(`(?i)(?:block|deny|forbid|refuse|private|internal|unsafe|bad|reject|disallowed)`)
	rePositivePredName  = regexp.MustCompile(`(?i)(?:allow|public|safe|valid|permitted|external)`)

	// --- MCP Transport Security Guard Bypass (TRICUT-ASYM-002) ---
	reTransportGuardSym = regexp.MustCompile(`(?i)\b((?:require_?mcp_?transport_?security|transport_?security_?middleware|_?transportsecuritymiddleware|enable_?dns_?rebinding_?protection|validate_?(?:mcp_?)?origin|check_?(?:mcp_?)?origin|verify_?origin_?header)[a-zA-Z0-9_]*)\b`)
	reGlobalWildCORS    = regexp.MustCompile(`(?is)(?:CORSMiddleware\s*,[^)]{0,320}allow_origins\s*=\s*(?:[a-zA-Z_][a-zA-Z0-9_]*\s+or\s+)?\[\s*["']\*["']\s*\]|cors\s*\(\s*\{[^}]{0,240}origin\s*:\s*(?:true|["']\*["']))`)
	reSiblingRouterCall = regexp.MustCompile(`(?i)(?:\.include_router\s*\(|@(?:app|router)\.(?:post|put|patch|delete)\s*\(\s*["']/api/|\bapp\.(?:post|put|patch|delete|use)\s*\(\s*["']/api/)`)
	reBenignProbeRoute  = regexp.MustCompile(`(?i)(?:\b(?:health|ready|live|metrics|status|docs|openapi)_?router\b|prefix\s*=\s*["']/(?:health|ready|live|metrics|docs)["'])`)
	reMCPContextCue     = regexp.MustCompile(`(?i)(?:mcp|modelcontextprotocol|fastmcp|handle_tool_call|call_tool|tools/call|mcp_server|mcpserver|streamable[_-]?http)`)

	// --- Electron setWindowOpenHandler Unvalidated shell.openExternal (TRICUT-ASYM-003) ---
	reWindowOpenHandler  = regexp.MustCompile(`\bsetWindowOpenHandler\s*\(`)
	reShellOpenExternal  = regexp.MustCompile(`\bshell\.openExternal\s*\(`)
	reSafeExternalGuard  = regexp.MustCompile(`(?i)\b(?:openSafeExternal|open_safe_external|safeOpenExternal|ALLOWED_EXTERNAL_PROTOCOLS|ALLOWED_PROTOCOLS|isSafeExternalUrl|isAllowedProtocol|isSafeUrl)\b`)
	reInlineProtoCheck   = regexp.MustCompile(`(?i)(?:\.protocol\b|ALLOWED_.*PROTOCOL|openSafeExternal|safeOpenExternal|isSafe(?:External)?Url|isAllowed(?:External)?(?:Url|Protocol)|isHttp(?:s)?Url|validate(?:External|Safe)?Url|startsWith\s*\(\s*["']https?://["']|\^\s*https\?:)`)
	reStaticHTTPExternal = regexp.MustCompile(`^\(\s*["']https?://[^"'${}\s]+["']\s*[,)]`)
	reExternalProtoAllow = regexp.MustCompile(`(?i)(?:["']https?:["'][\s\S]{0,120}shell\.openExternal|shell\.openExternal[\s\S]{0,120}["']https?:["'])`)

	// Comment stripping helpers (length/newline preserving so line numbers stay exact)
	reJSBlockComment = regexp.MustCompile(`/\*[\s\S]*?\*/`)
)

type funcBlock struct {
	name      string
	startByte int
	endByte   int
	body      string
	isPython  bool
}

type guardInfo struct {
	name     string
	filePath string
}

// Analyze runs intra-file guard consistency checks on a single asset.
func Analyze(asset model.Asset) []model.Finding {
	return AnalyzeAssets([]model.Asset{asset})
}

// AnalyzeAssets performs self-derived intra-repository Guard Consistency / Sibling-Sink
// Bypass analysis across discovered source assets. Rather than guessing a repository's
// threat model, it uses the repository's own security guards (SSRF IP/metadata filters,
// MCP Origin/DNS-rebinding guards, Electron external-URL protocol allowlists) as an
// oracle and flags reachable sibling sinks in the same repository that bypass them.
func AnalyzeAssets(assets []model.Asset) []model.Finding {
	if len(assets) == 0 {
		return nil
	}

	// Group eligible source assets per logical repository root so multi-repo scans
	// never cross-contaminate guards across unrelated repositories.
	groups := map[string][]model.Asset{}
	var groupOrder []string
	for _, a := range assets {
		if !isEligibleSourceAsset(a) {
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
		group := groups[key]
		out = append(out, analyzeRepoGroup(group)...)
	}
	return out
}

func isEligibleSourceAsset(a model.Asset) bool {
	if strings.TrimSpace(a.Content) == "" {
		return false
	}
	if a.Adapter != "agentcode" && a.Kind != model.AssetWorkflow && a.Kind != model.AssetMCPServer {
		return false
	}
	ext := strings.ToLower(filepath.Ext(a.Path))
	switch ext {
	case ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs":
		return true
	default:
		return false
	}
}

func repoScopeKey(a model.Asset) string {
	if a.Metadata != nil {
		if root, ok := a.Metadata["repo_root"].(string); ok && strings.TrimSpace(root) != "" {
			return filepath.Clean(root)
		}
	}
	p := filepath.ToSlash(strings.TrimSpace(a.Path))
	if !strings.HasPrefix(p, "/") {
		return "virtual-repo"
	}
	// Fallback for absolute paths without repo_root metadata: group by parent directory
	// (or src/lib parent when present) so independent tmp repos stay isolated.
	clean := filepath.Clean(a.Path)
	parts := strings.Split(filepath.ToSlash(clean), "/")
	for i := len(parts) - 1; i >= 1; i-- {
		seg := strings.ToLower(parts[i])
		if seg == "src" || seg == "lib" || seg == "app" || seg == "packages" || seg == "server" {
			return strings.Join(parts[:i], "/")
		}
	}
	return filepath.Dir(clean)
}

func analyzeRepoGroup(group []model.Asset) []model.Finding {
	// Pass 1: Discover repository-defined security guards (Threat-Model Oracle).
	ssrfGuards := map[string]guardInfo{}      // lower guard name -> info
	transportGuards := map[string]guardInfo{} // lower guard name -> info
	externalGuards := map[string]guardInfo{}  // lower guard name -> info
	hasSSRFGuard := false
	hasExternalGuard := false

	maskedByID := make(map[string]string, len(group))
	for _, a := range group {
		ext := strings.ToLower(filepath.Ext(a.Path))
		isPy := ext == ".py"
		masked := maskCodeComments(a.Content, isPy)
		maskedByID[a.ID] = masked

		// 1a. Discover SSRF / private-IP / metadata guards
		if reSSRFMetadataLiteral.MatchString(masked) || reSSRFGuardIdent.MatchString(masked) {
			for _, m := range reSSRFGuardIdent.FindAllStringSubmatch(masked, -1) {
				if len(m) >= 2 {
					name := m[1]
					key := strings.ToLower(name)
					if _, exists := ssrfGuards[key]; !exists {
						ssrfGuards[key] = guardInfo{name: name, filePath: filepath.Base(a.Path)}
					}
					hasSSRFGuard = true
				}
			}
			// Also detect custom named guard functions containing metadata IPs
			for _, fn := range extractFunctions(masked, isPy) {
				if reSSRFMetadataLiteral.MatchString(fn.body) {
					key := strings.ToLower(fn.name)
					if _, exists := ssrfGuards[key]; !exists {
						ssrfGuards[key] = guardInfo{name: fn.name, filePath: filepath.Base(a.Path)}
					}
					hasSSRFGuard = true
				}
			}
		}

		// 1b. Discover MCP transport / Origin guards
		for _, m := range reTransportGuardSym.FindAllStringSubmatch(masked, -1) {
			if len(m) >= 2 {
				key := strings.ToLower(m[1])
				if _, exists := transportGuards[key]; !exists {
					transportGuards[key] = guardInfo{name: m[1], filePath: filepath.Base(a.Path)}
				}
			}
		}

		// 1c. Discover Electron external URL protocol allowlist helpers
		if !isPy && (reSafeExternalGuard.MatchString(masked) || reExternalProtoAllow.MatchString(masked)) {
			hasExternalGuard = true
			for _, m := range reSafeExternalGuard.FindAllString(masked, -1) {
				key := strings.ToLower(m)
				if _, exists := externalGuards[key]; !exists {
					externalGuards[key] = guardInfo{name: m, filePath: filepath.Base(a.Path)}
				}
			}
		}
	}

	var out []model.Finding
	for _, a := range group {
		ext := strings.ToLower(filepath.Ext(a.Path))
		isPy := ext == ".py"
		masked := maskedByID[a.ID]

		// Check 1: TRICUT-ASYM-001 (SSRF fail-open predicate + sibling unguarded HTTP fetch bypass)
		if hasSSRFGuard {
			out = append(out, checkSSRFGuardConsistency(a, masked, isPy, ssrfGuards)...)
		}

		// Check 2: TRICUT-ASYM-002 (MCP Origin/DNS-rebinding guard bypassed by global wildcard CORS + sibling router)
		if len(transportGuards) > 0 {
			out = append(out, checkTransportGuardBypass(a, masked, transportGuards)...)
		}

		// Check 3: TRICUT-ASYM-003 (Electron setWindowOpenHandler unvalidated shell.openExternal)
		if !isPy && reWindowOpenHandler.MatchString(masked) {
			out = append(out, checkElectronWindowOpenBypass(a, masked, hasExternalGuard, externalGuards)...)
		}
	}

	return out
}

func checkSSRFGuardConsistency(a model.Asset, masked string, isPy bool, repoGuards map[string]guardInfo) []model.Finding {
	var out []model.Finding
	funcs := extractFunctions(masked, isPy)
	if len(funcs) == 0 {
		return nil
	}

	// Determine whether this file directly participates in the SSRF guard boundary:
	// either it references/imports a repo SSRF guard OR contains metadata IP checks OR has MCP context.
	fileMentionsGuard := reSSRFMetadataLiteral.MatchString(masked) || reSSRFGuardIdent.MatchString(masked)
	if !fileMentionsGuard {
		lowerMasked := strings.ToLower(masked)
		for gKey := range repoGuards {
			if len(gKey) >= 6 && strings.Contains(lowerMasked, gKey) {
				fileMentionsGuard = true
				break
			}
		}
	}
	isMCPFile := reMCPContextCue.MatchString(masked)
	if !fileMentionsGuard && !isMCPFile {
		return nil
	}

	// 1A. Fail-open catch/except inside an SSRF / metadata-blocking predicate function.
	for _, fn := range funcs {
		isGuardFn := reSSRFMetadataLiteral.MatchString(fn.body) || reSSRFGuardIdent.MatchString(fn.name)
		if !isGuardFn {
			continue
		}
		failOpen := false
		if isPy {
			if reNegativePredName.MatchString(fn.name) && rePyExceptFailFalse.MatchString(fn.body) {
				failOpen = true
			} else if rePositivePredName.MatchString(fn.name) && rePyExceptFailTrue.MatchString(fn.body) {
				failOpen = true
			}
		} else {
			if reNegativePredName.MatchString(fn.name) && reJSCatchFailFalse.MatchString(fn.body) {
				failOpen = true
			} else if rePositivePredName.MatchString(fn.name) && reJSCatchFailTrue.MatchString(fn.body) {
				failOpen = true
			}
		}
		if failOpen {
			line := lineNumber(a.Content, fn.startByte)
			ev := fmt.Sprintf("fail-open SSRF/metadata guard %s() returns permissive result on parse/lookup error", fn.name)
			out = append(out, model.Finding{
				ID:            fmt.Sprintf("TRICUT-ASYM-001:%s:%d", a.ID, line),
				RuleID:        "TRICUT-ASYM-001",
				Title:         fmt.Sprintf("SSRF / Metadata Guard %s() Fails Open on URL Parse or Resolution Errors", fn.name),
				TitleZH:       fmt.Sprintf("SSRF / 云元数据防护函数 %s() 在解析异常时默认放行（Fail-Open）", fn.name),
				Description:   fmt.Sprintf("Security guard %s() validates targets against cloud metadata or private IP ranges, but its catch/except handler fails open. Unresolved template placeholders, malformed host encodings, or DNS lookup errors bypass the guard completely.", fn.name),
				DescriptionZH: fmt.Sprintf("安全防护函数 %s() 用于拦截云元数据或私有网段 SSRF，但异常处理分支采用了默认放行（Fail-Open）逻辑。未展开的模板占位符、畸形 URL 或解析异常均可直接绕过该防线。", fn.name),
				Severity:      model.SeverityHigh,
				CVSS:          7.7,
				OWASPASI:      []string{"ASI02"},
				CWE:           []string{"CWE-918", "CWE-636"},
				Adapter:       a.Adapter,
				AssetID:       a.ID,
				FilePath:      a.Path,
				Line:          line,
				Evidence:      ev,
				Remediation:   fmt.Sprintf("Make %s() fail closed on all URL parsing and DNS resolution errors, normalize IPv4-mapped IPv6/trailing dots, and re-validate after template interpolation and on every redirect hop.", fn.name),
				RemediationZH: fmt.Sprintf("将 %s() 的异常分支改为默认拒绝（Fail-Closed），规范化 IPv4-mapped IPv6 与末尾点域名，并在模板变量展开后及每次 3xx 重定向前强制复核目标 IP。", fn.name),
				FixCost:       1,
			})
			break
		}
	}

	// 1B. Sibling unguarded outbound HTTP fetch bypassing an established repo SSRF guard.
	// Pick a representative guard name for actionable evidence.
	repGuard := pickRepresentativeGuard(repoGuards)
	for _, fn := range funcs {
		// Skip the guard implementation functions themselves.
		if isGuardImplementation(fn, repoGuards) {
			continue
		}
		// Skip if this function invokes any repo SSRF guard or checks private/metadata IPs inline.
		if functionCallsAnyGuard(fn.body, repoGuards) || reSSRFMetadataLiteral.MatchString(fn.body) {
			continue
		}
		locs := reRawHTTPFetch.FindAllStringIndex(fn.body, -1)
		if len(locs) == 0 {
			continue
		}
		for _, loc := range locs {
			// Avoid false positives on custom method calls like `db.fetch(id)` or `cache.fetch(key)`
			// while still catching bare `fetch(...)`, `globalThis.fetch(...)`, `window.fetch(...)`, and `undici.fetch(...)`.
			matchedCall := fn.body[loc[0]:loc[1]]
			if strings.HasPrefix(matchedCall, "fetch") && loc[0] > 0 && fn.body[loc[0]-1] == '.' {
				prefix := fn.body[maxInt(0, loc[0]-12):loc[0]]
				if !strings.HasSuffix(prefix, "globalThis.") && !strings.HasSuffix(prefix, "window.") && !strings.HasSuffix(prefix, "undici.") {
					continue
				}
			}
			parenOffset := loc[1] - 1
			callArgs := extractBalancedParens(fn.body, parenOffset, 420)
			if callArgs == "" {
				continue
			}
			// Ignore hardcoded static URLs (e.g. fixed health endpoints) to keep 0% FPR.
			innerArgs := strings.TrimPrefix(callArgs, "(")
			if reStaticSafeURL.MatchString(innerArgs) {
				continue
			}
			// Ignore calls that explicitly disable redirects AND live inside a guarded wrapper.
			if reRedirectDisabled.MatchString(callArgs) && reSSRFGuardIdent.MatchString(fn.body) {
				continue
			}

			absByte := fn.startByte + loc[0]
			line := lineNumber(a.Content, absByte)
			callPreview := strings.TrimSpace(firstLine(fn.body[loc[0]:minInt(len(fn.body), loc[0]+96)]))
			ev := fmt.Sprintf("function %s() calls unguarded %s bypassing sibling SSRF guard %s (%s)", fn.name, callPreview, repGuard.name, repGuard.filePath)
			if len(ev) > 180 {
				ev = ev[:177] + "..."
			}
			out = append(out, model.Finding{
				ID:            fmt.Sprintf("TRICUT-ASYM-001:%s:%d", a.ID, line),
				RuleID:        "TRICUT-ASYM-001",
				Title:         fmt.Sprintf("SSRF Guard Bypass: %s() Calls Unguarded HTTP Fetch Instead of %s()", fn.name, repGuard.name),
				TitleZH:       fmt.Sprintf("SSRF 防线旁路：%s() 直接调用裸 HTTP 请求，绕过同仓防护函数 %s()", fn.name, repGuard.name),
				Description:   fmt.Sprintf("This repository explicitly enforces an SSRF / private-network guard (%s in %s), yet sibling function %s() invokes an unguarded outbound HTTP client with default redirect following and no private-IP validation, letting untrusted URLs or HTTP 3xx redirects reach loopback, RFC 1918, or cloud metadata endpoints.", repGuard.name, repGuard.filePath, fn.name),
				DescriptionZH: fmt.Sprintf("当前仓库已明确实现 SSRF / 私有网段防护（%s 位于 %s），但兄弟函数 %s() 绕过了该防护直接调用默认跟随重定向的裸 HTTP 请求，攻击者可通过不可信 URL 或 3xx 重定向探测本机、内网或云元数据服务。", repGuard.name, repGuard.filePath, fn.name),
				Severity:      model.SeverityHigh,
				CVSS:          7.5,
				OWASPASI:      []string{"ASI02"},
				CWE:           []string{"CWE-918"},
				Adapter:       a.Adapter,
				AssetID:       a.ID,
				FilePath:      a.Path,
				Line:          line,
				Evidence:      ev,
				Remediation:   fmt.Sprintf("Route outbound requests in %s() through the repository's SSRF-guarded fetch helper (%s) with manual redirect validation on every hop.", fn.name, repGuard.name),
				RemediationZH: fmt.Sprintf("将 %s() 中的所有出站 HTTP 请求统一切换至仓库既有 SSRF 防护函数（%s），并在每次重定向前校验解析后的目标 IP。", fn.name, repGuard.name),
				FixCost:       1,
			})
			return out // Report highest-signal SSRF bypass once per file to keep triage clean.
		}
	}
	return out
}

func checkTransportGuardBypass(a model.Asset, masked string, transportGuards map[string]guardInfo) []model.Finding {
	if !reGlobalWildCORS.MatchString(masked) {
		return nil
	}
	// Look for sibling HTTP/REST routers or API routes mounted without the transport security guard.
	locs := reSiblingRouterCall.FindAllStringIndex(masked, -1)
	if len(locs) == 0 {
		return nil
	}
	repGuard := pickRepresentativeGuard(transportGuards)

	for _, loc := range locs {
		parenIdx := strings.IndexByte(masked[loc[0]:], '(')
		if parenIdx < 0 {
			continue
		}
		callSlice := extractBalancedParens(masked, loc[0]+parenIdx, 400)
		// Skip benign read-only health/metrics/docs probe routers and already-protected routers.
		if reBenignProbeRoute.MatchString(callSlice) || functionCallsAnyGuard(callSlice, transportGuards) {
			continue
		}
		line := lineNumber(a.Content, loc[0])
		ev := fmt.Sprintf("global wildcard CORS + unprotected route %s bypasses MCP transport guard %s (%s)",
			strings.TrimSpace(firstLine(masked[loc[0]:minInt(len(masked), loc[0]+80)])),
			repGuard.name, repGuard.filePath)
		if len(ev) > 180 {
			ev = ev[:177] + "..."
		}
		return []model.Finding{{
			ID:            fmt.Sprintf("TRICUT-ASYM-002:%s:%d", a.ID, line),
			RuleID:        "TRICUT-ASYM-002",
			Title:         fmt.Sprintf("MCP Transport Origin/DNS-Rebinding Guard (%s) Bypassed by Unprotected REST Route & Wildcard CORS", repGuard.name),
			TitleZH:       fmt.Sprintf("MCP Origin / DNS 重绑定防护（%s）被未受保护的 REST 路由与全局通配符 CORS 绕过", repGuard.name),
			Description:   fmt.Sprintf("This application applies explicit MCP transport security (%s) to protect tool execution from cross-origin browser pages, yet simultaneously enables global wildcard CORS (`allow_origins=[\"*\"]`) and mounts sibling API/tool routes without attaching the transport security middleware/dependency.", repGuard.name),
			DescriptionZH: fmt.Sprintf("该服务已对 MCP 路由显式实施了 Origin/Host 传输安全防护（%s），却同时在全局开启通配符 CORS（`allow_origins=[\"*\"]`）并挂载了未绑定该安全中间件的兄弟 REST/工具路由，恶意网页可直接跨域调用同一套工具并读取响应。", repGuard.name),
			Severity:      model.SeverityHigh,
			CVSS:          8.1,
			OWASPASI:      []string{"ASI02", "ASI07"},
			CWE:           []string{"CWE-942", "CWE-346"},
			Adapter:       a.Adapter,
			AssetID:       a.ID,
			FilePath:      a.Path,
			Line:          line,
			Evidence:      ev,
			Remediation:   fmt.Sprintf("Attach %s to every REST/tool router sharing MCP capabilities, restrict CORS allow_origins to explicit trusted loopback origins, and bind local gateways to 127.0.0.1.", repGuard.name),
			RemediationZH: fmt.Sprintf("将 %s 统一附加到所有暴露工具调用能力的 REST/HTTP 路由上，收紧 CORS allow_origins 为受控本地白名单，并将本地网关默认绑定至 127.0.0.1。", repGuard.name),
			FixCost:       1,
		}}
	}
	return nil
}

func checkElectronWindowOpenBypass(a model.Asset, masked string, hasExternalGuard bool, externalGuards map[string]guardInfo) []model.Finding {
	locs := reWindowOpenHandler.FindAllStringIndex(masked, -1)
	if len(locs) == 0 {
		return nil
	}
	for _, loc := range locs {
		parenIdx := loc[1] - 1
		handlerSlice := extractBalancedParens(masked, parenIdx, 1200)
		if handlerSlice == "" {
			continue
		}
		extLoc := reShellOpenExternal.FindStringIndex(handlerSlice)
		if extLoc == nil {
			continue
		}
		// Skip static hardcoded https:// links (e.g. shell.openExternal("https://docs.example.com")).
		extArgs := extractBalancedParens(handlerSlice, extLoc[1]-1, 200)
		if reStaticHTTPExternal.MatchString(extArgs) {
			continue
		}
		// If the callback validates URL protocol or delegates to a safe external-URL wrapper, 0% FP.
		if reInlineProtoCheck.MatchString(handlerSlice) {
			continue
		}
		line := lineNumber(a.Content, loc[0])
		ev := "setWindowOpenHandler calls shell.openExternal(url) without URL protocol allowlist validation"
		if hasExternalGuard {
			rep := pickRepresentativeGuard(externalGuards)
			if rep.name != "" {
				ev = fmt.Sprintf("setWindowOpenHandler calls raw shell.openExternal() bypassing sibling guard %s (%s)", rep.name, rep.filePath)
			}
		}
		return []model.Finding{{
			ID:            fmt.Sprintf("TRICUT-ASYM-003:%s:%d", a.ID, line),
			RuleID:        "TRICUT-ASYM-003",
			Title:         "Electron setWindowOpenHandler Calls shell.openExternal() Without Protocol Allowlist Validation",
			TitleZH:       "Electron setWindowOpenHandler 直接调用 shell.openExternal() 缺少安全协议白名单校验",
			Description:   "Passing unvalidated URLs directly from `webContents.setWindowOpenHandler` to Electron's `shell.openExternal()` bypasses `http:`/`https:`/`mailto:` protocol allowlists and lets prompt-injected Markdown or renderer links launch arbitrary local `file://` binaries, Windows SMB/UNC shares, or dangerous OS URI handlers.",
			DescriptionZH: "在 Electron 的 `webContents.setWindowOpenHandler` 中未经协议白名单校验就直接把 `url` 传入 `shell.openExternal()`，会绕过应用其余入口的安全协议限制，允许提示词注入生成的链接触发 `file://` 本地程序、UNC 共享路径或高危系统协议处理器。",
			Severity:      model.SeverityHigh,
			CVSS:          7.5,
			OWASPASI:      []string{"ASI01", "ASI05"},
			CWE:           []string{"CWE-78", "CWE-88"},
			Adapter:       a.Adapter,
			AssetID:       a.ID,
			FilePath:      a.Path,
			Line:          line,
			Evidence:      ev,
			Remediation:   "Parse `url` with `new URL(url)` inside `setWindowOpenHandler`, reject any scheme outside `[\"http:\", \"https:\", \"mailto:\"]` (or reuse a shared `openSafeExternal` helper), and fail closed on parse errors.",
			RemediationZH: "在 `setWindowOpenHandler` 中使用 `new URL(url)` 解析链接并严格限制协议仅允许 `http:`、`https:`、`mailto:`（或复用统一的 `openSafeExternal` 封装），解析失败一律拒绝。",
			FixCost:       1,
		}}
	}
	return nil
}

func isGuardImplementation(fn funcBlock, repoGuards map[string]guardInfo) bool {
	if _, ok := repoGuards[strings.ToLower(fn.name)]; ok {
		return true
	}
	if reSSRFGuardIdent.MatchString(fn.name) {
		return true
	}
	// Any function that explicitly checks private/metadata IPs AND disables redirects is itself a guard helper.
	if reSSRFMetadataLiteral.MatchString(fn.body) && reRedirectDisabled.MatchString(fn.body) {
		return true
	}
	return false
}

func functionCallsAnyGuard(body string, guards map[string]guardInfo) bool {
	lowerBody := strings.ToLower(body)
	for gKey := range guards {
		if gKey == "" {
			continue
		}
		if strings.Contains(lowerBody, gKey) {
			return true
		}
	}
	return false
}

func pickRepresentativeGuard(guards map[string]guardInfo) guardInfo {
	keys := make([]string, 0, len(guards))
	for k := range guards {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		return guardInfo{}
	}
	return guards[keys[0]]
}

// extractFunctions extracts Python def/async def blocks and JS/TS function/arrow blocks with exact byte offsets.
func extractFunctions(masked string, isPy bool) []funcBlock {
	if isPy {
		return extractPythonFunctions(masked)
	}
	return extractJSFunctions(masked)
}

func extractPythonFunctions(masked string) []funcBlock {
	lines := strings.Split(masked, "\n")
	offsets := make([]int, len(lines))
	pos := 0
	for i, ln := range lines {
		offsets[i] = pos
		pos += len(ln) + 1
	}

	var out []funcBlock
	for i := 0; i < len(lines); i++ {
		m := rePyDefDecl.FindStringSubmatch(lines[i])
		if len(m) < 3 {
			continue
		}
		indent := len(strings.ReplaceAll(m[1], "\t", "    "))
		name := m[2]
		startByte := offsets[i]
		endLine := i + 1
		// Skip multi-line signature until ':'
		sigEnd := i
		for sigEnd < len(lines) && !strings.Contains(lines[sigEnd], ":") {
			sigEnd++
		}
		endLine = sigEnd + 1
		for endLine < len(lines) {
			trimmed := strings.TrimSpace(lines[endLine])
			if trimmed == "" {
				endLine++
				continue
			}
			curIndent := leadingIndent(lines[endLine])
			if curIndent <= indent {
				break
			}
			endLine++
		}
		endByte := len(masked)
		if endLine < len(lines) {
			endByte = offsets[endLine]
		}
		out = append(out, funcBlock{
			name:      name,
			startByte: startByte,
			endByte:   endByte,
			body:      masked[startByte:endByte],
			isPython:  true,
		})
	}
	return out
}

func extractJSFunctions(masked string) []funcBlock {
	var out []funcBlock
	seenStart := map[int]bool{}

	// 1. Named function declarations (handles destructured params `({ a })` and TS return types `: Promise<{ a: string }>`)
	for _, m := range reJSFnDecl.FindAllStringSubmatchIndex(masked, -1) {
		if len(m) < 4 || seenStart[m[0]] {
			continue
		}
		name := masked[m[2]:m[3]]
		braceIdx := findJSFuncBodyBrace(masked, m[1]-1)
		if braceIdx < 0 {
			continue
		}
		endIdx := findMatchingBrace(masked, braceIdx, 16000)
		if endIdx <= braceIdx {
			continue
		}
		seenStart[m[0]] = true
		out = append(out, funcBlock{
			name:      name,
			startByte: m[0],
			endByte:   endIdx,
			body:      masked[m[0]:endIdx],
		})
	}

	// 2. Arrow function declarations (`const f = (...) => { ... }`)
	for _, m := range reJSArrowDecl.FindAllStringSubmatchIndex(masked, -1) {
		if len(m) < 4 || seenStart[m[0]] {
			continue
		}
		name := masked[m[2]:m[3]]
		braceIdx := m[1] - 1
		if braceIdx < 0 || braceIdx >= len(masked) || masked[braceIdx] != '{' {
			continue
		}
		endIdx := findMatchingBrace(masked, braceIdx, 16000)
		if endIdx <= braceIdx {
			continue
		}
		seenStart[m[0]] = true
		out = append(out, funcBlock{
			name:      name,
			startByte: m[0],
			endByte:   endIdx,
			body:      masked[m[0]:endIdx],
		})
	}

	// 3. Class methods (handles destructured params & generic/object TS return types)
	for _, m := range reJSMethodDecl.FindAllStringSubmatchIndex(masked, -1) {
		if len(m) < 4 || seenStart[m[0]] {
			continue
		}
		name := masked[m[2]:m[3]]
		switch name {
		case "if", "for", "while", "switch", "catch", "return", "new", "await", "typeof", "constructor", "else", "function":
			continue
		}
		braceIdx := findJSFuncBodyBrace(masked, m[1]-1)
		if braceIdx < 0 {
			continue
		}
		endIdx := findMatchingBrace(masked, braceIdx, 16000)
		if endIdx <= braceIdx {
			continue
		}
		seenStart[m[0]] = true
		out = append(out, funcBlock{
			name:      name,
			startByte: m[0],
			endByte:   endIdx,
			body:      masked[m[0]:endIdx],
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].startByte < out[j].startByte })
	return out
}

// findJSFuncBodyBrace starts at the opening '(' of a JS/TS parameter list, advances cleanly
// past balanced parameter lists (including destructured `{ a, b }` objects) and optional TS
// return type annotations (including `Promise<{ ok: boolean }>`), and returns the index of
// the function body's opening '{' (or -1 if none, e.g., a call statement or abstract signature).
func findJSFuncBodyBrace(s string, openParenIdx int) int {
	params := extractBalancedParens(s, openParenIdx, 600)
	if params == "" || params[len(params)-1] != ')' {
		return -1
	}
	pos := openParenIdx + len(params)
	limit := minInt(len(s), pos+320)
	angleDepth := 0
	parenDepth := 0
	inReturnType := false
	for i := pos; i < limit; i++ {
		c := s[i]
		if c == ';' || (c == '\n' && !inReturnType && angleDepth == 0 && parenDepth == 0) {
			return -1
		}
		switch c {
		case '<':
			angleDepth++
		case '>':
			if angleDepth > 0 {
				angleDepth--
			}
		case '(':
			parenDepth++
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
		case ':':
			if angleDepth == 0 && parenDepth == 0 {
				inReturnType = true
			}
		case '{':
			if angleDepth > 0 || parenDepth > 0 {
				continue
			}
			// Handle inline object return type `): { ok: boolean } {` by checking if another '{' follows its matching '}'.
			if inReturnType {
				if endObj := findMatchingBrace(s, i, 240); endObj > i && endObj < limit {
					rest := strings.TrimSpace(s[endObj:minInt(limit, endObj+40)])
					if strings.HasPrefix(rest, "{") || strings.HasPrefix(rest, "|") || strings.HasPrefix(rest, "&") {
						i = endObj - 1
						continue
					}
				}
			}
			return i
		}
	}
	return -1
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func findMatchingBrace(s string, openIdx, maxLen int) int {
	if openIdx < 0 || openIdx >= len(s) || s[openIdx] != '{' {
		return -1
	}
	limit := minInt(len(s), openIdx+maxLen)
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
		if c == '{' {
			depth++
		} else if c == '}' {
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return limit
}

func extractBalancedParens(s string, openIdx, maxLen int) string {
	if openIdx < 0 || openIdx >= len(s) || s[openIdx] != '(' {
		return ""
	}
	limit := minInt(len(s), openIdx+maxLen)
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

// maskCodeComments replaces comments and Python docstrings with spaces while strictly
// preserving all newline characters and byte length so line numbers remain 100% exact.
func maskCodeComments(s string, isPy bool) string {
	if isPy {
		return maskPythonCommentsAndDocstrings(s)
	}
	b := []byte(s)
	// Mask /* ... */ block comments preserving newlines
	for _, loc := range reJSBlockComment.FindAllIndex(b, -1) {
		for i := loc[0]; i < loc[1]; i++ {
			if b[i] != '\n' {
				b[i] = ' '
			}
		}
	}
	// Mask // line comments (skipping :// URL schemes!)
	var quote byte
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c == '\n' {
			if quote != '`' {
				quote = 0
			}
			continue
		}
		if quote != 0 {
			if c == '\\' && i+1 < len(b) {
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
		if c == '/' && i+1 < len(b) && b[i+1] == '/' {
			if i > 0 && b[i-1] == ':' {
				continue
			}
			for i < len(b) && b[i] != '\n' {
				b[i] = ' '
				i++
			}
		}
	}
	return string(b)
}

func maskPythonCommentsAndDocstrings(s string) string {
	b := []byte(s)
	n := len(b)
	for i := 0; i < n; {
		// Triple-quoted docstrings/strings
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
		// Single/double quoted strings (skip '#' inside strings!)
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
		// Line comment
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

func leadingIndent(line string) int {
	n := 0
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case ' ':
			n++
		case '\t':
			n += 4
		default:
			return n
		}
	}
	return n
}

func firstLine(s string) string {
	if idx := strings.IndexByte(s, '\n'); idx >= 0 {
		return s[:idx]
	}
	return s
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

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
