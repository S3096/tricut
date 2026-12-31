package authsurface

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
	"github.com/S3096/tricut/internal/sourcemask"
)

var (
	// --- TRICUT-AUTH-004A: Loopback Self-Hop & Forwarded-Header Stripping Auth-Tier Bypass ---
	// Strictly require request/peer-IP loopback trust predicate (never Go's `ip.IsLoopback()` SSRF blockers).
	reLoopbackTrustHelper = regexp.MustCompile(`(?is)(?:\b(?:isLoopbackRequest|isLocalRequest|isLocalhostRequest|isLoopbackClient|is_loopback_request)\b[\s\S]{0,360}(?:127\.0\.0\.1|::1|localhost|x-forwarded-for|x-real-ip|remoteAddress|RemoteAddr)|(?:remoteAddress|RemoteAddr|client\.host)[\s\S]{0,220}(?:127\.0\.0\.1|::1)[\s\S]{0,220}(?:x-forwarded-for|x-real-ip))`)
	reSelfOriginTarget    = regexp.MustCompile(`(?i)(?:new\s+URL\s*\([^,\n]+,\s*[^)\n]*(?:nextUrl\.origin|req\.origin|request\.origin|selfOrigin|serverOrigin|localOrigin|baseOrigin|http://(?:127\.0\.0\.1|localhost))|(?:http://(?:127\.0\.0\.1|localhost|\[::1\]):\d+|(?:nextUrl\.origin|req\.origin|selfOrigin|serverOrigin|localBaseUrl))[^\n;]{0,80}(?:\$\{|\+\s*[a-zA-Z_]|%s))`)
	reStripForwardHeaders = regexp.MustCompile(`(?i)(?:headers\.delete\s*\(\s*["']x-(?:forwarded-for|real-ip)["']\s*\)|delete\s+[a-zA-Z0-9_.]+\s*\[\s*["']x-(?:forwarded-for|real-ip)["']\s*\]|Header\.Del\s*\(\s*"X-(?:Forwarded-For|Real-Ip)"\s*\)|headers\.pop\s*\(\s*["']x-(?:forwarded-for|real-ip)["']|stripForward(?:ed)?Headers)`)
	reSelfHopFetchSink    = regexp.MustCompile(`\b(?:fetch|axios(?:\.request)?|httpx\.(?:get|post|request)|client\.Do|http\.DefaultClient\.Do)\s*\(`)
	reProxyTryItCue       = regexp.MustCompile(`(?i)(?:try-?it|playground|proxy|forward|dispatch|invoke|relay)`)
	reStrictAdminOrBlock  = regexp.MustCompile(`(?i)(?:requireAdmin|require_admin|assertLoopback|isAdmin|BLOCKED_INTERNAL_PREFIXES|allowedProxyPaths|ALLOWED_PROXY_PREFIXES|forbiddenInternal)`)

	// --- TRICUT-AUTH-004B: Scoped-Role RPC Optional-Field Short-Circuit & runNow/rerun Asymmetry ---
	reOptionalFieldAuthSC = regexp.MustCompile(`(?i)\b(?:params|input|args|body|payload)\??\.([a-zA-Z_][a-zA-Z0-9_]*)\s*&&\s*(?:await\s+)?([a-zA-Z_][a-zA-Z0-9_.]*(?:enforce|check|verify|require|assert|validate|authorize|guard)[a-zA-Z0-9_]*(?:Role|Limit|Caller|Scope|Access|Perm|Permission|Owner|Admin|Auth|Tenant|Policy|Team)[a-zA-Z0-9_]*)\s*\(`)
	reOptionalTernarySC   = regexp.MustCompile(`(?i)\b(?:params|input|args|body|payload)\??\.([a-zA-Z_][a-zA-Z0-9_]*)\s*\?\s*(?:await\s+)?([a-zA-Z_][a-zA-Z0-9_.]*(?:enforce|check|verify|require|assert|validate|authorize|guard)[a-zA-Z0-9_]*(?:Role|Limit|Caller|Scope|Access|Perm|Permission|Owner|Admin|Auth|Tenant|Policy|Team)[a-zA-Z0-9_]*)\s*\([^)\n]*\)\s*:\s*(?:false|null|undefined|true)`)
	reBoolGateCondPrefix  = regexp.MustCompile(`(?i)(?:\bif\s*\([^)\n]*$|\breturn\s+[^\n;]*$)`)
	reOptionalFailClosed  = regexp.MustCompile(`(?i)(?:else\s*\{[^}]{0,160}(?:throw|return\s+(?:false|403|err)|Forbidden|Unauthorized)|!\s*(?:params|input|args|body)\??\.[a-zA-Z0-9_]+\s*\)\s*(?:\{\s*)?(?:throw|return))`)

	reRPCSecGuardCall     = regexp.MustCompile(`(?i)\b((?:enforce|check|verify|require|assert|validate|authorize)[A-Za-z0-9_]*(?:Role|Limit|Caller|Scope|Access|Perm|Permission|Owner|Admin|Auth|Policy|Restriction)|canManage[A-Za-z0-9_]*|isAllowedCaller)\s*\(`)
	reRPCLifecycleMethod  = regexp.MustCompile(`(?m)^[ \t]*(?:(?:async\s+)?(?:def\s+)?(?:update|delete|remove|edit|patch|create)[A-Za-z0-9_]*\s*(?:\([^)\n]*\)|:\s*(?:async\s*)?\([^)\n]*\)\s*=>)|["'](?:update|delete|remove|edit|patch|create)[A-Za-z0-9_./-]*["']\s*:\s*(?:async\s*)?\()`)
	reRPCRunNowMethod     = regexp.MustCompile(`(?m)^[ \t]*(?:(?:async\s+)?(runNow|rerun|reRun|executeNow|triggerNow|run_now|execute_now|trigger_now)\s*(?:\([^)\n]*\)|:\s*(?:async\s*)?\([^)\n]*\)\s*=>)|["']([a-zA-Z0-9_./-]*(?:runNow|rerun|reRun|executeNow|triggerNow|run_now|execute_now))["']\s*:\s*(?:async\s*)?\(|(?:async\s+)?def\s+(run_now|rerun|execute_now|trigger_now)\s*\()`)
	reReplyUntypedFast    = regexp.MustCompile(`(?i)(?:\b(?:params|msg|message|input)\??\.type\s*(?:===?|==)\s*(?:undefined|null|None)|!\s*(?:params|msg|message|input)\??\.type\b)`)
	reReplyRejectBranch   = regexp.MustCompile(`(?i)(?:\bthrow\s+|\braise\s+|\breturn\s+(?:false|null|undefined|None|400|403|Err\s*\()|\bstatus\s*\(\s*(?:400|403)\s*\))`)
	reReplyDeliveryCue    = regexp.MustCompile(`(?i)(?:\b(?:reply|deliver|send|dispatch|forward|route|enqueue|post|emit|save|insert|append)\w*\s*\(|kind\s*:\s*["']reply["']|type\s*:\s*["']reply["'])`)
	reConversationLookup  = regexp.MustCompile(`(?i)(?:hasConversation|findConversation|getConversation|conversationExists|lookupConversation|assertConversation|conversations\.get\s*\(|conversations\.has\s*\()`)
	rePeerMailContext     = regexp.MustCompile(`(?i)(?:conversationId|conversation_id|peerMail|peer_mail|mailReply|sendReply|replyTo)`)
)

// checkLoopbackSelfHopAndRPCAuthAsymmetry detects TRICUT-AUTH-004:
//   - 4A: Loopback self-hop & forwarded-header stripping auth-tier bypass (remote route proxies
//     caller-supplied paths to localhost/own-origin while stripping x-forwarded-for/x-real-ip,
//     spoofing sibling loopback-only trust checks).
//   - 4B: Scoped-role RPC optional-field authorization short-circuit (`params.target && await enforceRoleLimit(...)`),
//     sibling `runNow`/`rerun` immediate-execution methods omitting auth helpers enforced on
//     `update`/`delete`, and untyped peer-mail reply fast-paths skipping conversation existence checks.
func checkLoopbackSelfHopAndRPCAuthAsymmetry(group []model.Asset, maskedByIdx []string) []model.Finding {
	var out []model.Finding

	// Pass 1 (4A): Detect loopback trust oracles strictly partitioned by language family.
	loopbackOracleByLang := map[string]string{}
	for i, a := range group {
		lang := v21LangFamily(filepath.Ext(a.Path))
		if lang == "" || loopbackOracleByLang[lang] != "" {
			continue
		}
		if reLoopbackTrustHelper.MatchString(maskedByIdx[i]) {
			loopbackOracleByLang[lang] = filepath.Base(a.Path)
		}
	}

	// Pass 2: Evaluate each asset for 4A (if same-language oracle present) and 4B (intra-file RPC registry checks).
	for i, a := range group {
		ext := strings.ToLower(filepath.Ext(a.Path))
		lang := v21LangFamily(ext)
		m := maskedByIdx[i]

		// 4A: Loopback self-hop & forwarded-header stripping auth-tier bypass.
		loopbackOracleFile := loopbackOracleByLang[lang]
		if loopbackOracleFile != "" && reSelfOriginTarget.MatchString(m) && reSelfHopFetchSink.MatchString(m) {
			stripsFwd := reStripForwardHeaders.MatchString(m)
			isProxyRoute := reProxyTryItCue.MatchString(m) || reProxyTryItCue.MatchString(a.Path)
			if (stripsFwd || isProxyRoute) && !reStrictAdminOrBlock.MatchString(m) {
				loc := reSelfOriginTarget.FindStringIndex(m)
				line := v21LineNum(a.Content, loc[0])
				reason := "constructs a self-origin/loopback outbound fetch with caller-supplied path"
				if stripsFwd {
					reason = "strips X-Forwarded-For/X-Real-IP headers and self-hops caller-supplied path to own loopback origin"
				}
				out = append(out, model.Finding{
					ID:            fmt.Sprintf("TRICUT-AUTH-004:%s:%d", a.ID, line),
					RuleID:        "TRICUT-AUTH-004",
					Title:         "Loopback Self-Hop Auth-Tier Bypass (Spoofs Loopback Trust via Own-Origin Proxy Request)",
					TitleZH:       "环回自跳鉴权降级绕过（代理接口剥离转发头并请求本机地址伪造环回信任）",
					Description:   fmt.Sprintf("Sibling module `%s` grants elevated trust to loopback (`127.0.0.1`/`::1`) callers, yet this route %s, allowing remote lower-privilege callers to spoof loopback origin and invoke loopback-only admin or execution endpoints.", loopbackOracleFile, reason),
					DescriptionZH: fmt.Sprintf("同仓 `%s` 对本地回环（`127.0.0.1`/`::1`）请求授予更高信任级别，但该接口%s，远程低权限用户可借此绕过环回校验并直接调用本地高危管理/执行接口。", loopbackOracleFile, reason),
					Severity:      model.SeverityCritical,
					CVSS:          9.9,
					OWASPASI:      []string{"ASI03", "ASI07"},
					CWE:           []string{"CWE-287", "CWE-918", "CWE-290"},
					Adapter:       a.Adapter,
					AssetID:       a.ID,
					FilePath:      a.Path,
					Line:          line,
					Evidence:      fmt.Sprintf("%s (bypasses loopback trust check in %s)", v21Compact(m[loc[0]:v21MinInt(len(m), loc[1])]), loopbackOracleFile),
					Remediation:   "Never trust peer IP alone for admin authorization when any route proxies to localhost/own origin; require cryptographic bearer tokens on all privileged routes, enforce a strict target path allowlist, and preserve client forwarding identity.",
					RemediationZH: "禁止仅凭来源 IP 授予管理权限；为所有高危路由强制要求加密令牌鉴权，对代理/试跑路由实施严格路径白名单，且禁止剥离客户端原始转发身份头。",
					FixCost:       1,
				})
			}
		}

		if ext != ".ts" && ext != ".tsx" && ext != ".js" && ext != ".jsx" && ext != ".mjs" && ext != ".py" {
			continue
		}

		// 4B-1: Optional-field authorization short-circuit (`params.target && await enforceRoleLimit(...)`).
		// Exclude fail-closed boolean gates like `if (params.x && checkAdmin(params.x))` or `return params.x && checkAdmin(...)`.
		scFired := false
		for _, reSC := range []*regexp.Regexp{reOptionalFieldAuthSC, reOptionalTernarySC} {
			for _, loc := range reSC.FindAllStringSubmatchIndex(m, -1) {
				if len(loc) < 6 {
					continue
				}
				lineStart := strings.LastIndexByte(m[:loc[0]], '\n') + 1
				linePrefix := m[lineStart:loc[0]]
				if reBoolGateCondPrefix.MatchString(linePrefix) {
					continue
				}
				after := m[loc[1]:v21MinInt(len(m), loc[1]+260)]
				before := m[v21MaxInt(0, loc[0]-180):loc[0]]
				if reOptionalFailClosed.MatchString(before + after) {
					continue
				}
				fieldName := m[loc[2]:loc[3]]
				guardFn := m[loc[4]:loc[5]]
				line := v21LineNum(a.Content, loc[0])
				out = append(out, model.Finding{
					ID:            fmt.Sprintf("TRICUT-AUTH-004:%s:%d", a.ID, line),
					RuleID:        "TRICUT-AUTH-004",
					Title:         fmt.Sprintf("Scoped-Role RPC Authorization Short-Circuit Behind Optional Field `.%s`", fieldName),
					TitleZH:       fmt.Sprintf("RPC 角色授权校验被可选字段 `.%s` 短路绕过（省略该字段即可跳过鉴权）", fieldName),
					Description:   fmt.Sprintf("Authorization guard `%s(...)` is short-circuited behind optional caller-supplied field `.%s` without a fail-closed fallback. A low-privilege caller can simply omit `.%s` to bypass role/scope restrictions entirely.", guardFn, fieldName, fieldName),
					DescriptionZH: fmt.Sprintf("授权函数 `%s(...)` 被置于外部可选字段 `.%s` 的条件短路之后且缺少默认拒绝分支，低权限调用方只需省略 `.%s` 即可完全绕过角色与作用域限制。", guardFn, fieldName, fieldName),
					Severity:      model.SeverityCritical,
					CVSS:          9.1,
					OWASPASI:      []string{"ASI03"},
					CWE:           []string{"CWE-863", "CWE-636"},
					Adapter:       a.Adapter,
					AssetID:       a.ID,
					FilePath:      a.Path,
					Line:          line,
					Evidence:      v21Compact(m[loc[0]:loc[1]]),
					Remediation:   fmt.Sprintf("Enforce `%s(...)` unconditionally on every caller regardless of whether optional field `.%s` is provided, and fail closed when scope targets are omitted by restricted roles.", guardFn, fieldName),
					RemediationZH: fmt.Sprintf("无论可选字段 `.%s` 是否存在，都必须无条件执行 `%s(...)`，对受限角色省略目标作用域的请求一律默认拒绝。", fieldName, guardFn),
					FixCost:       1,
				})
				scFired = true
				break
			}
			if scFired {
				break
			}
		}

		// 4B-2: Sibling `runNow`/`rerun`/`executeNow` RPC method omitting auth guard enforced on `update`/`delete`.
		if !scFired && reRPCLifecycleMethod.MatchString(m) && reRPCSecGuardCall.MatchString(m) {
			// Verify at least one lifecycle method body actually calls a security guard helper.
			lifecycleGuardName := ""
			for _, lloc := range reRPCLifecycleMethod.FindAllStringIndex(m, -1) {
				body := extractMethodSlice(m, lloc[0], lloc[1], ext)
				if gm := reRPCSecGuardCall.FindStringSubmatch(body); len(gm) >= 2 {
					lifecycleGuardName = gm[1]
					break
				}
			}
			if lifecycleGuardName != "" {
				for _, rloc := range reRPCRunNowMethod.FindAllStringSubmatchIndex(m, -1) {
					methodName := firstGroup(m, rloc)
					body := extractMethodSlice(m, rloc[0], rloc[1], ext)
					if body == "" || reRPCSecGuardCall.MatchString(body) || reStrictAdminOrBlock.MatchString(body) {
						continue
					}
					line := v21LineNum(a.Content, rloc[0])
					out = append(out, model.Finding{
						ID:            fmt.Sprintf("TRICUT-AUTH-004:%s:%d", a.ID, line),
						RuleID:        "TRICUT-AUTH-004",
						Title:         fmt.Sprintf("RPC Execution Method `%s` Omits Role/Scope Guard `%s()` Enforced on Sibling Mutators", methodName, lifecycleGuardName),
						TitleZH:       fmt.Sprintf("RPC 立即执行接口 `%s` 遗漏同胞修改/删除接口强制使用的授权守卫 `%s()`", methodName, lifecycleGuardName),
						Description:   fmt.Sprintf("Sibling lifecycle methods (`update`/`delete`/`create`) in this RPC registry enforce `%s(...)` to restrict low-privilege callers, yet immediate-execution method `%s` omits that authorization guard, allowing unauthorized callers to trigger privileged automations or tasks.", lifecycleGuardName, methodName),
						DescriptionZH: fmt.Sprintf("同文件 RPC 生命周期接口（`update`/`delete`/`create`）均调用了 `%s(...)` 约束低权限角色，但立即执行接口 `%s` 遗漏了该守卫，低权限调用方可直接越权触发高危任务执行。", lifecycleGuardName, methodName),
						Severity:      model.SeverityHigh,
						CVSS:          8.5,
						OWASPASI:      []string{"ASI03"},
						CWE:           []string{"CWE-862", "CWE-863"},
						Adapter:       a.Adapter,
						AssetID:       a.ID,
						FilePath:      a.Path,
						Line:          line,
						Evidence:      fmt.Sprintf("method %s omits %s() enforced on sibling lifecycle RPC methods", methodName, lifecycleGuardName),
						Remediation:   fmt.Sprintf("Enforce `%s(...)` (or declarative method-level authorization middleware) consistently on `%s` and all immediate-execution RPC endpoints.", lifecycleGuardName, methodName),
						RemediationZH: fmt.Sprintf("在 `%s` 及所有立即执行类 RPC 入口统一补齐 `%s(...)` 或声明式方法级鉴权中间件。", methodName, lifecycleGuardName),
						FixCost:       1,
					})
					break
				}
			}
		}

		// 4B-3: Untyped peer-mail reply fast-path (`params.type === undefined`) bypassing conversation existence check.
		// Never flag fail-closed validation branches (`if (!params.type) throw new Error(...)`); require an actual reply/delivery action.
		if rePeerMailContext.MatchString(m) && reConversationLookup.MatchString(m) {
			for _, loc := range reReplyUntypedFast.FindAllStringIndex(m, -1) {
				branchEnd := v21MinInt(len(m), loc[1]+420)
				if brace := strings.IndexByte(m[loc[1]:v21MinInt(len(m), loc[1]+80)], '{'); brace >= 0 {
					openIdx := loc[1] + brace
					if endIdx := sourcemask.FindMatchingBrace(m, openIdx, 900, ext); endIdx > openIdx {
						branchEnd = endIdx
					}
				}
				branch := m[loc[0]:branchEnd]
				if reConversationLookup.MatchString(branch) || reReplyRejectBranch.MatchString(branch) || !reReplyDeliveryCue.MatchString(branch) {
					continue
				}
				line := v21LineNum(a.Content, loc[0])
				out = append(out, model.Finding{
					ID:            fmt.Sprintf("TRICUT-AUTH-004:%s:%d", a.ID, line),
					RuleID:        "TRICUT-AUTH-004",
					Title:         "Untyped Peer-Mail / Reply Fast-Path Bypasses Conversation Existence & Attribution Check",
					TitleZH:       "无类型消息回复快路径绕过会话存在性与归属校验",
					Description:   "This message/RPC delivery handler routes untyped messages (`params.type === undefined`) through a reply fast-path without verifying that the referenced `conversationId` exists (unlike sibling branches), bypassing request-attribution and peer-authorization controls.",
					DescriptionZH: "该消息/RPC 投递逻辑对缺省类型（`params.type === undefined`）的消息直接走回复快路径，未校验所引用的 `conversationId` 是否真实存在，可绕过发起方归属与同级消息权限校验。",
					Severity:      model.SeverityHigh,
					CVSS:          8.0,
					OWASPASI:      []string{"ASI03", "ASI07"},
					CWE:           []string{"CWE-863", "CWE-287"},
					Adapter:       a.Adapter,
					AssetID:       a.ID,
					FilePath:      a.Path,
					Line:          line,
					Evidence:      v21Compact(m[loc[0]:loc[1]]) + " fast-path omits conversation existence lookup",
					Remediation:   "Reject untyped messages (require an explicit message `type`) and verify that `conversationId` exists and belongs to an authorized participant before accepting any reply.",
					RemediationZH: "拒绝缺省 `type` 的消息并强制校验 `conversationId` 真实存在且调用方属于合法会话成员。",
					FixCost:       1,
				})
				break
			}
		}
	}

	return out
}

func extractMethodSlice(masked string, start, sigEnd int, ext string) string {
	if ext == ".py" {
		// Stop cleanly at the next same-or-lower-indent non-blank line so sibling `def` bodies never bleed.
		lineStart := start
		for lineStart > 0 && masked[lineStart-1] != '\n' {
			lineStart--
		}
		baseIndent := 0
		for i := lineStart; i < len(masked) && (masked[i] == ' ' || masked[i] == '\t'); i++ {
			if masked[i] == '\t' {
				baseIndent += 4
			} else {
				baseIndent++
			}
		}
		limit := v21MinInt(len(masked), start+2400)
		cur := sigEnd
		if nl := strings.IndexByte(masked[cur:limit], '\n'); nl >= 0 {
			cur += nl + 1
		} else {
			return masked[start:limit]
		}
		for cur < limit {
			nl := strings.IndexByte(masked[cur:limit], '\n')
			next := limit
			if nl >= 0 {
				next = cur + nl + 1
			}
			raw := masked[cur:next]
			if strings.TrimSpace(raw) != "" {
				ind := 0
				for i := 0; i < len(raw) && (raw[i] == ' ' || raw[i] == '\t'); i++ {
					if raw[i] == '\t' {
						ind += 4
					} else {
						ind++
					}
				}
				if ind <= baseIndent {
					return masked[start:cur]
				}
			}
			cur = next
		}
		return masked[start:limit]
	}
	scanEnd := v21MinInt(len(masked), sigEnd+220)
	brace := strings.IndexByte(masked[sigEnd:scanEnd], '{')
	if brace < 0 {
		return ""
	}
	openIdx := sigEnd + brace
	endIdx := sourcemask.FindMatchingBrace(masked, openIdx, 3000, ext)
	if endIdx <= openIdx {
		endIdx = v21MinInt(len(masked), openIdx+900)
	}
	return masked[start:endIdx]
}

func v21LangFamily(ext string) string {
	switch strings.ToLower(ext) {
	case ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs":
		return "js"
	case ".go":
		return "go"
	case ".py":
		return "py"
	default:
		return ""
	}
}

func firstGroup(s string, sub []int) string {
	for i := 2; i+1 < len(sub); i += 2 {
		if sub[i] >= 0 && sub[i+1] > sub[i] {
			return s[sub[i]:sub[i+1]]
		}
	}
	return ""
}

func v21LineNum(s string, byteIdx int) int {
	if byteIdx <= 0 {
		return 1
	}
	if byteIdx > len(s) {
		byteIdx = len(s)
	}
	return strings.Count(s[:byteIdx], "\n") + 1
}

func v21Compact(s string) string {
	c := strings.Join(strings.Fields(s), " ")
	if len(c) > 140 {
		return c[:137] + "..."
	}
	return c
}

func v21MinInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func v21MaxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
