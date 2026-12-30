package guardaudit

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

var (
	// --- TRICUT-PROXY-001: Unnormalized HTTP Tunnel / Proxy Path-Traversal & Double-Unquote ---
	reProxyURLUnquote   = regexp.MustCompile(`\b(?:unquote|unquote_plus|decodeURIComponent|decodeURI|url\.PathUnescape)\s*\(`)
	reProxyPathAllowRe  = regexp.MustCompile(`(?i)(?:\^/[^\n/]+(?:/\.\*\??|\(\?:/\.\*\)\?)\$|\(\?:/\.\*\)\?\$|allowed_?paths|path_?allowlist|route_?allowlist|tunnel_?policy|proxy_?allowlist|path_?patterns)`)
	reProxyHTTPDispatch = regexp.MustCompile(`(?i)(?:httpx\.AsyncClient|ASGITransport|httpx\.Client|aiohttp\.ClientSession|\bfetch\s*\(|ReverseProxy|http\.NewRequest|upstream_?url|forward_?request)`)
	reProxyPathNormSafe = regexp.MustCompile(`(?i)(?:posixpath\.normpath|os\.path\.normpath|PurePosixPath|path\.posix\.normalize|path\.normalize|path\.Clean|filepath\.Clean|\.resolve\s*\(\s*\)|["']\.\.["']\s+in\s+|includes\s*\(\s*["']\.\.["']\s*\)|contains\s*\(\s*["']\.\.["']\s*\)|strings\.Contains\s*\([^,\n]+,\s*"\.\."|slices\.Contains\s*\([^,\n]+,\s*"\.\."|segment\s*(?:===?|==)\s*["']\.\.["']|reject_?dot_?segments|has_?dot_?segment)`)

	// --- TRICUT-SSRF-004: SSRF Guard Implementation Flaws (Broken Guard Audit) ---
	// 4A: Private-LAN allowlist accidentally permitting is_link_local (169.254.0.0/16 cloud IMDS).
	reLinkLocalAllowed = regexp.MustCompile(`(?i)(?:is_link_local\b|IsLinkLocalUnicast\s*\(\s*\)|169\.254\.)`)
	reLANAllowlistCtx  = regexp.MustCompile(`(?i)(?:allow_?private|private_?lan|allow_?lan|allow_?local|lan_?allowed|is_allowed_?private|private_?allowlist|allow_?internal)`)
	reIMDSCarveout     = regexp.MustCompile(`(?i)(?:169\.254\.169\.254|169\.254\.170\.2|not\s+[a-zA-Z0-9_.]*\.is_link_local|!\s*[a-zA-Z0-9_.]*\.IsLinkLocalUnicast)`)

	// 4B: Incomplete manual hostname/IP SSRF filter (literal === "127.0.0.1" omitting 127.0.0.0/8, ::ffff:, or [::1] brackets).
	reLiteralLoopbackOnly = regexp.MustCompile(`(?i)(?:(?:host|hostname|ip|addr|netloc)\s*(?:===?|==)\s*["']127\.0\.0\.1["']|["']127\.0\.0\.1["']\s*,\s*["']localhost["'])`)
	reLoopbackCIDRCheck   = regexp.MustCompile(`(?i)(?:startsWith\s*\(\s*["']127\.["']|startswith\s*\(\s*["']127\.["']|HasPrefix\s*\([^,\n]+,\s*"127\."|127\.0\.0\.0/8|127\\\.|\bipaddress\.ip_address\b|\bipaddress\.ip_network\b|\bipaddr\.(?:parse|process)\b|\bisInSubnet\b|\[\s*0\s*\]\s*===?\s*127\b|\bnet\.ParseIP\b|\bnetip\.ParseAddr\b|\bis_loopback\b|\bIsLoopback\b|\^127\\\.)`)
	reIPv4MappedCheck     = regexp.MustCompile(`(?i)(?:::ffff:|0:0:0:0:0:ffff|ipv4_mapped|Unmap\s*\(\s*\)|isIPv4Mapped)`)
	reBracketStripCheck   = regexp.MustCompile(`(?i)(?:replace\s*\(\s*(?:/\^\\\[|\\\[|["']\[["'])|strip\s*\(\s*["']\[\]["']|TrimPrefix\s*\([^,\n]+,\s*"\["|net\.SplitHostPort)`)
	reSSRFHostCheckCtx    = regexp.MustCompile(`(?i)(?:169\.254\.169\.254|metadata\.google\.internal|ssrf|is_?private|is_?blocked|blocked_?host|is_?safe_?url|validate_?url|assert_?public|private_?ip)`)

	// 4C-1: Post-validation follow_redirects=True / allow_redirects=True in a function that already calls an SSRF validator.
	reFollowRedirectsTrue = regexp.MustCompile(`(?i)(?:\bfollow_redirects\s*=\s*True\b|\ballow_redirects\s*=\s*True\b|\bredirect\s*:\s*["']follow["'])`)

	// 4C-2: Pre-auth remote attachment/media fetch executed BEFORE caller authorization/allowlist verification.
	reAttachmentFetchSink = regexp.MustCompile(`(?i)\b(?:download_attachment|download_media|fetch_attachment|fetch_media|download_file_from_url|httpx\.get|requests\.get|fetch)\s*\([^)\n]{0,120}(?:attachment|media_?url|file_?url|image_?url|avatar_?url|voice_?url|audio_?url|download_?url)`)
	reCallerAuthzGate     = regexp.MustCompile(`(?i)\b(?:is_?authorized|check_?sender|verify_?sender|allowed_?users|allowed_?senders|sender_?allowlist|is_?allowed_?user|require_?auth|check_?permission|verify_?signature|verify_?webhook)`)
	rePreFetchAuthCheck   = regexp.MustCompile(`(?i)\b(?:is_?authorized|check_?sender|verify_?sender|allowed_?users|allowed_?senders|sender_?allowlist|is_?allowed_?user|require_?auth|check_?permission|verify_?signature|verify_?webhook|verify_?token|check_?token|validate_?token|get_current_user|hmac\.compare_digest|x-hub-signature)\b`)
)

// checkProxyPathTraversalAndDoubleUnquote detects TRICUT-PROXY-001:
// Reverse-proxy / peer-tunnel middleware combining URL `unquote()` with a permissive path regex
// allowlist (`(?:/.*)?$`) and outbound HTTP client dispatch (`httpx`/`fetch`/`ASGITransport`)
// without normalizing dot segments (`normpath`/`Clean`) or rejecting `..` path segments.
func checkProxyPathTraversalAndDoubleUnquote(a model.Asset, masked, ext string) []model.Finding {
	switch ext {
	case ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".go":
	default:
		return nil
	}
	if !reProxyURLUnquote.MatchString(masked) || !reProxyPathAllowRe.MatchString(masked) || !reProxyHTTPDispatch.MatchString(masked) {
		return nil
	}
	if reProxyPathNormSafe.MatchString(masked) {
		return nil
	}
	// Correlate `unquote`/`decodeURIComponent`/`PathUnescape` with either the path allowlist or
	// HTTP dispatch within ±600 bytes (or same function) so unrelated utilities in huge files don't collide.
	var hitLoc []int
	for _, loc := range reProxyURLUnquote.FindAllStringIndex(masked, -1) {
		win := masked[maxInt(0, loc[0]-600):minInt(len(masked), loc[1]+600)]
		if reProxyPathAllowRe.MatchString(win) || reProxyHTTPDispatch.MatchString(win) {
			hitLoc = loc
			break
		}
	}
	if hitLoc == nil {
		return nil
	}
	line := lineNumber(a.Content, hitLoc[0])
	ev := compactSnippet(masked[hitLoc[0]:minInt(len(masked), hitLoc[0]+96)])
	return []model.Finding{{
		ID:            fmt.Sprintf("TRICUT-PROXY-001:%s:%d", a.ID, line),
		RuleID:        "TRICUT-PROXY-001",
		Title:         "Unnormalized HTTP Proxy / Tunnel Policy Path-Traversal & Double-Unquote Bypass",
		TitleZH:       "HTTP 代理/隧道中间件双次 `unquote()` 与未归一化 `..` 路径穿越绕过路由白名单",
		Description:   "This proxy/tunnel middleware URL-decodes incoming paths via `unquote()`/`decodeURIComponent()` and checks them against a permissive regex allowlist (`(?:/.*)?$`) before forwarding through an HTTP client (`httpx`/`fetch`/`ASGITransport`) without normalizing or rejecting `.`/`..` segments. Encoded traversal segments (`%2e%2e` / `%252e%252e`) pass the regex allowlist and normalize at dispatch time to reach restricted internal/admin endpoints.",
		DescriptionZH: "该代理/隧道中间件对请求路径执行 `unquote()`/`decodeURIComponent()` 后直接用 `(?:/.*)?$` 正则白名单校验，却未归一化路径或拒绝 `.`/`..` 点段，随后交由自动按 RFC 3986 归一化路径的 HTTP 客户端转发，攻击者可通过编码 `..` 穿透至受限管理接口。",
		Severity:      model.SeverityHigh,
		CVSS:          8.6,
		OWASPASI:      []string{"ASI02", "ASI07"},
		CWE:           []string{"CWE-22", "CWE-436"},
		Adapter:       a.Adapter,
		AssetID:       a.ID,
		FilePath:      a.Path,
		Line:          line,
		Evidence:      fmt.Sprintf("%s paired with regex path allowlist and HTTP dispatch without dot-segment rejection", ev),
		Remediation:   "Do not double-decode URL paths; split raw path segments, reject any `.`, `..`, `%2e`, `%2f`, or `\\` segments before allowlist evaluation, and normalize with `posixpath.normpath`/`path.Clean` prior to both authorization and upstream dispatch.",
		RemediationZH: "禁止对已解码路径二次 `unquote()`；在白名单校验前按 `/` 分段严格拒绝 `.`、`..`、`%2e`、`%2f`、`\\` 并统一归一化，确保校验路径与上游实际请求路径完全一致。",
		FixCost:       1,
	}}
}

// checkBrokenSSRFGuards detects TRICUT-SSRF-004 across Python, JS/TS, and Go:
//   - 4A: Private-LAN allowlist erroneously includes `is_link_local` (`169.254.0.0/16` IMDS).
//   - 4B: Manual string-based SSRF blocklist checks only literal `127.0.0.1` (missing `127.0.0.0/8`),
//     omits `::ffff:` IPv4-mapped IPv6, or forgets to strip `[...]` brackets from WHATWG `url.hostname`.
//   - 4C: Function validates URL via SSRF guard yet passes `follow_redirects=True` / `allow_redirects=True`,
//     or fetches a remote attachment URL before running caller-authorization checks.
func checkBrokenSSRFGuards(a model.Asset, masked, ext string) []model.Finding {
	isPy := ext == ".py"
	isJS := ext == ".ts" || ext == ".tsx" || ext == ".js" || ext == ".jsx" || ext == ".mjs"
	isGo := ext == ".go"
	if !isPy && !isJS && !isGo {
		return nil
	}

	var out []model.Finding

	// 4A: Private-LAN allowlist mistakenly allowing link-local (169.254.0.0/16 cloud IMDS).
	// Scoped per enclosing function so a negative blocklist predicate (`def is_blocked_ip(...)`
	// returning True on `is_link_local`) never false-positives as an allowlist.
	if reLANAllowlistCtx.MatchString(masked) && reLinkLocalAllowed.MatchString(masked) && !reIMDSCarveout.MatchString(masked) {
		type fnSlice struct {
			name      string
			startByte int
			body      string
		}
		var scopes []fnSlice
		if isPy || isJS {
			for _, fn := range extractFunctions(masked, isPy) {
				scopes = append(scopes, fnSlice{name: fn.name, startByte: fn.startByte, body: fn.body})
			}
		} else if isGo {
			fset := token.NewFileSet()
			if f, err := parser.ParseFile(fset, a.Path, a.Content, 0); err == nil {
				for _, d := range f.Decls {
					fd, ok := d.(*ast.FuncDecl)
					if !ok || fd.Body == nil || fd.Name == nil {
						continue
					}
					start := fset.Position(fd.Pos()).Offset
					end := fset.Position(fd.End()).Offset
					if start >= 0 && end > start && end <= len(masked) {
						scopes = append(scopes, fnSlice{name: fd.Name.Name, startByte: start, body: masked[start:end]})
					}
				}
			}
		}
		if len(scopes) == 0 {
			scopes = []fnSlice{{name: "", startByte: 0, body: masked}}
		}
		for _, sc := range scopes {
			if !reLinkLocalAllowed.MatchString(sc.body) || reIMDSCarveout.MatchString(sc.body) {
				continue
			}
			isNegPred := sc.name != "" && reNegativePredName.MatchString(sc.name) && !rePositivePredName.MatchString(sc.name)
			for _, loc := range reLinkLocalAllowed.FindAllStringIndex(sc.body, -1) {
				before := strings.ToLower(sc.body[maxInt(0, loc[0]-260):loc[0]])
				after := strings.ToLower(sc.body[loc[1]:minInt(len(sc.body), loc[1]+260)])
				if isNegPred {
					// In a blocklist predicate (`is_blocked_ip`), returning True on `is_link_local` is SAFE;
					// only flag if `is_link_local` is paired with LAN allowlist to return False (unblocking IMDS).
					idxUnblock := firstPos(after, "return false")
					idxBlock := firstPos(after, "return true", "raise ", "throw ", "reject(", "return err")
					if !reLANAllowlistCtx.MatchString(before) || idxUnblock < 0 || (idxBlock >= 0 && idxBlock < idxUnblock) {
						continue
					}
				} else {
					hasAllowCtx := reLANAllowlistCtx.MatchString(before) || strings.Contains(before, "allow") || strings.Contains(after, "return true") || strings.Contains(after, "return nil")
					idxAllow := firstPos(after, "return true", "return ok", "return nil")
					idxDeny := firstPos(after, "return false", "raise ", "return err", "return fmt.errorf", "return errors.new", "throw ", "reject(", "block")
					if !hasAllowCtx || idxAllow < 0 || (idxDeny >= 0 && idxDeny < idxAllow) {
						continue
					}
				}
				absPos := sc.startByte + loc[0]
				line := lineNumber(a.Content, absPos)
				ev := compactSnippet(sc.body[loc[0]:minInt(len(sc.body), loc[1]+48)])
				out = append(out, model.Finding{
					ID:            fmt.Sprintf("TRICUT-SSRF-004:%s:%d", a.ID, line),
					RuleID:        "TRICUT-SSRF-004",
					Title:         "SSRF Private-LAN Allowlist Accidentally Permits Link-Local Cloud IMDS (`is_link_local` / `169.254.0.0/16`)",
					TitleZH:       "SSRF 内网放行白名单误含链路本地地址（`is_link_local`），暴露云元数据服务 `169.254.169.254`",
					Description:   "This private-LAN SSRF allowlist includes `is_link_local` (`169.254.0.0/16`) without explicitly blocking `169.254.169.254` / `169.254.170.2`. Enabling private-LAN mode inadvertently exposes cloud instance metadata credentials (AWS/GCP/Azure/Alibaba IMDS) to SSRF.",
					DescriptionZH: "该私有内网白名单在放行局域网地址时误将 `is_link_local`（`169.254.0.0/16`）一并放行，且未显式排除 `169.254.169.254`/`169.254.170.2`，开启内网访问即会暴露云元数据服务凭证。",
					Severity:      model.SeverityHigh,
					CVSS:          8.6,
					OWASPASI:      []string{"ASI02", "ASI03"},
					CWE:           []string{"CWE-918"},
					Adapter:       a.Adapter,
					AssetID:       a.ID,
					FilePath:      a.Path,
					Line:          line,
					Evidence:      fmt.Sprintf("private-LAN allowlist includes link-local range without IMDS carveout: %s", ev),
					Remediation:   "Remove `is_link_local` from private-LAN allowlists and unconditionally block `169.254.0.0/16`, `fe80::/10`, `100.64.0.0/10`, and `fd00:ec2::254` even when RFC 1918 LAN access is enabled.",
					RemediationZH: "将 `is_link_local` 从私有内网放行白名单中彻底移除，即便开启 RFC 1918 内网访问也必须无条件封禁 `169.254.0.0/16`、`fe80::/10` 与 `fd00:ec2::254`。",
					FixCost:       1,
				})
				return out
			}
		}
	}

	// 4B: Manual hostname/IP SSRF filter checks only literal `127.0.0.1` (missing 127.0.0.0/8, ::ffff:, or [::1] brackets).
	if reSSRFHostCheckCtx.MatchString(masked) && reLiteralLoopbackOnly.MatchString(masked) && !reLoopbackCIDRCheck.MatchString(masked) {
		loc := reLiteralLoopbackOnly.FindStringIndex(masked)
		line := lineNumber(a.Content, loc[0])
		ev := compactSnippet(masked[loc[0]:minInt(len(masked), loc[1]+48)])
		missingDetails := "127.0.0.0/8 CIDR"
		if isJS && !reBracketStripCheck.MatchString(masked) {
			missingDetails += ", IPv6 bracket stripping"
		}
		if !reIPv4MappedCheck.MatchString(masked) {
			missingDetails += ", ::ffff: IPv4-mapped IPv6 unmapping"
		}
		out = append(out, model.Finding{
			ID:            fmt.Sprintf("TRICUT-SSRF-004:%s:%d", a.ID, line),
			RuleID:        "TRICUT-SSRF-004",
			Title:         "Incomplete String-Based SSRF Blocklist (Literal `127.0.0.1` Check Misses `127.0.0.0/8` & `::ffff:`)",
			TitleZH:       "手写字符串 SSRF 黑名单存在致命遗漏（仅判 `127.0.0.1`，漏放 `127.0.0.0/8` 与 `::ffff:`）",
			Description:   fmt.Sprintf("This SSRF validator compares hostnames against literal `127.0.0.1` without proper CIDR/IP parsing (%s). Attackers trivially bypass the check using `127.0.0.2`, `127.1`, `[::ffff:127.0.0.1]`, or `100.64.0.0/10`.", missingDetails),
			DescriptionZH: fmt.Sprintf("该 SSRF 校验器仅对字面量 `127.0.0.1` 做字符串比对，缺少完整网段与 IP 解析（遗漏 %s），攻击者使用 `127.0.0.2`、`[::ffff:127.0.0.1]` 或 CGNAT 网段即可直接绕过。", missingDetails),
			Severity:      model.SeverityHigh,
			CVSS:          8.2,
			OWASPASI:      []string{"ASI02"},
			CWE:           []string{"CWE-918", "CWE-184"},
			Adapter:       a.Adapter,
			AssetID:       a.ID,
			FilePath:      a.Path,
			Line:          line,
			Evidence:      fmt.Sprintf("literal loopback string check (%s) missing %s", ev, missingDetails),
			Remediation:   "Resolve DNS and classify every resolved IP using structured IP libraries (`ipaddress.ip_address` / `netip.ParseAddr` + `Unmap()`), rejecting loopback (`127.0.0.0/8`, `::1`), RFC 1918, CGNAT (`100.64.0.0/10`), link-local (`169.254.0.0/16`), and IPv4-mapped IPv6 addresses.",
			RemediationZH: "在解析 DNS 后使用标准库 IP 类型（`ipaddress`/`netip.ParseAddr` + `Unmap()`）剥离方括号与 IPv4 映射前缀，统一拒绝回环、私网、CGNAT 与链路本地全部网段。",
			FixCost:       1,
		})
		return out
	}

	// 4C: Function-level checks (Python & JS/TS) for post-validation `follow_redirects=True` or pre-auth attachment fetch.
	if isPy || isJS {
		funcs := extractFunctions(masked, isPy)
		inInnerFunc := func(parentIdx, absOffset int) bool {
			p := funcs[parentIdx]
			for j, other := range funcs {
				if j == parentIdx {
					continue
				}
				if other.startByte > p.startByte && other.endByte <= p.endByte &&
					absOffset >= other.startByte && absOffset < other.endByte {
					return true
				}
			}
			return false
		}
		for fi, fn := range funcs {
			// Skip function signature line so default parameter declarations like `def fetch(url, follow_redirects=True):`
			// never trigger 4C-1 when the body itself enforces `follow_redirects=False` or a response hook.
			sigOffset := 0
			if nl := strings.IndexByte(fn.body, '\n'); nl >= 0 {
				sigOffset = nl + 1
			}
			bodyAfterSig := fn.body[sigOffset:]

			// 4C-1: Calls an SSRF validator AND explicitly enables `follow_redirects=True` / `allow_redirects=True` in the body!
			if reSSRFGuardIdent.MatchString(bodyAfterSig) && reFollowRedirectsTrue.MatchString(bodyAfterSig) &&
				!reRedirectDisabled.MatchString(bodyAfterSig) && !reResponseHookGuard.MatchString(bodyAfterSig) {
				loc := reFollowRedirectsTrue.FindStringIndex(bodyAfterSig)
				line := lineNumber(a.Content, fn.startByte+sigOffset+loc[0])
				out = append(out, model.Finding{
					ID:            fmt.Sprintf("TRICUT-SSRF-004:%s:%d", a.ID, line),
					RuleID:        "TRICUT-SSRF-004",
					Title:         fmt.Sprintf("SSRF Redirect Bypass: `%s()` Validates URL Then Enables `%s`", fn.name, strings.TrimSpace(bodyAfterSig[loc[0]:loc[1]])),
					TitleZH:       fmt.Sprintf("SSRF 重定向绕过：`%s()` 校验 URL 后仍开启 `%s`", fn.name, strings.TrimSpace(bodyAfterSig[loc[0]:loc[1]])),
					Description:   fmt.Sprintf("Function `%s()` calls a one-shot SSRF URL validator yet passes `%s` to its HTTP client, letting an attacker's public URL return a `302` redirect to `http://169.254.169.254/` or localhost services.", fn.name, strings.TrimSpace(bodyAfterSig[loc[0]:loc[1]])),
					DescriptionZH: fmt.Sprintf("函数 `%s()` 虽然在请求前调用了 SSRF URL 校验，但随后向 HTTP 客户端传入了 `%s`，攻击者只需通过公网地址返回 `302` 重定向至 `169.254.169.254` 或内网即可完全绕过防线。", fn.name, strings.TrimSpace(bodyAfterSig[loc[0]:loc[1]])),
					Severity:      model.SeverityHigh,
					CVSS:          8.6,
					OWASPASI:      []string{"ASI02"},
					CWE:           []string{"CWE-918"},
					Adapter:       a.Adapter,
					AssetID:       a.ID,
					FilePath:      a.Path,
					Line:          line,
					Evidence:      fmt.Sprintf("%s() validates URL then calls HTTP client with %s", fn.name, strings.TrimSpace(bodyAfterSig[loc[0]:loc[1]])),
					Remediation:   "Disable automatic redirects (`follow_redirects=False` / `redirect: \"manual\"`) and re-validate every `Location` hop + resolved IP before following.",
					RemediationZH: "禁用自动重定向（`follow_redirects=False` / `redirect: \"manual\"`），在每次跳转前重新校验目标 URL 与解析后的 IP。",
					FixCost:       1,
				})
				return out
			}

			// 4C-2: Pre-auth remote attachment fetch executed BEFORE caller authorization gate in the same function.
			var validFetchLoc []int
			for _, fl := range reAttachmentFetchSink.FindAllStringIndex(bodyAfterSig, -1) {
				absF := fn.startByte + sigOffset + fl[0]
				if inInnerFunc(fi, absF) {
					continue
				}
				// Reject method calls like `db.fetch(attachment_id)` — allow bare `fetch(` or globalThis/window/undici.fetch(`.
				matchedStr := strings.ToLower(strings.TrimSpace(bodyAfterSig[fl[0]:fl[1]]))
				if strings.HasPrefix(matchedStr, "fetch") {
					pre := strings.TrimRight(bodyAfterSig[:fl[0]], " \t")
					if strings.HasSuffix(pre, ".") {
						lowPre := strings.ToLower(pre)
						if !strings.HasSuffix(lowPre, "globalthis.") && !strings.HasSuffix(lowPre, "window.") && !strings.HasSuffix(lowPre, "undici.") {
							continue
						}
					}
				}
				validFetchLoc = fl
				break
			}
			if validFetchLoc == nil {
				continue
			}
			// Suppress if ANY auth/token/signature verification already executed BEFORE this fetch.
			if rePreFetchAuthCheck.MatchString(bodyAfterSig[:validFetchLoc[0]]) {
				continue
			}
			var validAuthLoc []int
			for _, al := range reCallerAuthzGate.FindAllStringIndex(bodyAfterSig, -1) {
				absA := fn.startByte + sigOffset + al[0]
				if inInnerFunc(fi, absA) {
					continue
				}
				if al[0] > validFetchLoc[0] {
					validAuthLoc = al
					break
				}
			}
			if validAuthLoc != nil {
				line := lineNumber(a.Content, fn.startByte+sigOffset+validFetchLoc[0])
				ev := compactSnippet(bodyAfterSig[validFetchLoc[0]:minInt(len(bodyAfterSig), validFetchLoc[1])])
				out = append(out, model.Finding{
					ID:            fmt.Sprintf("TRICUT-SSRF-004:%s:%d", a.ID, line),
					RuleID:        "TRICUT-SSRF-004",
					Title:         fmt.Sprintf("Pre-Auth Remote Attachment Fetch in `%s()` Executes Before Caller Authorization Gate", fn.name),
					TitleZH:       fmt.Sprintf("鉴权前预拉取外部附件：`%s()` 在校验发送者权限之前即下载远程 URL（无鉴权 SSRF）", fn.name),
					Description:   fmt.Sprintf("Handler `%s()` downloads or fetches a remote attachment/media URL (`%s`) before executing caller authorization (`%s`), allowing unauthenticated attackers to trigger server-side requests or exhaust bandwidth/storage before being rejected.", fn.name, ev, strings.TrimSpace(bodyAfterSig[validAuthLoc[0]:validAuthLoc[1]])),
					DescriptionZH: fmt.Sprintf("消息处理器 `%s()` 在调用发送者鉴权（`%s`）之前就先执行了外部附件/媒体拉取（`%s`），未授权外部账号可在被拦截前直接触发服务端 SSRF 或资源耗尽。", fn.name, strings.TrimSpace(bodyAfterSig[validAuthLoc[0]:validAuthLoc[1]]), ev),
					Severity:      model.SeverityHigh,
					CVSS:          8.2,
					OWASPASI:      []string{"ASI02", "ASI03"},
					CWE:           []string{"CWE-918", "CWE-862"},
					Adapter:       a.Adapter,
					AssetID:       a.ID,
					FilePath:      a.Path,
					Line:          line,
					Evidence:      fmt.Sprintf("%s() fetches remote attachment (%s) prior to auth gate", fn.name, ev),
					Remediation:   "Move caller/sender authorization and allowlist checks to the very top of the handler, before fetching any remote attachment URLs (and enforce SSRF private-IP guards on all attachment downloads).",
					RemediationZH: "将发送者身份鉴权与白名单检查前置到处理器最顶部，确保在拒绝未授权请求之后再对合法请求的附件执行带 SSRF 防护的拉取。",
					FixCost:       1,
				})
				return out
			}
		}
	}

	return out
}

func firstPos(s string, subs ...string) int {
	best := -1
	for _, sub := range subs {
		if idx := strings.Index(s, sub); idx >= 0 && (best < 0 || idx < best) {
			best = idx
		}
	}
	return best
}

func compactSnippet(s string) string {
	out := strings.Join(strings.Fields(s), " ")
	if len(out) > 140 {
		return out[:137] + "..."
	}
	return out
}
