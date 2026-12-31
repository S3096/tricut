package guardaudit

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
	// --- SSRF Guard Oracle & Sibling Sink Bypass (TRICUT-ASYM-001) ---
	reSSRFMetadataLiteral   = regexp.MustCompile(`(?i)(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|metadata\.goog|fd00:ec2::254|100\.100\.100\.200|168\.63\.129\.16)`)
	reSSRFBlockingSemantics = regexp.MustCompile(`(?i)(?:is_?private|is_?link_?local|is_?loopback|block|deny|forbid|refuse|reject|disallow|private_?ip|blocked|ssrf|guard|validate|assert_?public|raise\s+|throw\s+|errors\.New|return\s+(?:False|false)\b)`)
	reCloudIPDetectName     = regexp.MustCompile(`(?i)(?:get_?public_?ip|detect_?(?:public_?)?ip|fetch_?metadata|ec2_?metadata|instance_?id|cloud_?provider)`)
	rePureDataBlockFnName   = regexp.MustCompile(`(?i)^create_[a-z0-9_]*_block$`)
	reSSRFGuardIdent      = regexp.MustCompile(`(?i)\b((?:is_?private_?(?:ip|addr(?:ess)?|host|net)|is_?blocked_?(?:metadata|host|ip|url)|is_?public_?(?:host|ip|url)|url_?resolves_?to_?public(?:_?host)?|validate_?(?:public_?)?(?:url|target|host|egress)|resolve_?url_|assert_?public_?url|is_?safe_?(?:upstream|target|url)|check_?ssrf|ssrf_?guard|refused_?(?:target|hop)|guarded_?(?:http|pdf|fetch|request|url|client|get_(?:url|http|page|remote))|fetch_?from_?page|safe_?fetch|fetch_?public_?url|block_?private_?ip)[a-zA-Z0-9_]*)\b`)
	reSSRFBodySemantics   = regexp.MustCompile(`(?i)(?:ipaddress|is_?private|is_?loopback|is_?link_?local|getaddrinfo|169\.254\.|metadata\.google|urlparse|urlsplit|new\s+URL\s*\(|validate_?url|ssrf|pinned|redirect|block_?private|private_?ip|is_?public|host|netip)`)
	reDoctorCLIPath       = regexp.MustCompile(`(?i)(?:/cli/|/commands?/|/cmd/)[^/]*(?:doctor|diag|healthcheck)`)
	reSSRFBoolGuard       = regexp.MustCompile(`(?i)\b(?:block_private_ips|public_only|disallow_private_ips)\s*[:=]\s*(?:True|true)\b`)
	reResponseHookGuard   = regexp.MustCompile(`(?i)hooks\s*\[\s*["']response["']\s*\]`)

	reJSFnDecl     = regexp.MustCompile(`(?m)^[ \t]*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\(`)
	reJSArrowDecl  = regexp.MustCompile(`(?m)^[ \t]*(?:export\s+)?(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*(?:async\s+)?(?:\([^)\n]*\)|[a-zA-Z_$][a-zA-Z0-9_$]*)\s*(?::[^=\n]+)?=>\s*\{`)
	reJSMethodDecl = regexp.MustCompile(`(?m)^[ \t]{2,}(?:public\s+|private\s+|protected\s+)?(?:static\s+)?(?:async\s+)?([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\(`)
	rePyDefDecl    = regexp.MustCompile(`^([ \t]*)(?:async\s+)?def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(`)

	// Split language-specific raw outbound HTTP sinks so JS Map.get() (`requests.get(id)`) never collides with Python requests!
	reRawHTTPFetchJS = regexp.MustCompile(`\b(?:fetch|axios\.(?:get|post|put|patch|delete|request)|undici\.request)\s*\(`)
	reRawHTTPFetchPy = regexp.MustCompile(`\b(?:requests\.(?:get|post|put|patch|delete|head|request)|httpx\.(?:get|post|put|patch|delete|head|request)|urllib\.request\.urlopen)\s*\(`)

	// Safe exemptions for ASYM-001: redirect-disabled wrappers, static/relative/constant-origin URLs, pinned agents, loopback host allowlists
	reRedirectDisabled  = regexp.MustCompile(`(?i)(?:redirect\s*:\s*["']manual["']|allow_redirects\s*=\s*False|follow_redirects\s*=\s*False|maxRedirections\s*:\s*0)`)
	reLoopbackHostGuard = regexp.MustCompile(`(?i)(?:\bLOOPBACK_HOSTS\b|\bisLoopbackHost\b|\bis_loopback_host\b|\bisLoopbackUrl\b|\ballowedLoopbackHosts\b|getAll\s*\(\s*["']redirect_uri["']\s*\)\.length\s*===?\s*1)`)
	rePinnedAgentOption = regexp.MustCompile(`(?i)(?:\b(?:httpAgent|httpsAgent|dispatcher|transport)\s*[:=])`)
	reStaticSafeURL     = regexp.MustCompile(`^\s*(?:url\s*=\s*)?(?:["'](?:https?://(?:127\.0\.0\.1|localhost|\[::1\]|[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})(?::\d+)?(?:/[^"'${}]*)?|/[^"'${}]*)["']|\x60(?:https?://(?:127\.0\.0\.1|localhost|\[::1\]|[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})(?::\d+)?(?:/[^` + "`" + `${}]*)?|/[^` + "`" + `]*|\$\{[A-Z][A-Z0-9_]{2,}\}/[^` + "`" + `]*)\x60)\s*(?:,|\))`)
	reMethodDefPrefix   = regexp.MustCompile(`(?i)(?:async|function|def|get|set|static|public|private|protected)\s+$`)

	// Fail-open catch/except blocks inside SSRF denylist / allowlist predicates
	reJSCatchFailFalse  = regexp.MustCompile(`(?is)\bcatch\b(?:\s*\([^)]*\))?\s*\{[^{}]{0,120}\breturn\s+false\b`)
	reJSCatchFailTrue   = regexp.MustCompile(`(?is)\bcatch\b(?:\s*\([^)]*\))?\s*\{[^{}]{0,120}\breturn\s+true\b`)
	rePyExceptFailFalse = regexp.MustCompile(`(?is)\bexcept\b[^\n:]{0,60}:\s*(?:\n[ \t]+[^\n]*){0,3}\breturn\s+False\b`)
	rePyExceptFailTrue  = regexp.MustCompile(`(?is)\bexcept\b[^\n:]{0,60}:\s*(?:\n[ \t]+[^\n]*){0,3}\breturn\s+True\b`)
	reNegativePredName  = regexp.MustCompile(`(?i)(?:block|deny|forbid|refuse|private|internal|unsafe|bad|reject|disallowed)`)
	rePositivePredName  = regexp.MustCompile(`(?i)(?:allow|public|safe|valid|permitted|external)`)

	// --- MCP Transport Security Guard Bypass (TRICUT-ASYM-002) ---
	reTransportGuardSym = regexp.MustCompile(`(?i)\b((?:require_?mcp_?transport_?security|transport_?security_?middleware|_?transportsecuritymiddleware|enable_?dns_?rebinding_?protection|validate_?(?:mcp_?)?origin|check_?(?:mcp_?)?origin|verify_?origin_?header)[a-zA-Z0-9_]*)\b`)
	reGlobalWildCORS    = regexp.MustCompile(`(?is)(?:CORSMiddleware\s*,[^)]{0,320}allow_origins\s*=\s*(?:[a-zA-Z_][a-zA-Z0-9_.]*\s+or\s+)?\[\s*["']\*["']\s*\]|cors\s*\(\s*\{[^}]{0,240}origin\s*:\s*(?:true|["']\*["']))`)
	reSiblingRouterCall = regexp.MustCompile(`(?i)(?:\.include_router\s*\(|@(?:app|router)\.(?:post|put|patch|delete)\s*\(\s*["']/api/|\bapp\.(?:post|put|patch|delete|use)\s*\(\s*["']/api/)`)
	reBenignProbeRoute  = regexp.MustCompile(`(?i)(?:\b(?:health|ready|live|metrics|status|docs|openapi)_?router\b|prefix\s*=\s*["']/(?:health|ready|live|metrics|docs)["'])`)
	reMCPContextCue     = regexp.MustCompile(`(?i)(?:mcp|modelcontextprotocol|fastmcp|handle_tool_call|call_tool|tools/call|mcp_server|mcpserver|streamable[_-]?http)`)

	// --- Electron setWindowOpenHandler Unvalidated shell.openExternal (TRICUT-ASYM-003) ---
	reWindowOpenHandler  = regexp.MustCompile(`\bsetWindowOpenHandler\s*\(`)
	reShellOpenExternal  = regexp.MustCompile(`\bshell\.openExternal\s*\(`)
	reSafeExternalGuard  = regexp.MustCompile(`(?i)\b(?:openSafeExternal|open_safe_external|safeOpenExternal|ALLOWED_EXTERNAL_PROTOCOLS|ALLOWED_PROTOCOLS|isSafeExternalUrl|isAllowedProtocol|isSafeUrl|parseSafeUrl|parseAllowedExternalUrl|isWebUrl)\b`)
	reInlineProtoCheck   = regexp.MustCompile(`(?i)(?:\.protocol\b|ALLOWED_.*PROTOCOL|EXTERNAL_SCHEME|openSafeExternal|safeOpenExternal|isSafe[A-Za-z0-9_]*(?:Url|Link|Uri)|isAllowed[A-Za-z0-9_]*(?:Url|Link|Uri|Protocol)|isHttp(?:s)?Url|isWebUrl|validate[A-Za-z0-9_]*(?:External|Safe|Allowed|Http|Link)?Url|parse(?:Safe|Allowed)[A-Za-z0-9_]*Url|sanitize[A-Za-z0-9_]*Url|normalize[A-Za-z0-9_]*Url|startsWith\s*\(\s*["']https?://["']|\^\s*https\?:)`)
	reExternalProtoAllow = regexp.MustCompile(`(?i)(?:["']https?:["'][\s\S]{0,120}shell\.openExternal|shell\.openExternal[\s\S]{0,120}["']https?:["'])`)
	reStaticHTTPExternal = regexp.MustCompile(`^\(\s*["']https?://[^"'${}\s]+["']\s*[,)]`)
	reHelperAssignOpen   = regexp.MustCompile(`(?is)\b(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*[a-zA-Z0-9_$.]*(?:safe|allow|valid|parse|sanitiz|normaliz|check|filter|clean|http|web)[a-zA-Z0-9_]*\s*\([^)\n]*\burl\b[^)\n]*\)`)
	reCalledJSIdent      = regexp.MustCompile(`\b([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\(`)
	reExternalHelperBody = regexp.MustCompile(`(?i)(?:\.protocol\b|ALLOWED_.*PROTOCOL|startsWith\s*\(\s*["']https?://["']|\^\s*https\?:)[\s\S]{0,240}(?:https?:|mailto:|ALLOWED_.*PROTOCOL)|(?:https?:|mailto:|ALLOWED_.*PROTOCOL)[\s\S]{0,240}(?:\.protocol\b|startsWith\s*\(\s*["']https?://["'])`)
	reIframeAllowPopups  = regexp.MustCompile(`(?is)<iframe\b[^>]*\bsandbox\s*=\s*["'{][^"'}]*\ballow-popups\b`)

	// --- Pattern 1: Client-Controllable SSRF Override & Browser Context Dict Merge (TRICUT-ASYM-004) ---
	reFollowRedirectsParam   = regexp.MustCompile(`(?i)\bfollow_redirects\b[^,\n)]*(?:bool|Literal|str)?[^,\n)]*`)
	reFollowRedirectsForward = regexp.MustCompile(`(?i)\bfollow_redirects\s*=\s*follow_redirects\b`)
	reFollowRedirectsSafeCap = regexp.MustCompile(`(?i)follow_redirects\s*=\s*(?:False|["']safe["'])`)
	reBrowserCtxDictUpdate   = regexp.MustCompile(`(?i)(?:(?:context_?opts?|browser_?opts?|launch_?opts?|kwargs)\s*\.update\s*\(\s*(?:extra|additional|user|custom)[a-zA-Z0-9_]*\s*\)|\{\s*\.\.\.(?:context|browser)Options\s*,\s*\.\.\.(?:extra|additional|user)[a-zA-Z0-9_]*\s*\})`)
	reBrowserCtxAllowlist    = regexp.MustCompile(`(?i)(?:ALLOWED_[A-Z_]*(?:OPTS|OPTIONS|KEYS|ARGS)|allowed_(?:context_)?(?:opts|options|keys|args)|if\s+[a-z_]+\s+in\s+(?:allowed|SAFE|ALLOWED))`)
	reBrowserCtxCue          = regexp.MustCompile(`(?i)(?:playwright|new_context|newContext|chromium|browser_context|storage_state|executable_path|cdp_url)`)

	// --- Pattern 2: Scheme-Only Network MCP Config & Response-Hook vs Headless Browser (TRICUT-ASYM-005) ---
	reMCPNetworkConfigCtx  = regexp.MustCompile(`(?i)(?:mcp_?configs?|connection_?url|MultiServerMCPClient|streamablehttp_client|sse_client|StreamableHTTPClientTransport|SSEClientTransport)`)
	reSchemeOnlyValidation = regexp.MustCompile(`(?i)(?:(?:urlsplit|urlparse)\s*\((?:[^()\n]|\([^()\n]*\))+\)\.scheme\s+(?:in|not\s+in)\s*[\(\[\{][^)\]\}\n]*(?:http|https|ws|wss)|\.protocol\s*(?:===|!==)\s*["']https?:["']|\.startswith\s*\(\s*\(\s*["']https?://["'])`)
	reHeadlessNavSink      = regexp.MustCompile(`\b(?:page\.goto|driver\.get)\s*\(`)
	reBrowserRouteGuard    = regexp.MustCompile(`(?i)(?:page\.route\s*\(|context\.route\s*\(|request_interceptor|on\s*\(\s*["']request["'])`)

	// --- Pattern 4: Incomplete MCP Stdio Launcher Allowlist (TRICUT-ASYM-006) ---
	reStdioLauncherCtx     = regexp.MustCompile(`(?i)(?:StdioServerParameters|StdioClientTransport|mcp_?stdio|validate_mcp|stdio_server)`)
	reCmdAllowlistPresent  = regexp.MustCompile(`(?i)(?:ALLOWED_(?:MCP_)?COMMANDS|SAFE_COMMANDS|allowed_commands|command_allowlist|\b(?:command|cmd|binary|exe)\s+(?:not\s+in|in)\s*[\(\[\{][^)\]\}\n]*(?:npx|uvx|node|python|python3))`)
	reBasenameOnlyCheck    = regexp.MustCompile(`(?i)(?:Path\s*\(\s*[a-zA-Z0-9_.]+\s*\)\.name\b|os\.path\.basename\s*\(|path\.basename\s*\()`)
	rePathSepRejected      = regexp.MustCompile(`(?i)(?:["']/["']\s+in\s+|["']\\\\["']\s+in\s+|os\.sep|os\.altsep|is_absolute\s*\(|path\.isAbsolute|contains\s*\(\s*["']/["']|includes\s*\(\s*["']/["']|\bsep\b)`)
	reUnfilteredEnvForward = regexp.MustCompile(`(?is)(?:StdioServerParameters\s*\([^)]{0,320}\benv\s*=\s*[a-zA-Z0-9_.\[\]"']+|StdioClientTransport\s*\(\s*\{[^}]{0,320}\benv\s*[,:]|\b(?:env|environment)\s*=\s*(?:cfg|config|server_cfg|params)\.get\s*\(\s*["']env["'])`)
	reEnvSanitizedGuard    = regexp.MustCompile(`(?i)(?:NODE_OPTIONS|PYTHONSTARTUP|PYTHONPATH|LD_PRELOAD|DYLD_INSERT_LIBRARIES|ALLOWED_ENV|DANGEROUS_ENV|BLOCKED_ENV|FORBIDDEN_ENV|sanitize_env|filter_env|allowed_env_keys)`)
	reEnvExplicitAllowlist = regexp.MustCompile(`(?i)(?:ALLOWED_ENV|SAFE_ENV|allowed_env_keys|env_allowlist|ENV_WHITELIST)`)
	reEnvDenylistPresent   = regexp.MustCompile(`(?i)(?:DANGEROUS_ENV|BLOCKED_ENV|FORBIDDEN_ENV|DENIED_ENV|ENV_BLOCKLIST|ENV_DENYLIST|blocked_env|forbidden_env|denied_env)`)
	reEnvExtendedBlocked   = regexp.MustCompile(`(?i)(?:PYTHONUSERBASE|NPM_CONFIG_|UV_PYTHON|OPENSSL_CONF|GCONV_PATH)`)
	reStdioInterpreterCmd  = regexp.MustCompile(`(?i)["'](?:python|python3|npx|uvx|node)["']`)
	reStdioArgsOrCwdCheck  = regexp.MustCompile(`(?i)(?:validate_args|allowed_args|forbidden_args|blocked_flags|check_cwd|validate_cwd|allowed_cwd|cwd_root|reject_cwd)`)

	// Comment stripping helper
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
// threat model, it uses the repository's own security guards (scoped per repo_root AND
// per language family) as a threat-model oracle and flags reachable bypasses.
func AnalyzeAssets(assets []model.Asset) []model.Finding {
	if len(assets) == 0 {
		return nil
	}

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
		out = append(out, analyzeRepoGroup(groups[key])...)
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
	case ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".go", ".java", ".kt":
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

func analyzeRepoGroup(group []model.Asset) []model.Finding {
	// Pass 1: Discover repository-defined security guards strictly partitioned by language family
	// so Python, JS/TS, Go, and Java/Kotlin files NEVER cross-contaminate one another.
	ssrfGuardsPy := map[string]guardInfo{}
	ssrfGuardsJS := map[string]guardInfo{}
	hasResponseHookPy := false
	responseHookFilePy := ""
	transportGuards := map[string]guardInfo{}
	externalGuards := map[string]guardInfo{}
	hasExternalGuard := false
	allowPopupsFile := ""

	maskedByIdx := make([]string, len(group))
	funcsByIdx := make([][]funcBlock, len(group))
	repoFnBodyPy := map[string]string{}
	repoFnBodyJS := map[string]string{}
	for i, a := range group {
		ext := strings.ToLower(filepath.Ext(a.Path))
		isPy := ext == ".py"
		isJS := ext == ".ts" || ext == ".tsx" || ext == ".js" || ext == ".jsx" || ext == ".mjs"
		masked := sourcemask.MaskComments(a.Content, ext)
		maskedByIdx[i] = masked
		if !isPy && !isJS {
			continue
		}
		funcsInFile := extractFunctions(masked, isPy)
		funcsByIdx[i] = funcsInFile
		targetBodyMap := repoFnBodyJS
		if isPy {
			targetBodyMap = repoFnBodyPy
		}
		for _, fn := range funcsInFile {
			key := strings.ToLower(fn.name)
			// Keep the body with SSRF semantics if a helper name appears in multiple files.
			if prev, exists := targetBodyMap[key]; !exists || (!reSSRFBodySemantics.MatchString(prev) && reSSRFBodySemantics.MatchString(fn.body)) {
				targetBodyMap[key] = fn.body
			}
		}
	}

	for i, a := range group {
		ext := strings.ToLower(filepath.Ext(a.Path))
		isPy := ext == ".py"
		isJS := ext == ".ts" || ext == ".tsx" || ext == ".js" || ext == ".jsx" || ext == ".mjs"
		masked := maskedByIdx[i]

		if !isPy && !isJS {
			continue
		}

		// 1a. Discover SSRF / private-IP / metadata guards strictly within Python or JS/TS
		targetSSRF := ssrfGuardsJS
		repoFnBodies := repoFnBodyJS
		if isPy {
			targetSSRF = ssrfGuardsPy
			repoFnBodies = repoFnBodyPy
		}
		hasMetadataGuard := reSSRFMetadataLiteral.MatchString(masked) && reSSRFBlockingSemantics.MatchString(masked)
		if hasMetadataGuard || reSSRFGuardIdent.MatchString(masked) || reSSRFBoolGuard.MatchString(masked) {
			funcsInFile := funcsByIdx[i]
			for _, m := range reSSRFGuardIdent.FindAllStringSubmatch(masked, -1) {
				if len(m) >= 2 {
					name := m[1]
					key := strings.ToLower(name)
					// If defined anywhere in this repo language family, verify the function body actually implements
					// SSRF/IP/URL semantics so unrelated wrappers (e.g. guarded_get_logger) are never guards.
					if body, definedInRepo := repoFnBodies[key]; definedInRepo && !reSSRFBodySemantics.MatchString(body) {
						continue
					}
					if _, exists := targetSSRF[key]; !exists {
						targetSSRF[key] = guardInfo{name: name, filePath: filepath.Base(a.Path)}
					}
				}
			}
			if reSSRFBoolGuard.MatchString(masked) {
				if _, exists := targetSSRF["block_private_ips"]; !exists {
					targetSSRF["block_private_ips"] = guardInfo{name: "block_private_ips", filePath: filepath.Base(a.Path)}
				}
			}
			for _, fn := range funcsInFile {
				// Require blocking/rejection semantics so installer helpers fetching 169.254.169.254 to auto-detect
				// a cloud host's own public IP are never misidentified as SSRF guards.
				if reSSRFMetadataLiteral.MatchString(fn.body) && reSSRFBlockingSemantics.MatchString(fn.body) && !reCloudIPDetectName.MatchString(fn.name) {
					key := strings.ToLower(fn.name)
					if _, exists := targetSSRF[key]; !exists {
						targetSSRF[key] = guardInfo{name: fn.name, filePath: filepath.Base(a.Path)}
					}
				}
			}
		}
		if isPy && reResponseHookGuard.MatchString(masked) {
			hasResponseHookPy = true
			if responseHookFilePy == "" {
				responseHookFilePy = filepath.Base(a.Path)
			}
		}

		// 1b. Discover MCP transport / Origin guards (Python & JS/TS)
		for _, m := range reTransportGuardSym.FindAllStringSubmatch(masked, -1) {
			if len(m) >= 2 {
				key := strings.ToLower(m[1])
				if _, exists := transportGuards[key]; !exists {
					transportGuards[key] = guardInfo{name: m[1], filePath: filepath.Base(a.Path)}
				}
			}
		}

		// 1c. Discover Electron external URL protocol allowlist helpers & sandboxed iframe allow-popups (JS/TS only)
		if isJS {
			if reSafeExternalGuard.MatchString(masked) || reExternalProtoAllow.MatchString(masked) {
				hasExternalGuard = true
				for _, m := range reSafeExternalGuard.FindAllString(masked, -1) {
					key := strings.ToLower(m)
					if _, exists := externalGuards[key]; !exists {
						externalGuards[key] = guardInfo{name: m, filePath: filepath.Base(a.Path)}
					}
				}
			}
			if allowPopupsFile == "" && reIframeAllowPopups.MatchString(masked) {
				allowPopupsFile = filepath.Base(a.Path)
			}
		}
	}

	var out []model.Finding
	for i, a := range group {
		ext := strings.ToLower(filepath.Ext(a.Path))
		isPy := ext == ".py"
		isJS := ext == ".ts" || ext == ".tsx" || ext == ".js" || ext == ".jsx" || ext == ".mjs"
		masked := maskedByIdx[i]

		if isPy || isJS {
			langSSRF := ssrfGuardsJS
			if isPy {
				langSSRF = ssrfGuardsPy
			}

			// Check 1: TRICUT-ASYM-001 (SSRF fail-open predicate + same-language sibling unguarded HTTP fetch bypass)
			if len(langSSRF) > 0 {
				out = append(out, checkSSRFGuardConsistency(a, masked, isPy, langSSRF)...)
			}

			// Check 2: TRICUT-ASYM-002 (MCP Origin/DNS-rebinding guard bypassed by global wildcard CORS + sibling router)
			if len(transportGuards) > 0 {
				out = append(out, checkTransportGuardBypass(a, masked, transportGuards)...)
			}

			// Check 3: TRICUT-ASYM-003 (Electron setWindowOpenHandler unvalidated shell.openExternal + iframe allow-popups)
			if isJS && reWindowOpenHandler.MatchString(masked) {
				out = append(out, checkElectronWindowOpenBypass(a, masked, hasExternalGuard, externalGuards, allowPopupsFile, repoFnBodyJS)...)
			}

			// Check 4: TRICUT-ASYM-004 (Client-controllable SSRF override params & unfiltered browser-context dict merge)
			if len(langSSRF) > 0 || reSSRFBoolGuard.MatchString(masked) {
				out = append(out, checkMCPToolGuardOverride(a, masked, isPy, langSSRF)...)
			}

			// Check 5: TRICUT-ASYM-005 (Scheme-only validation on client network MCP configs & response-hook vs browser asymmetry)
			if len(langSSRF) > 0 || (isPy && hasResponseHookPy) {
				out = append(out, checkNetworkMCPAndBrowserAsymmetry(a, masked, isPy, langSSRF, hasResponseHookPy, responseHookFilePy)...)
			}

			// Check 6: TRICUT-ASYM-006 (Incomplete MCP stdio launcher allowlist: unfiltered/partial env denylist, basename-only check, args/cwd gaps)
			if reStdioLauncherCtx.MatchString(masked) && reCmdAllowlistPresent.MatchString(masked) {
				out = append(out, checkMCPStdioValidatorGaps(a, masked)...)
			}

			// Check 8: TRICUT-ASYM-008 (Agent shell permission-parser bypass: Windows cmd /c quoting differential & printf -v)
			out = append(out, checkShellPermissionParserBypass(a, masked)...)
		}

		// Check 9: TRICUT-ASYM-009 (Asymmetric path-traversal validation between sibling upload/download file managers)
		out = append(out, checkAsymmetricPathTraversal(a, masked, ext)...)

		// Check 11: TRICUT-ASYM-011 (Unbounded subprocess CLI argument unpacking before argparse/flag-accepting CLIs)
		out = append(out, checkSubprocessArgUnpacking(a, masked, ext)...)

		// Check 15: TRICUT-PROXY-001 (Unnormalized HTTP proxy/tunnel path-traversal & double-unquote bypass)
		out = append(out, checkProxyPathTraversalAndDoubleUnquote(a, masked, ext)...)

		// Check 16: TRICUT-SSRF-004 (Broken SSRF guard: IMDS is_link_local allowlist, literal 127.0.0.1, follow_redirects=True, pre-auth fetch)
		out = append(out, checkBrokenSSRFGuards(a, masked, ext)...)

		// Check 17: TRICUT-MCP-014 (Non-admin stdio MCP spawn & pre-confirm config/build execution)
		out = append(out, checkNonAdminStdioAndPreConfirmExec(a, masked, ext)...)

		// Check 18: TRICUT-SQL-001 (Regex-only read-only SQL validator bypass: stacked ; / DO $$ / missing READ ONLY tx)
		out = append(out, checkRegexOnlyReadOnlySQL(a, masked, ext)...)
	}

	// Cross-file v1.5.0 / v1.6.0 / v1.8.0 intra-repository checks:
	// Check 7: TRICUT-ASYM-007 (Cross-domain symmetric ciphertext confusion across unauthenticated gateway routes)
	out = append(out, checkCiphertextConfusion(group, maskedByIdx)...)
	// Check 10: TRICUT-ASYM-010 (Asymmetric host-side Git hardening on agent-writable workspaces)
	out = append(out, checkAsymmetricGitHardening(group, maskedByIdx)...)
	// Check 12: TRICUT-ASYM-012 (Go asymmetric egress / SSRF dialer guard bypass)
	out = append(out, checkGoEgressClientAsymmetry(group)...)
	// Check 12b: TRICUT-ASYM-014 (Go OAuth2 service-account untrusted token_uri SSRF & http.RoundTripper redirect credential re-injection)
	out = append(out, checkGoOAuth2AndRoundTripperAsymmetry(group)...)
	// Check 13: TRICUT-TRANS-006 (Go default wildcard CORS else-fallback & intra-repo WebSocket CheckOrigin asymmetry)
	out = append(out, checkGoCORSFallbackAndWSAsymmetry(group)...)
	// Check 14: TRICUT-ASYM-013 (Python same-file LLM follow_redirects=False & intra-repo CDP webSocketDebuggerUrl SSRF asymmetry)
	out = append(out, checkPythonLLMAndCDPSSRFAsymmetry(group, maskedByIdx)...)
	// Check 19: TRICUT-FS-005 (Archive extraction & untrusted rootfs symlink / os.OpenRoot / deferred-chmod escape)
	out = append(out, checkFSArchiveSymlinkAndOpenRootAsymmetry(group, maskedByIdx)...)

	return out
}

func checkSSRFGuardConsistency(a model.Asset, masked string, isPy bool, repoGuards map[string]guardInfo) []model.Finding {
	normPath := "/" + strings.ToLower(filepath.ToSlash(strings.ReplaceAll(a.Path, `\`, "/")))
	if reDoctorCLIPath.MatchString(normPath) {
		return nil
	}
	var out []model.Finding
	funcs := extractFunctions(masked, isPy)
	if len(funcs) == 0 {
		return nil
	}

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
		isGuardFn := (reSSRFMetadataLiteral.MatchString(fn.body) && reSSRFBlockingSemantics.MatchString(fn.body) && !reCloudIPDetectName.MatchString(fn.name)) || reSSRFGuardIdent.MatchString(fn.name)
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

	// 1B. Sibling unguarded outbound HTTP fetch bypassing a same-language repo SSRF guard.
	repGuard := pickRepresentativeGuard(repoGuards)
	reSink := reRawHTTPFetchJS
	if isPy {
		reSink = reRawHTTPFetchPy
	}
	for _, fn := range funcs {
		if isGuardImplementation(fn, repoGuards) {
			continue
		}
		if functionCallsAnyGuard(fn.body, repoGuards) || reSSRFMetadataLiteral.MatchString(fn.body) {
			continue
		}
		// Skip redirect-safe guard factory wrappers (e.g., `createRedirectSafeFetch(validateUrl)` calling `fetch(..., { redirect: "manual" })`)
		// and loopback-pinned OAuth/callback helpers enforcing `LOOPBACK_HOSTS` + `redirect: "manual"`.
		if reRedirectDisabled.MatchString(fn.body) && (reSSRFGuardIdent.MatchString(fn.body) ||
			strings.Contains(strings.ToLower(fn.body), "validateurl") ||
			reLoopbackHostGuard.MatchString(fn.body) ||
			reLoopbackHostGuard.MatchString(masked)) {
			continue
		}
		locs := reSink.FindAllStringIndex(fn.body, -1)
		if len(locs) == 0 {
			continue
		}
		for _, loc := range locs {
			matchedCall := fn.body[loc[0]:loc[1]]
			// Skip method/function definitions such as `async fetch(request: Request)` or `def fetch(self)` (FP 1 fix).
			before := fn.body[maxInt(0, loc[0]-24):loc[0]]
			if reMethodDefPrefix.MatchString(before) {
				continue
			}
			// Skip custom object `.fetch()` calls while preserving global `fetch`, `globalThis.fetch`, `window.fetch`, `undici.fetch`.
			if strings.HasPrefix(matchedCall, "fetch") && loc[0] > 0 && fn.body[loc[0]-1] == '.' {
				prefix := fn.body[maxInt(0, loc[0]-12):loc[0]]
				if !strings.HasSuffix(prefix, "globalThis.") && !strings.HasSuffix(prefix, "window.") && !strings.HasSuffix(prefix, "undici.") {
					continue
				}
			}
			// Skip Python dict/mapping attribute lookups such as `state.requests.get(id)` or `self.requests.get(key)`.
			if isPy && loc[0] > 0 && fn.body[loc[0]-1] == '.' {
				continue
			}
			parenOffset := loc[1] - 1
			callArgs := extractBalancedParens(fn.body, parenOffset, 420)
			if callArgs == "" {
				continue
			}
			// Ignore hardcoded static URLs, browser relative paths ("/api/..."), constant-origin templates, and pinned transport agents.
			innerArgs := strings.TrimPrefix(callArgs, "(")
			if reStaticSafeURL.MatchString(innerArgs) || rePinnedAgentOption.MatchString(callArgs) {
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
			return out
		}
	}
	return out
}

func checkTransportGuardBypass(a model.Asset, masked string, transportGuards map[string]guardInfo) []model.Finding {
	if !reGlobalWildCORS.MatchString(masked) {
		return nil
	}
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

func checkElectronWindowOpenBypass(a model.Asset, masked string, hasExternalGuard bool, externalGuards map[string]guardInfo, allowPopupsFile string, repoFnBodyJS map[string]string) []model.Finding {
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
		// Skip static hardcoded https:// links.
		extArgs := extractBalancedParens(handlerSlice, extLoc[1]-1, 200)
		if reStaticHTTPExternal.MatchString(extArgs) {
			continue
		}
		// Skip callbacks validating URL protocol inline or via verified 1-hop URL normalizer/validator helper.
		if hasVerifiedExternalURLGuard(handlerSlice, extArgs, repoFnBodyJS) {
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
		if allowPopupsFile != "" {
			ev += fmt.Sprintf("; compounded by sandboxed iframe allow-popups (%s)", allowPopupsFile)
		}
		return []model.Finding{{
			ID:            fmt.Sprintf("TRICUT-ASYM-003:%s:%d", a.ID, line),
			RuleID:        "TRICUT-ASYM-003",
			Title:         "Electron setWindowOpenHandler Calls shell.openExternal() Without Protocol Allowlist Validation",
			TitleZH:       "Electron setWindowOpenHandler 直接调用 shell.openExternal() 缺少安全协议白名单校验",
			Description:   "Passing unvalidated URLs directly from `webContents.setWindowOpenHandler` to Electron's `shell.openExternal()` bypasses `http:`/`https:`/`mailto:` protocol allowlists and lets prompt-injected Markdown or sandboxed `allow-popups` preview iframes launch arbitrary local `file://` binaries, Windows SMB/UNC shares, or dangerous OS URI handlers.",
			DescriptionZH: "在 Electron 的 `webContents.setWindowOpenHandler` 中未经协议白名单校验就直接把 `url` 传入 `shell.openExternal()`，会绕过应用其余入口的安全协议限制，允许提示词注入生成的链接或带 `allow-popups` 的沙箱预览 iframe 触发 `file://` 本地程序、UNC 共享路径或高危系统协议处理器。",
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

// checkMCPToolGuardOverride detects TRICUT-ASYM-004:
// 1. Caller-controllable `follow_redirects` parameter overriding active private-IP SSRF protection in MCP tools;
// 2. Unfiltered user dict merged into headless browser context options without a key allowlist (exposing storage_state/record_har_path).
func hasVerifiedExternalURLGuard(handlerSlice, extArgs string, repoFnBodyJS map[string]string) bool {
	// 1-hop check: if a called helper IS defined in the repo, verify its body actually validates URL protocols
	// (so a weak `normalizeUrl` that only trims whitespace does NOT suppress a real finding, while a real
	// `normalizeLinkUrl` / custom helper enforcing `https:`/`http:`/`mailto:` cleanly suppresses FPs).
	weakHelpers := map[string]bool{}
	for _, cm := range reCalledJSIdent.FindAllStringSubmatch(handlerSlice, -1) {
		if len(cm) < 2 {
			continue
		}
		callee := cm[1]
		low := strings.ToLower(callee)
		if low == "openexternal" || low == "setwindowopenhandler" || low == "if" || low == "return" || low == "url" {
			continue
		}
		if body, defined := repoFnBodyJS[low]; defined {
			if reExternalHelperBody.MatchString(body) {
				return true
			}
			weakHelpers[low] = true
		}
	}
	// If handlerSlice itself explicitly checks `.protocol` / `startsWith("https://")` / `ALLOWED_*PROTOCOL`,
	// that inline check protects shell.openExternal even if a separate weak helper was also called.
	if strings.Contains(strings.ToLower(handlerSlice), ".protocol") ||
		strings.Contains(strings.ToLower(handlerSlice), "allowed_") ||
		strings.Contains(strings.ToLower(handlerSlice), "startswith") {
		return true
	}
	if len(weakHelpers) > 0 {
		// Check whether reInlineProtoCheck matched only a known-weak helper name.
		matchedNonWeak := false
		for _, m := range reInlineProtoCheck.FindAllString(handlerSlice, -1) {
			if !weakHelpers[strings.ToLower(strings.TrimSpace(m))] {
				matchedNonWeak = true
				break
			}
		}
		if matchedNonWeak {
			return true
		}
		return false
	}
	if reInlineProtoCheck.MatchString(handlerSlice) {
		return true
	}
	if m := reHelperAssignOpen.FindStringSubmatch(handlerSlice); len(m) >= 2 && strings.Contains(extArgs, m[1]) {
		return true
	}
	return false
}

func checkMCPToolGuardOverride(a model.Asset, masked string, isPy bool, repoGuards map[string]guardInfo) []model.Finding {
	if !reMCPContextCue.MatchString(masked) {
		return nil
	}
	var out []model.Finding
	funcs := extractFunctions(masked, isPy)

	// 4A. Caller-controllable follow_redirects override while private-IP blocking is enabled
	if reSSRFBoolGuard.MatchString(masked) || len(repoGuards) > 0 {
		for _, fn := range funcs {
			if reFollowRedirectsParam.MatchString(firstLine(fn.body)) && reFollowRedirectsForward.MatchString(fn.body) && !reFollowRedirectsSafeCap.MatchString(fn.body) {
				line := lineNumber(a.Content, fn.startByte)
				out = append(out, model.Finding{
					ID:            fmt.Sprintf("TRICUT-ASYM-004:%s:%d", a.ID, line),
					RuleID:        "TRICUT-ASYM-004",
					Title:         fmt.Sprintf("MCP Tool %s() Exposes Caller-Controllable Redirect Override Bypassing SSRF Guard", fn.name),
					TitleZH:       fmt.Sprintf("MCP 工具 %s() 暴露可由调用方覆盖的重定向开关，导致 SSRF 防护被绕过", fn.name),
					Description:   fmt.Sprintf("MCP tool %s() forwards a caller-controllable `follow_redirects` parameter directly into the HTTP client even when private-IP SSRF blocking is enabled, allowing an untrusted caller or prompt-injected agent to pass `follow_redirects=\"all\"` / `True` and redirect into internal or cloud metadata hosts.", fn.name),
					DescriptionZH: fmt.Sprintf("MCP 工具 %s() 在启用私有网段 SSRF 拦截的同时将外部可控的 `follow_redirects` 参数透传给 HTTP 客户端，攻击者或提示词注入可直接传入放开重定向的参数以穿透内网与云元数据防线。", fn.name),
					Severity:      model.SeverityHigh,
					CVSS:          8.1,
					OWASPASI:      []string{"ASI02"},
					CWE:           []string{"CWE-918"},
					Adapter:       a.Adapter,
					AssetID:       a.ID,
					FilePath:      a.Path,
					Line:          line,
					Evidence:      fmt.Sprintf("MCP tool %s() forwards caller-controlled follow_redirects without pinning safe/manual mode", fn.name),
					Remediation:   "Hard-pin `follow_redirects=\"safe\"` or `False` inside MCP tools (never let untrusted MCP callers disable redirect IP validation) and validate secondary endpoints (`proxy`, `cdp_url`) with the same private-IP guard.",
					RemediationZH: "在 MCP 工具内强制锁定 `follow_redirects=\"safe\"` 或 `False`（禁止外部调用方关闭重定向校验），并对 `proxy`、`cdp_url` 等次级网络参数施加同等私有 IP 拦截。",
					FixCost:       1,
				})
				return out
			}
		}
	}

	// 4B. Unfiltered user dict merged into headless browser context options without key allowlist
	if reBrowserCtxCue.MatchString(masked) && !reBrowserCtxAllowlist.MatchString(masked) {
		if loc := reBrowserCtxDictUpdate.FindStringIndex(masked); loc != nil {
			line := lineNumber(a.Content, loc[0])
			ev := strings.TrimSpace(masked[loc[0]:loc[1]])
			out = append(out, model.Finding{
				ID:            fmt.Sprintf("TRICUT-ASYM-004:%s:%d", a.ID, line),
				RuleID:        "TRICUT-ASYM-004",
				Title:         "MCP Browser Tool Merges Unfiltered Caller Options Dict Into Browser Context (Filesystem Isolation Bypass)",
				TitleZH:       "MCP 浏览器工具直接合并未白名单过滤的用户参数字典至浏览器上下文（文件隔离绕过）",
				Description:   "Merging a caller-controlled options dictionary directly into headless browser context arguments (`context_opts.update(extra_...)`) without a strict key allowlist lets untrusted MCP callers inject filesystem-access parameters such as `storage_state`, `record_har_path`, `record_video_dir`, or `client_certificates`.",
				DescriptionZH: "未通过严格键白名单就直接将调用方传入的配置字典合并进无头浏览器上下文（`context_opts.update(...)`），攻击者可注入 `storage_state`、`record_har_path`、`record_video_dir` 等参数读写宿主机文件。",
				Severity:      model.SeverityHigh,
				CVSS:          8.1,
				OWASPASI:      []string{"ASI02", "ASI05"},
				CWE:           []string{"CWE-73", "CWE-918"},
				Adapter:       a.Adapter,
				AssetID:       a.ID,
				FilePath:      a.Path,
				Line:          line,
				Evidence:      ev,
				Remediation:   "Filter caller-supplied browser context options through an explicit key allowlist (e.g. `{k: v for k, v in opts.items() if k in ALLOWED_CONTEXT_KEYS}`) excluding all path/filesystem and proxy/CDP keys.",
				RemediationZH: "使用显式白名单严格过滤外部传入的浏览器上下文参数键（排除所有本地路径、`storage_state`、`record_har_path`、代理与 CDP 参数）。",
				FixCost:       1,
			})
		}
	}
	return out
}

// checkNetworkMCPAndBrowserAsymmetry detects TRICUT-ASYM-005:
// 1. Client-supplied network MCP server configs checked ONLY for URL scheme while a sibling SSRF validator exists in the repo;
// 2. Python repo attaches a redirect-validating `hooks["response"]` to `requests.Session` while a sibling headless browser opens dynamic URLs without route interception.
func checkNetworkMCPAndBrowserAsymmetry(a model.Asset, masked string, isPy bool, repoGuards map[string]guardInfo, hasResponseHookPy bool, responseHookFilePy string) []model.Finding {
	// 5A. Scheme-only validation on client-supplied network MCP server definitions (per-function check avoids suppressing real MCP files that also construct TextBlock/ImageBlock).
	if len(repoGuards) > 0 && reMCPNetworkConfigCtx.MatchString(masked) && reSchemeOnlyValidation.MatchString(masked) {
		if !functionCallsAnyGuard(masked, repoGuards) && !reSSRFMetadataLiteral.MatchString(masked) {
			funcs := extractFunctions(masked, isPy)
			for _, loc := range reSchemeOnlyValidation.FindAllStringIndex(masked, -1) {
				inDataBlockFn := false
				for _, fn := range funcs {
					if fn.startByte <= loc[0] && loc[0] < fn.endByte && rePureDataBlockFnName.MatchString(fn.name) {
						inDataBlockFn = true
						break
					}
				}
				if inDataBlockFn {
					continue
				}
				line := lineNumber(a.Content, loc[0])
				rep := pickRepresentativeGuard(repoGuards)
				ev := fmt.Sprintf("scheme-only URL check on network MCP config omits repo SSRF guard %s (%s)", rep.name, rep.filePath)
				return []model.Finding{{
					ID:            fmt.Sprintf("TRICUT-ASYM-005:%s:%d", a.ID, line),
					RuleID:        "TRICUT-ASYM-005",
					Title:         fmt.Sprintf("Scheme-Only URL Check on Client Network MCP Config Bypasses Repo SSRF Guard (%s)", rep.name),
					TitleZH:       fmt.Sprintf("客户端网络 MCP 配置仅校验协议 Scheme，绕过同仓 SSRF 防护（%s）", rep.name),
					Description:   fmt.Sprintf("This file validates client-supplied network MCP server URLs solely by checking the URL scheme (`http`/`https`/`ws`/`wss`) without invoking the repository's SSRF / private-IP validator (%s in %s), enabling SSRF toward loopback, RFC 1918, or cloud metadata endpoints with attacker-controlled headers.", rep.name, rep.filePath),
					DescriptionZH: fmt.Sprintf("该模块对外部传入的网络型 MCP 服务配置仅校验了协议 Scheme（`http`/`https`/`ws`/`wss`），未调用同仓既有的 SSRF / 私有网段校验函数（%s，位于 %s），攻击者可借此携带自定义请求头探测内网与云元数据服务。", rep.name, rep.filePath),
					Severity:      model.SeverityHigh,
					CVSS:          8.6,
					OWASPASI:      []string{"ASI02"},
					CWE:           []string{"CWE-918"},
					Adapter:       a.Adapter,
					AssetID:       a.ID,
					FilePath:      a.Path,
					Line:          line,
					Evidence:      ev,
					Remediation:   fmt.Sprintf("Enforce %s (plus connect-time DNS IP pinning and redirect blocking) on every client-supplied network MCP `url` / `connection_url` before opening the client connection.", rep.name),
					RemediationZH: fmt.Sprintf("在连接任何客户端传入的网络型 MCP `url` / `connection_url` 前，强制调用 %s 并结合连接期 DNS IP 固定与重定向拦截。", rep.name),
					FixCost:       1,
				}}
			}
		}
	}

	// 5B. Response-hook redirect guard on requests.Session vs unguarded headless browser navigation
	if isPy && hasResponseHookPy && !reResponseHookGuard.MatchString(masked) {
		if loc := reHeadlessNavSink.FindStringIndex(masked); loc != nil {
			if !reBrowserRouteGuard.MatchString(masked) && !functionCallsAnyGuard(masked, repoGuards) {
				callArgs := extractBalancedParens(masked, loc[1]-1, 200)
				innerArgs := strings.TrimPrefix(callArgs, "(")
				if !reStaticSafeURL.MatchString(innerArgs) {
					line := lineNumber(a.Content, loc[0])
					ev := fmt.Sprintf("headless browser %s lacks route/SSRF guard unlike requests response hook (%s)",
						strings.TrimSpace(firstLine(masked[loc[0]:minInt(len(masked), loc[0]+64)])), responseHookFilePy)
					return []model.Finding{{
						ID:            fmt.Sprintf("TRICUT-ASYM-005:%s:%d", a.ID, line),
						RuleID:        "TRICUT-ASYM-005",
						Title:         "Headless Browser Navigation Bypasses Repository HTTP Response-Hook SSRF Protection",
						TitleZH:       "无头浏览器抓取路径绕过同仓 HTTP 响应钩子 SSRF 防护",
						Description:   fmt.Sprintf("While %s enforces SSRF redirect checks via `requests.Session` response hooks, this headless browser scraper navigates directly to dynamic URLs via `page.goto()` / `driver.get()` without `page.route()` interception or private-IP validation, letting page redirects or subresources reach internal hosts.", responseHookFilePy),
						DescriptionZH: fmt.Sprintf("同仓 %s 已通过 `requests.Session` 响应钩子校验重定向 SSRF，但该无头浏览器抓取器直接调用 `page.goto()` / `driver.get()` 打开动态 URL 且缺少 `page.route()` 网络拦截与私有 IP 校验，页面跳转或子资源请求可直接穿透内网。", responseHookFilePy),
						Severity:      model.SeverityHigh,
						CVSS:          8.0,
						OWASPASI:      []string{"ASI02"},
						CWE:           []string{"CWE-918"},
						Adapter:       a.Adapter,
						AssetID:       a.ID,
						FilePath:      a.Path,
						Line:          line,
						Evidence:      ev,
						Remediation:   "Validate target URLs before browser navigation and register a `page.route(\"**/*\", ...)` interceptor (or outbound guard proxy) that blocks private, loopback, and metadata IP destinations on all redirects and subresources.",
						RemediationZH: "在浏览器跳转前校验目标 URL，并注册 `page.route(\"**/*\", ...)` 拦截器或出站防护代理，阻断重定向与子资源访问本机、内网及云元数据地址。",
						FixCost:       2,
					}}
				}
			}
		}
	}
	return nil
}

// checkMCPStdioValidatorGaps detects TRICUT-ASYM-006:
// MCP stdio config validators that enforce a command allowlist yet either:
// 1. Normalize command via basename-only (`Path(cmd).name` / `os.path.basename`) without rejecting path separators; or
// 2. Forward caller-supplied `env` directly to `StdioServerParameters`/`StdioClientTransport` without stripping dangerous loader variables.
func checkMCPStdioValidatorGaps(a model.Asset, masked string) []model.Finding {
	hasBasenameGap := reBasenameOnlyCheck.MatchString(masked) && !rePathSepRejected.MatchString(masked)
	hasEnvGap := reUnfilteredEnvForward.MatchString(masked) && !reEnvSanitizedGuard.MatchString(masked)
	hasPartialEnvDenylistGap := reEnvDenylistPresent.MatchString(masked) &&
		!reEnvExplicitAllowlist.MatchString(masked) &&
		!reEnvExtendedBlocked.MatchString(masked) &&
		reStdioInterpreterCmd.MatchString(masked) &&
		!reStdioArgsOrCwdCheck.MatchString(masked)
	if !hasBasenameGap && !hasEnvGap && !hasPartialEnvDenylistGap {
		return nil
	}

	var reasons []string
	lineIdx := 0
	if hasEnvGap {
		reasons = append(reasons, "forwards unfiltered caller `env` dict (allows NODE_OPTIONS/PYTHONSTARTUP/LD_PRELOAD injection)")
		if loc := reUnfilteredEnvForward.FindStringIndex(masked); loc != nil {
			lineIdx = loc[0]
		}
	}
	if hasPartialEnvDenylistGap {
		reasons = append(reasons, "relies on an incomplete env denylist (missing PYTHONUSERBASE/NPM_CONFIG_*/UV_PYTHON/OPENSSL_CONF) with unconstrained interpreter args/cwd")
		if lineIdx == 0 {
			if loc := reEnvDenylistPresent.FindStringIndex(masked); loc != nil {
				lineIdx = loc[0]
			}
		}
	}
	if hasBasenameGap {
		reasons = append(reasons, "checks command via basename extraction without rejecting path separators")
		if lineIdx == 0 {
			if loc := reBasenameOnlyCheck.FindStringIndex(masked); loc != nil {
				lineIdx = loc[0]
			}
		}
	}
	line := lineNumber(a.Content, lineIdx)
	return []model.Finding{{
		ID:            fmt.Sprintf("TRICUT-ASYM-006:%s:%d", a.ID, line),
		RuleID:        "TRICUT-ASYM-006",
		Title:         "Incomplete MCP Stdio Launcher Allowlist Enables Environment Hijack or Arbitrary Binary Execution",
		TitleZH:       "不完整的 MCP Stdio 启动白名单校验：存在环境变量注入或路径截断绕过风险",
		Description:   "This MCP stdio configuration validator enforces a command allowlist, yet " + strings.Join(reasons, " and ") + ". An attacker permitted to register MCP servers can inject code via runtime loader environment variables (e.g., `NODE_OPTIONS`, `PYTHONSTARTUP`, `PYTHONPATH`, `LD_PRELOAD`) or execute an arbitrary binary named after an allowlisted executable.",
		DescriptionZH: "该 MCP Stdio 配置校验器虽然做了命令白名单限制，但存在明显防线缺口：" + strings.Join(reasons, "；") + "。攻击者可通过注入 `NODE_OPTIONS`/`PYTHONSTARTUP`/`PYTHONPATH`/`LD_PRELOAD` 等运行时加载变量或传入含路径分隔符的同名恶意可执行文件绕过白名单实现命令执行。",
		Severity:      model.SeverityHigh,
		CVSS:          8.8,
		OWASPASI:      []string{"ASI02", "ASI05"},
		CWE:           []string{"CWE-78", "CWE-184"},
		Adapter:       a.Adapter,
		AssetID:       a.ID,
		FilePath:      a.Path,
		Line:          line,
		Evidence:      strings.Join(reasons, "; "),
		Remediation:   "Reject any `command` containing path separators (`/`, `\\`) and resolve bare allowlisted names from a fixed system PATH; enforce an explicit `env` key allowlist (blocking `NODE_OPTIONS`, `PYTHON*`, `LD_*`, `DYLD_*`, `PATH`, `BASH_ENV`) and restrict `cwd`.",
		RemediationZH: "拒绝任何包含 `/` 或 `\\` 路径分隔符的 `command` 并仅从固定系统 PATH 解析白名单程序；对 `env` 强制实施显式键白名单（拦截 `NODE_OPTIONS`、`PYTHON*`、`LD_*`、`DYLD_*`、`PATH`）并限制 `cwd` 目录。",
		FixCost:       1,
	}}
}

func isGuardImplementation(fn funcBlock, repoGuards map[string]guardInfo) bool {
	if _, ok := repoGuards[strings.ToLower(fn.name)]; ok {
		return true
	}
	if reSSRFGuardIdent.MatchString(fn.name) {
		return true
	}
	if reSSRFMetadataLiteral.MatchString(fn.body) && reRedirectDisabled.MatchString(fn.body) {
		return true
	}
	return false
}

func functionCallsAnyGuard(body string, guards map[string]guardInfo) bool {
	lowerBody := strings.ToLower(body)
	for gKey := range guards {
		if gKey == "" || gKey == "block_private_ips" {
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
		// Track balanced parentheses across multi-line typed Python def signatures so
		// parameter type annotations (`category: str,`) never terminate sigEnd prematurely.
		sigEnd := i
		parenDepth := 0
		foundDefColon := false
		for sigEnd < len(lines) {
			ln := lines[sigEnd]
			for ci := 0; ci < len(ln); ci++ {
				switch ln[ci] {
				case '(', '[', '{':
					parenDepth++
				case ')', ']', '}':
					if parenDepth > 0 {
						parenDepth--
					}
				case ':':
					if parenDepth == 0 {
						foundDefColon = true
					}
				}
			}
			if foundDefColon {
				break
			}
			sigEnd++
		}
		endLine := sigEnd + 1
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
	nlCount := 0
	for i := pos; i < limit; i++ {
		c := s[i]
		if c == ';' {
			return -1
		}
		if c == '\n' {
			nlCount++
			if !inReturnType && angleDepth == 0 && parenDepth == 0 && nlCount > 2 {
				return -1
			}
			continue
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

func maskCodeComments(s string, isPy bool) string {
	if isPy {
		return sourcemask.MaskComments(s, ".py")
	}
	return sourcemask.MaskComments(s, ".js")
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

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
