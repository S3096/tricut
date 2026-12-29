package bridgeguard

import (
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/S3096/tricut/internal/model"
)

var (
	// --- TRICUT-BRIDGE-001: Weak / Permissive Local Bridge WebSocket Auth ---
	reWSServerCtx = regexp.MustCompile(`(?i)(?:tokio_tungstenite|accept_hdr_async|accept_async|WebSocketUpgrade|new\s+WebSocketServer|ws::WebSocket|gorilla/websocket|websocket\.Upgrader|websockets\.serve|@app\.websocket|LocalAuthMode|AuthMode|browser[_-]?bridge|local[_-]?ws)`)
	reHostLaunch  = regexp.MustCompile(`(?i)(?:Command::new\s*\(|tokio::process::Command::new\s*\(|std::process::Command::new\s*\(|\b(?:relaunch|launch_browser|spawn_browser|spawn_process)\s*\(|\bchild_process\b|\bexecFile(?:Sync)?\s*\(|\bspawn(?:Sync)?\s*\(|exec\.Command(?:Context)?\s*\()`)

	// Permissive / warn-only local auth mode defaults or active bypasses
	reRustDefaultPermissiveAuth = regexp.MustCompile(`(?is)(?:impl\s+Default\s+for\s+[A-Za-z0-9_]*AuthMode\s*\{[\s\S]{0,320}::(?:Warn|None|Permissive|Disabled|Off|AllowAll)\b|#\[\s*default\s*\](?:\s*#\[[^\]]*\])*\s*(?:Warn|None|Permissive|Disabled|Off)\b|unwrap_or\s*\(\s*[A-Za-z0-9_:]*AuthMode::(?:Warn|None|Permissive|Disabled)\s*\)|(?:local_?auth_?mode|auth_?mode)\s*[:=]\s*[A-Za-z0-9_:]*AuthMode::(?:Warn|None|Permissive|Disabled)\b|\ballow_unauthenticated\s*:\s*true\b)`)
	reRustDefaultEnforceAuth    = regexp.MustCompile(`(?is)(?:impl\s+Default\s+for\s+[A-Za-z0-9_]*AuthMode\s*\{[\s\S]{0,320}::(?:Enforce|Strict|Required|Mandatory)\b|#\[\s*default\s*\](?:\s*#\[[^\]]*\])*\s*(?:Enforce|Strict|Required|Mandatory)\b)`)
	reRustWarnArmStart          = regexp.MustCompile(`(?is)(?:(?:LocalAuthMode|AuthMode|Self)::Warn\b[^=\n]{0,60}=>\s*)`)
	reGenericPermissiveAuth     = regexp.MustCompile(`(?i)(?:\b(?:localAuthMode|local_auth_mode|authMode|auth_mode)\s*(?:=|:|\?\?|\|\|)\s*["'](?:warn|none|permissive|disabled|off)["']|\ballowUnauthenticated\s*:\s*true\b|\ballow_unauthenticated\s*=\s*True\b)`)
	reBridgeAuthEnforced        = regexp.MustCompile(`(?i)(?:x-auth-token|verify_?token|check_?auth|validate_?token|constant_?time_?eq|ConstantTimeEq|require_?auth|requireAuth|validate_?origin|check_?origin|CheckOrigin|AuthMode::Enforce|AuthMode::Strict|AuthMode::Required|LocalAuthMode::Enforce|LocalAuthMode::Strict|LocalAuthMode::Required)`)
	reRejectInArm               = regexp.MustCompile(`(?i)(?:\breturn\s+Err\s*\(|\bErr\s*\(|StatusCode::UNAUTHORIZED|StatusCode::FORBIDDEN|\b401\b|\b403\b|reject\s*\(|bail!\s*\()`)

	// --- TRICUT-BRIDGE-002: Cross-Language PowerShell Unicode Smart-Quote Escaping Differential ---
	rePowerShellExec     = regexp.MustCompile(`(?i)(?:Command::new\s*\(\s*["'](?:powershell(?:\.exe)?|pwsh(?:\.exe)?)["']|exec\.Command(?:Context)?\s*\([^;\n]{0,60}"(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)"|\b(?:spawn|execFile)(?:Sync)?\s*\(\s*["'](?:powershell(?:\.exe)?|pwsh(?:\.exe)?)["']|subprocess\.(?:run|Popen|check_output|call)\s*\(\s*\[\s*["'](?:powershell(?:\.exe)?|pwsh(?:\.exe)?)["'])`)
	rePowerShellCmdArg   = regexp.MustCompile(`(?i)["'](?:-Command|-c|/c)["']|(?i)\bpowershell(?:\.exe)?\b[^\n]{0,120}-Command\b`)
	rePowerShellSafeHard = regexp.MustCompile(`(?i)(?:-EncodedCommand\b|-enc\b|\bEncodedCommand\b|\\u\{?201[89ab]\}?|0x201[89ab]|\bsmart_?quote|unicode_?quote|ToBase64String)`)
	rePowerShellEnvParam = regexp.MustCompile(`(?i)\$env:([A-Za-z_][A-Za-z0-9_]*)`)
	reStdWindowsEnvVar   = regexp.MustCompile(`(?i)^(?:TEMP|TMP|APPDATA|LOCALAPPDATA|USERPROFILE|PATH|SYSTEMROOT|PROGRAMFILES|PROGRAMDATA|WINDIR|COMPUTERNAME|USERNAME|HOMEDRIVE|HOMEPATH)$`)
	reASCIIQuoteEscape   = regexp.MustCompile(`(?:\.replace\s*\(\s*(?:'\\''|"'"|/'/g)\s*,\s*(?:"''"|'\\'\\'')\s*\)|\.replaceAll\s*\(\s*(?:["']'["']|/'/g)\s*,\s*["']''["']\s*\)|strings\.ReplaceAll\s*\([^,\n]+,\s*"'"\s*,\s*"''"\s*\)|strings\.Replace\s*\([^,\n]+,\s*"'"\s*,\s*"''"\s*,\s*-1\s*\))`)
	rePSDynamicInterp    = regexp.MustCompile(`(?i)(?:format!\s*\(\s*"(?:[^"\\\n]|\\.)*'[^'\n]*\{[^}]*\}[^'\n]*'|fmt\.Sprintf\s*\(\s*"(?:[^"\\\n]|\\.)*'[^'\n]*%[+#]?[svq][^'\n]*'|f"(?:[^"\\\n]|\\.)*'[^'\n]*\{[^}]*\}[^'\n]*'|\x60(?:[^` + "`" + `\\\n]|\\.)*'[^'\n]*\$\{[^}]+\}[^'\n]*')`)

	// --- TRICUT-BRIDGE-003: Browser Bridge Incomplete Protocol Blocklist (Missing file:) & Unfiltered BiDi/CDP Forwarding ---
	reBrowserBridgeCtx       = regexp.MustCompile(`(?i)(?:\bcdp\b|cdp[_-]|[_-]cdp\b|cdp(?:send|command|client|guard|target)|webdriver|\bbidi\b|bidi[_-]|[_-]bidi\b|bidi(?:send|command|client)|browsingcontext|chrome-extension|devtools|tab_?id|createtarget|browser_?bridge|page\.goto|chromium|firefox)`)
	reBlockedProtoDecl       = regexp.MustCompile(`(?i)\b(?:CDP_BLOCKED_PROTOCOLS|BLOCKED_PROTOCOLS|BLOCKED_SCHEMES|FORBIDDEN_PROTOCOLS|FORBIDDEN_SCHEMES|DISALLOWED_PROTOCOLS|DISALLOWED_SCHEMES|DENIED_PROTOCOLS|DENIED_SCHEMES|UNSAFE_PROTOCOLS|UNSAFE_SCHEMES)\b[^=\n]*=\s*`)
	reProtoAllowlistPresent  = regexp.MustCompile(`(?i)(?:\b(?:ALLOWED_PROTOCOLS|ALLOWED_SCHEMES|SAFE_PROTOCOLS|SAFE_SCHEMES|PERMITTED_SCHEMES)\b|matches!\s*\([^,]+,\s*["']https?["']\s*\|\s*["']https?["']\s*\)|\[\s*["']https?:?["']\s*,\s*["']https?:?["']\s*\]\.(?:includes|contains)\s*\(|\bscheme\b[^\n;]{0,40}\bin\s*[\(\[\{]\s*["']https?["']\s*,\s*["']https?["']\s*[\)\]\}])`)
	reDangerousSchemeColon   = regexp.MustCompile(`(?i)["'](?:javascript:|chrome:|chrome-extension:|about:|data:|devtools:|view-source:|edge:|brave:|moz-extension:)["']`)
	reDangerousSchemeAny     = regexp.MustCompile(`(?i)["'](?:javascript|chrome|chrome-extension|about|data|devtools|view-source|edge|brave|moz-extension):?["']`)
	reFileSchemeStrict       = regexp.MustCompile(`(?i)(?:["']file:["']|starts_?with\s*\(\s*["']file:["']|startsWith\s*\(\s*["']file:["']|\bscheme\s*==\s*["']file["']|\bprotocol\s*===?\s*["']file:["'])`)
	reFileSchemeBare         = regexp.MustCompile(`(?i)["']file:?["']`)
	reInlineDenyWord         = regexp.MustCompile(`(?i)\b(?:block(?:ed|list)?|forbid(?:den)?|deny|denied|disallowed|unsafe_?scheme|blocked_?scheme|blocked_?proto)\b`)
	reBiDiCDPFnDecl          = regexp.MustCompile(`(?im)(?:(?:pub\s+)?(?:async\s+)?fn\s+(handle_bidi_send|bidi_send|handle_cdp_send|cdp_send|send_cdp_command|send_bidi_command|forward_bidi|forward_cdp)\s*\(|(?:export\s+)?(?:async\s+)?function\s+(handleBidiSend|bidiSend|handleCdpSend|cdpSend|sendCdpCommand|sendBidiCommand|forwardBidi|forwardCdp)\s*\(|(?:const|let|var)\s+(handleBidiSend|bidiSend|handleCdpSend|cdpSend|sendCdpCommand|sendBidiCommand|forwardBidi|forwardCdp)\s*=\s*(?:async\s+)?\(|^[ \t]{2,}(?:public\s+|private\s+|protected\s+)?(?:static\s+)?(?:async\s+)?(handleBidiSend|bidiSend|handleCdpSend|cdpSend|sendCdpCommand|sendBidiCommand|forwardBidi|forwardCdp)\s*\(|(?:async\s+)?def\s+(handle_bidi_send|bidi_send|handle_cdp_send|cdp_send|send_cdp_command|send_bidi_command)\s*\(|func\s+(?:\([^)]*\)\s*)?(handleBidiSend|bidiSend|handleCdpSend|cdpSend|SendCDPCommand|SendBiDiCommand)\s*\()`)
	reBiDiCDPRawMethodSink   = regexp.MustCompile(`(?i)(?:"method"\s*:\s*(?:method|cmd_method|params\.method|req\.method|bidi_method|cdp_method)\b|\bmethod\s*:\s*(?:method|params\.method|req\.method)\b|\{\s*(?:id\s*,\s*)?method\s*(?:,|\s*\})|\.(?:send_command|sendCommand|send_bidi|send_cdp|send)\s*\(\s*(?:[^,\n]{1,24},\s*)?(?:&?method|cmd\.method|params\.method|req\.method)\b)`)
	reBiDiCDPConstAllowlist  = regexp.MustCompile(`(?i)(?:ALLOWED_BIDI_METHODS|ALLOWED_CDP_METHODS|ALLOWED_METHODS|SAFE_CDP_METHODS|SAFE_BIDI_METHODS|BLOCKED_BIDI_METHODS|BLOCKED_CDP_METHODS|FORBIDDEN_CDP_METHODS|is_allowed_(?:bidi|cdp)_method|validate_(?:bidi|cdp)_method|allow_(?:bidi|cdp)_method)`)
	reBiDiCDPBodySwitchGuard = regexp.MustCompile(`(?i)(?:\bmatch\s+(?:method|req\.method|params\.method)(?:\.as_str\(\))?\s*\{|\bswitch\s*\(?\s*(?:method|req\.method|params\.method)\s*\)?\s*\{)`)

	reCfgTestAttr = regexp.MustCompile(`#\[\s*cfg\s*\(\s*(?:test|all\s*\([^)]*\btest\b[^)]*\))\s*\)\s*\]`)
)

// Analyze runs local bridge, PowerShell Unicode quoting, and browser protocol checks on one asset.
func Analyze(asset model.Asset) []model.Finding {
	return AnalyzeAssets([]model.Asset{asset})
}

// AnalyzeAssets analyzes Rust/TS/JS/Go/Python local agent/browser bridge daemons across a repository
// for TRICUT-BRIDGE-001 (permissive/unauthenticated local WS bridge), TRICUT-BRIDGE-002 (PowerShell
// Unicode smart-quote escaping differential), and TRICUT-BRIDGE-003 (incomplete browser/CDP protocol
// blocklist omitting file: or unfiltered BiDi/CDP command passthrough).
func AnalyzeAssets(assets []model.Asset) []model.Finding {
	if len(assets) == 0 {
		return nil
	}

	groups := map[string][]model.Asset{}
	var groupOrder []string
	for _, a := range assets {
		if !isEligibleAsset(a) {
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

func isEligibleAsset(a model.Asset) bool {
	if strings.TrimSpace(a.Content) == "" {
		return false
	}
	if a.Adapter != "agentcode" && a.Kind != model.AssetWorkflow && a.Kind != model.AssetMCPServer {
		return false
	}
	switch strings.ToLower(filepath.Ext(a.Path)) {
	case ".rs", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".go", ".py":
		return true
	default:
		return false
	}
}

func analyzeRepoGroup(group []model.Asset) []model.Finding {
	maskedByIdx := make([]string, len(group))
	repoHasWSAuthEnforced := false
	repoHasHostLaunch := false
	repoHasBrowserBridge := false
	repoHasDefaultEnforce := false

	for i, a := range group {
		ext := strings.ToLower(filepath.Ext(a.Path))
		m := maskCommentsAndTests(a.Content, ext)
		maskedByIdx[i] = m
		if reWSServerCtx.MatchString(m) && reBridgeAuthEnforced.MatchString(m) {
			repoHasWSAuthEnforced = true
		}
		if findUnquotedMatch(reHostLaunch, m) != nil {
			repoHasHostLaunch = true
		}
		if reBrowserBridgeCtx.MatchString(m) {
			repoHasBrowserBridge = true
		}
		if ext == ".rs" && reRustDefaultEnforceAuth.MatchString(m) {
			repoHasDefaultEnforce = true
		}
	}

	var out []model.Finding
	for i, a := range group {
		ext := strings.ToLower(filepath.Ext(a.Path))
		m := maskedByIdx[i]

		out = append(out, checkWeakLocalWSAuth(a, m, ext, repoHasWSAuthEnforced, repoHasHostLaunch, repoHasBrowserBridge, repoHasDefaultEnforce)...)
		out = append(out, checkPowerShellUnicodeQuote(a, m)...)
		out = append(out, checkBrowserBridgeProtocols(a, m, ext)...)
	}
	return out
}

// checkWeakLocalWSAuth detects TRICUT-BRIDGE-001.
func checkWeakLocalWSAuth(a model.Asset, masked, ext string, repoHasWSAuthEnforced, repoHasHostLaunch, repoHasBrowserBridge, repoHasDefaultEnforce bool) []model.Finding {
	if !reWSServerCtx.MatchString(masked) {
		return nil
	}
	hasPrivilegedSurface := repoHasHostLaunch || repoHasBrowserBridge || reBrowserBridgeCtx.MatchString(masked)

	// Sub-check 1A: Explicit permissive / warn-only local auth mode default or non-rejecting Warn arm.
	if ext == ".rs" {
		if loc := reRustDefaultPermissiveAuth.FindStringIndex(masked); loc != nil && hasPrivilegedSurface {
			line := lineNumber(a.Content, loc[0])
			ev := compactSnippet(masked[loc[0]:minInt(len(masked), loc[1])])
			return []model.Finding{makeBridge001(a, line, ev,
				"Local bridge daemon defaults to or activates a permissive/warn-only authentication mode (`Warn`/`None`/`allow_unauthenticated`), allowing any local webpage or unauthenticated client to invoke privileged host/browser actions.")}
		}
		// Only flag a non-rejecting Warn match arm when Enforce is NOT proven to be the Default,
		// so explicit opt-in CLI debug Warn arms behind Default::Enforce do not false-positive.
		if !repoHasDefaultEnforce && hasPrivilegedSurface {
			for _, loc := range reRustWarnArmStart.FindAllStringIndex(masked, -1) {
				armStart := loc[1]
				if armStart >= len(masked) {
					continue
				}
				var arm string
				if masked[armStart] == '{' {
					endIdx := findMatchingBrace(masked, armStart, 1200, ext)
					if endIdx <= armStart {
						continue
					}
					arm = masked[loc[0]:endIdx]
				} else {
					endIdx := minInt(len(masked), armStart+220)
					if nl := strings.IndexAny(masked[armStart:endIdx], ",\n}"); nl >= 0 {
						endIdx = armStart + nl
					}
					arm = masked[loc[0]:endIdx]
				}
				if !reRejectInArm.MatchString(arm) {
					line := lineNumber(a.Content, loc[0])
					ev := compactSnippet(arm)
					return []model.Finding{makeBridge001(a, line, ev,
						"Local WebSocket auth handler accepts unauthenticated connections in `Warn` mode without returning an authorization error, permitting Cross-Site WebSocket Hijacking (CSWSH) or local privilege escalation.")}
				}
			}
		}
	} else if loc := reGenericPermissiveAuth.FindStringIndex(masked); loc != nil && hasPrivilegedSurface {
		line := lineNumber(a.Content, loc[0])
		ev := compactSnippet(masked[loc[0]:minInt(len(masked), loc[1])])
		return []model.Finding{makeBridge001(a, line, ev,
			"Local agent/browser bridge daemon configures a permissive or warn-only authentication mode alongside host process or browser control endpoints.")}
	}

	// Sub-check 1B: Unauthenticated local WS server directly invoking host process launch/relaunch.
	// Strictly match language-native WS listener + process launch APIs (never quoted string literals).
	hasWSListener := false
	switch ext {
	case ".rs":
		hasWSListener = containsUnquoted(masked, "accept_async") || containsUnquoted(masked, "accept_hdr_async") || containsUnquoted(masked, "WebSocketUpgrade")
	case ".ts", ".tsx", ".js", ".jsx", ".mjs":
		hasWSListener = containsUnquoted(masked, "new WebSocketServer")
	case ".go":
		hasWSListener = containsUnquoted(masked, "websocket.Upgrader")
	case ".py":
		hasWSListener = containsUnquoted(masked, "websockets.serve") || containsUnquoted(masked, "@app.websocket")
	}
	if hasWSListener && !reBridgeAuthEnforced.MatchString(masked) && !repoHasWSAuthEnforced {
		if loc := findUnquotedMatch(reHostLaunch, masked); loc != nil {
			line := lineNumber(a.Content, loc[0])
			ev := compactSnippet(masked[loc[0]:minInt(len(masked), loc[0]+96)])
			return []model.Finding{makeBridge001(a, line, ev,
				"Local WebSocket daemon spawns or relaunches host executables without verifying a bearer/session token or explicit Origin allowlist, enabling unauthenticated local RCE or CSWSH.")}
		}
	}

	return nil
}

func makeBridge001(a model.Asset, line int, ev, detail string) model.Finding {
	return model.Finding{
		ID:            fmt.Sprintf("TRICUT-BRIDGE-001:%s:%d", a.ID, line),
		RuleID:        "TRICUT-BRIDGE-001",
		Title:         "Local Agent/Browser Bridge Daemon Uses Permissive or Missing WebSocket Authentication",
		TitleZH:       "本地智能体/浏览器桥接守护进程 WebSocket 鉴权宽松或默认降级（Warn/无认证）",
		Description:   detail,
		DescriptionZH: "本地 WebSocket 桥接守护进程默认启用 `Warn`/宽松认证模式或在无令牌校验下直接触发宿主机进程拉起与浏览器控制，任意本机网页或跨站 WebSocket 劫持（CSWSH）均可越权接管宿主机。",
		Severity:      model.SeverityHigh,
		CVSS:          8.8,
		OWASPASI:      []string{"ASI03", "ASI07"},
		CWE:           []string{"CWE-306", "CWE-426"},
		Adapter:       a.Adapter,
		AssetID:       a.ID,
		FilePath:      a.Path,
		Line:          line,
		Evidence:      ev,
		Remediation:   "Enforce fail-closed bearer/session token authentication by default (never default to `Warn`/`None`), validate `Origin` strictly on WebSocket upgrades, and require cryptographic confirmation before launching host binaries.",
		RemediationZH: "默认强制开启 Fail-Closed 令牌认证（移除 `Warn`/`None` 放行回退），在 WebSocket 握手阶段严格校验 `Origin` 白名单，并禁止未鉴权连接触发宿主机进程重启或命令执行。",
		FixCost:       1,
	}
}

// checkPowerShellUnicodeQuote detects TRICUT-BRIDGE-002 across every PowerShell invocation in the file.
func checkPowerShellUnicodeQuote(a model.Asset, masked string) []model.Finding {
	psLocs := rePowerShellExec.FindAllStringIndex(masked, -1)
	if len(psLocs) == 0 {
		return nil
	}

	for _, psLoc := range psLocs {
		winStart := maxInt(0, psLoc[0]-520)
		winEnd := minInt(len(masked), psLoc[1]+420)
		win := masked[winStart:winEnd]

		if rePowerShellSafeHard.MatchString(win) {
			continue
		}
		if !rePowerShellCmdArg.MatchString(win) {
			continue
		}

		// Exempt custom `$env:PARAM` passing ONLY when no dynamic quote interpolation or ASCII-only quote doubling is used.
		hasCustomEnvPass := false
		for _, m := range rePowerShellEnvParam.FindAllStringSubmatch(win, -1) {
			if len(m) >= 2 && !reStdWindowsEnvVar.MatchString(m[1]) {
				hasCustomEnvPass = true
				break
			}
		}

		// Variant 2A: ASCII-only single-quote doubling `'` -> `''` in the local PowerShell command window.
		if escLoc := reASCIIQuoteEscape.FindStringIndex(win); escLoc != nil {
			absIdx := winStart + escLoc[0]
			line := lineNumber(a.Content, absIdx)
			ev := compactSnippet(win[escLoc[0]:minInt(len(win), escLoc[1])])
			return []model.Finding{{
				ID:            fmt.Sprintf("TRICUT-BRIDGE-002:%s:%d", a.ID, line),
				RuleID:        "TRICUT-BRIDGE-002",
				Title:         "PowerShell Unicode Smart-Quote Escaping Bypass (`U+2018`–`U+201B` Command Injection)",
				TitleZH:       "Windows PowerShell Unicode 智能单引号（`U+2018`–`U+201B`）转义遗漏导致命令注入",
				Description:   "This host command builder passes dynamically quoted text to PowerShell `-Command` while escaping only ASCII single quotes (`'` -> `''`). Windows PowerShell also treats Unicode smart quotes (`U+2018`, `U+2019`, `U+201A`, `U+201B`) as string delimiters, allowing an attacker to break out of single-quoted literals and execute arbitrary PowerShell commands.",
				DescriptionZH: "该宿主机命令构造逻辑在拼接 PowerShell `-Command` 参数时仅转义了 ASCII 单引号（`'` -> `''`），而 Windows PowerShell 解析器同样将 Unicode 弯引号（`U+2018`–`U+201B`）视为字符串定界符，攻击者可借此逃逸单引号并实现任意命令执行。",
				Severity:      model.SeverityHigh,
				CVSS:          8.8,
				OWASPASI:      []string{"ASI02", "ASI05"},
				CWE:           []string{"CWE-78", "CWE-116"},
				Adapter:       a.Adapter,
				AssetID:       a.ID,
				FilePath:      a.Path,
				Line:          line,
				Evidence:      fmt.Sprintf("ASCII-only single-quote escape (%s) fed into PowerShell -Command without Unicode quote sanitization", ev),
				Remediation:   "Pass dynamic values to PowerShell via environment variables (`$env:ARG`) or UTF-16LE Base64 `-EncodedCommand` (or native OS APIs without spawning PowerShell); if quoting is unavoidable, reject or escape `U+2018`–`U+201B` and `U+201C`–`U+201D` as well as ASCII quotes.",
				RemediationZH: "通过环境变量（`$env:ARG`）或 `-EncodedCommand`（UTF-16LE Base64）传递动态参数，或改用原生系统 API 避免拉起 PowerShell；若必须拼接引号，须同步拒绝或转义 `U+2018`–`U+201B` 等 Unicode 引号。",
				FixCost:       1,
			}}
		}

		if hasCustomEnvPass {
			continue
		}

		// Variant 2B: Direct dynamic interpolation inside single-quoted PowerShell `-Command` without `-EncodedCommand` / `$env:`.
		if interpLoc := rePSDynamicInterp.FindStringIndex(win); interpLoc != nil {
			absIdx := winStart + interpLoc[0]
			line := lineNumber(a.Content, absIdx)
			ev := compactSnippet(win[interpLoc[0]:minInt(len(win), interpLoc[1])])
			return []model.Finding{{
				ID:            fmt.Sprintf("TRICUT-BRIDGE-002:%s:%d", a.ID, line),
				RuleID:        "TRICUT-BRIDGE-002",
				Title:         "Unencoded Dynamic String Interpolation Inside PowerShell `-Command` Argument",
				TitleZH:       "PowerShell `-Command` 参数直接内插动态变量且未使用 `-EncodedCommand` 或环境变量隔离",
				Description:   "A dynamic variable is interpolated directly inside quotes of a PowerShell `-Command` script string without `-EncodedCommand`, `$env:` parameter passing, or Unicode smart-quote (`U+2018`–`U+201B`) validation, risking command injection on Windows hosts.",
				DescriptionZH: "动态变量被直接内插到 PowerShell `-Command` 单引号脚本字符串中，未使用 `-EncodedCommand`、`$env:` 环境变量传参或 Unicode 引号校验，在 Windows 宿主机上存在命令注入风险。",
				Severity:      model.SeverityHigh,
				CVSS:          8.5,
				OWASPASI:      []string{"ASI02", "ASI05"},
				CWE:           []string{"CWE-78", "CWE-116"},
				Adapter:       a.Adapter,
				AssetID:       a.ID,
				FilePath:      a.Path,
				Line:          line,
				Evidence:      ev,
				Remediation:   "Pass untrusted values via environment variables (`$env:TARGET`) or use native Win32/OS APIs instead of string-formatted PowerShell `-Command` invocations.",
				RemediationZH: "改用环境变量（`$env:TARGET`）传参或直接调用原生系统 API，避免拼接动态字符串传入 PowerShell `-Command`。",
				FixCost:       1,
			}}
		}
	}

	return nil
}

// checkBrowserBridgeProtocols detects TRICUT-BRIDGE-003.
func checkBrowserBridgeProtocols(a model.Asset, masked, ext string) []model.Finding {
	if !reBrowserBridgeCtx.MatchString(masked) {
		return nil
	}

	var out []model.Finding

	// Sub-check 3A: Browser / CDP protocol blocklist omits `file:` without enforcing an http/https allowlist.
	if !reProtoAllowlistPresent.MatchString(masked) && !reFileSchemeStrict.MatchString(masked) {
		if loc := reBlockedProtoDecl.FindStringIndex(masked); loc != nil {
			blockSlice := extractContainerOrLine(masked, loc[1], 600)
			if reDangerousSchemeAny.MatchString(blockSlice) && !reFileSchemeBare.MatchString(blockSlice) {
				line := lineNumber(a.Content, loc[0])
				ev := compactSnippet(masked[loc[0]:minInt(len(masked), loc[1]+len(blockSlice))])
				out = append(out, model.Finding{
					ID:            fmt.Sprintf("TRICUT-BRIDGE-003:%s:%d", a.ID, line),
					RuleID:        "TRICUT-BRIDGE-003",
					Title:         "Browser / CDP Protocol Blocklist Omits `file:` Scheme (Local File Disclosure Bypass)",
					TitleZH:       "浏览器 / CDP 协议黑名单遗漏 `file:` 协议（可绕过远程模式限制读取本地文件）",
					Description:   "This browser automation bridge defines an explicit protocol denylist (`BLOCKED_PROTOCOLS` / `CDP_BLOCKED_PROTOCOLS`) blocking schemes such as `javascript:` or `chrome:`, yet omits `file:` without enforcing an `http:`/`https:`-only allowlist. Remote or prompt-injected navigation can open `file://` URLs to read arbitrary host files.",
					DescriptionZH: "该浏览器桥接器虽显式维护了危险协议黑名单（拦截 `javascript:` / `chrome:` 等），却遗漏了 `file:` 协议且未采用 `http:`/`https:` 白名单。远程调用或提示词注入可通过导航至 `file://` 读取宿主机任意本地文件。",
					Severity:      model.SeverityHigh,
					CVSS:          7.7,
					OWASPASI:      []string{"ASI02", "ASI05"},
					CWE:           []string{"CWE-863", "CWE-200"},
					Adapter:       a.Adapter,
					AssetID:       a.ID,
					FilePath:      a.Path,
					Line:          line,
					Evidence:      ev,
					Remediation:   "Replace protocol denylists with an explicit `http:` / `https:` allowlist (or explicitly block `file:`, `view-source:`, `chrome:`, `chrome-extension:`, `devtools:`, `about:`, `data:`, and `javascript:` across both tab navigation and CDP target guards).",
					RemediationZH: "将协议黑名单升级为严格的 `http:` / `https:` 白名单（或在所有标签页导航与 CDP 目标守卫中显式封禁 `file:` 等本地与内部协议）。",
					FixCost:       1,
				})
			}
		} else {
			// Inline scheme denylist fallback: require >=2 colon-suffixed dangerous schemes AND a blocking keyword nearby (±240 bytes).
			matches := reDangerousSchemeColon.FindAllStringIndex(masked, -1)
			distinct := map[string]bool{}
			for _, m := range matches {
				distinct[strings.ToLower(masked[m[0]:m[1]])] = true
			}
			if len(distinct) >= 2 {
				spanStart := maxInt(0, matches[0][0]-240)
				spanEnd := minInt(len(masked), matches[len(matches)-1][1]+240)
				if reInlineDenyWord.MatchString(masked[spanStart:spanEnd]) {
					line := lineNumber(a.Content, matches[0][0])
					ev := fmt.Sprintf("inline browser scheme denylist blocks %d schemes but omits file:", len(distinct))
					out = append(out, model.Finding{
						ID:            fmt.Sprintf("TRICUT-BRIDGE-003:%s:%d", a.ID, line),
						RuleID:        "TRICUT-BRIDGE-003",
						Title:         "Browser Navigation / Target Guard Denylist Omits `file:` Scheme",
						TitleZH:       "浏览器导航/目标守卫协议黑名单遗漏 `file:` 协议校验",
						Description:   "This browser/CDP guard blocks multiple dangerous URL schemes inline (`javascript:`, `chrome:`, `about:`, etc.) yet omits `file:` and lacks a strict `http:`/`https:` allowlist, exposing local files to browser agent navigation.",
						DescriptionZH: "该浏览器/CDP 守卫以内联黑名单拦截了多个危险协议，但漏掉了 `file:` 且未启用 `http:`/`https:` 白名单，可导致本地敏感文件泄露。",
						Severity:      model.SeverityHigh,
						CVSS:          7.7,
						OWASPASI:      []string{"ASI02", "ASI05"},
						CWE:           []string{"CWE-863", "CWE-200"},
						Adapter:       a.Adapter,
						AssetID:       a.ID,
						FilePath:      a.Path,
						Line:          line,
						Evidence:      ev,
						Remediation:   "Enforce a strict `http:`/`https:` scheme allowlist (or add `file:` to every navigation and CDP target guard).",
						RemediationZH: "强制启用 `http:`/`https:` 协议白名单，或在所有导航与 CDP 守卫中补齐 `file:` 拦截。",
						FixCost:       1,
					})
				}
			}
		}
	}

	// Sub-check 3B: Unfiltered WebDriver BiDi / CDP raw method passthrough.
	for _, loc := range reBiDiCDPFnDecl.FindAllStringIndex(masked, -1) {
		var body string
		if ext == ".py" {
			end := minInt(len(masked), loc[0]+2200)
			body = masked[loc[0]:end]
		} else {
			braceIdx := findFuncBodyBrace(masked, loc[1]-1, ext)
			if braceIdx >= 0 {
				endIdx := findMatchingBrace(masked, braceIdx, 4000, ext)
				if endIdx > braceIdx {
					body = masked[loc[0]:endIdx]
				}
			}
		}
		if body == "" {
			continue
		}
		if reBiDiCDPRawMethodSink.MatchString(body) &&
			!reBiDiCDPBodySwitchGuard.MatchString(body) &&
			!reBiDiCDPConstAllowlist.MatchString(body) &&
			!reBiDiCDPConstAllowlist.MatchString(masked) {
			line := lineNumber(a.Content, loc[0])
			ev := compactSnippet(firstLine(body))
			out = append(out, model.Finding{
				ID:            fmt.Sprintf("TRICUT-BRIDGE-003:%s:%d", a.ID, line),
				RuleID:        "TRICUT-BRIDGE-003",
				Title:         "Unfiltered WebDriver BiDi / CDP Raw Method Passthrough Bypasses Tab & Session Isolation",
				TitleZH:       "WebDriver BiDi / CDP 原始指令透传缺少方法白名单（绕过标签页与会话隔离）",
				Description:   "This browser bridge handler forwards caller-supplied WebDriver BiDi or Chrome DevTools Protocol `method` names directly into the browser session without a method allowlist. Attackers can invoke privileged commands (`browsingContext.create`, `browser.getUserContexts`, `Target.createTarget`, `Network.getAllCookies`, `Storage.getCookies`) to escape per-session tab isolation and exfiltrate cross-origin cookies.",
				DescriptionZH: "该浏览器桥接处理函数未对调用方传入的 WebDriver BiDi / CDP `method` 名称实施白名单约束便直接透传至浏览器会话，攻击者可调用高危调试命令突破单标签页隔离并窃取跨域 Cookie 与其他会话数据。",
				Severity:      model.SeverityHigh,
				CVSS:          8.5,
				OWASPASI:      []string{"ASI02", "ASI05"},
				CWE:           []string{"CWE-863", "CWE-749"},
				Adapter:       a.Adapter,
				AssetID:       a.ID,
				FilePath:      a.Path,
				Line:          line,
				Evidence:      fmt.Sprintf("unfiltered BiDi/CDP passthrough in `%s` without method allowlist", ev),
				Remediation:   "Enforce a strict allowlist of permitted BiDi/CDP methods scoped to the caller's bound tab/context ID, and block privileged browser-wide, cookie, target-creation, and filesystem domains.",
				RemediationZH: "在 BiDi / CDP 转发入口建立严格的允许方法白名单，强制绑定并校验调用方所属标签页/上下文 ID，拦截浏览器全局管理、Cookie 导出及新目标创建指令。",
				FixCost:       1,
			})
			break
		}
	}

	return out
}

// maskCommentsAndTests strips language comments (and Rust `#[cfg(test)]` modules) while preserving
// byte offsets and newlines so line numbers remain 100% exact.
func maskCommentsAndTests(s, ext string) string {
	switch ext {
	case ".py":
		return maskPyComments(s)
	case ".rs":
		return maskRustCommentsAndTests(s)
	case ".go":
		return maskCStyleComments(s, true)
	default:
		return maskCStyleComments(s, false)
	}
}

func maskRustCommentsAndTests(s string) string {
	b := []byte(s)
	n := len(b)
	for i := 0; i < n; {
		c := b[i]
		// Raw string literal: r"..." / r#"..."# / br#"..."# / cr#"..."#
		if next, ok := skipRustRawString(b, i); ok {
			i = next
			continue
		}
		// Standard double-quoted string literal
		if c == '"' {
			i++
			for i < n {
				if b[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if b[i] == '"' {
					i++
					break
				}
				i++
			}
			continue
		}
		// Rust char literal vs lifetime ('a / 'static): strictly validate single UTF-8 rune
		if c == '\'' {
			if next, ok := skipRustCharLiteral(b, i); ok {
				i = next
				continue
			}
			i++
			continue
		}
		// Line comment //
		if c == '/' && i+1 < n && b[i+1] == '/' {
			for i < n && b[i] != '\n' {
				b[i] = ' '
				i++
			}
			continue
		}
		// Rust nested block comment /* ... */
		if c == '/' && i+1 < n && b[i+1] == '*' {
			b[i], b[i+1] = ' ', ' '
			i += 2
			depth := 1
			for i < n && depth > 0 {
				if b[i] == '/' && i+1 < n && b[i+1] == '*' {
					b[i], b[i+1] = ' ', ' '
					i += 2
					depth++
					continue
				}
				if b[i] == '*' && i+1 < n && b[i+1] == '/' {
					b[i], b[i+1] = ' ', ' '
					i += 2
					depth--
					continue
				}
				if b[i] != '\n' {
					b[i] = ' '
				}
				i++
			}
			continue
		}
		i++
	}

	// Mask out `#[cfg(test)]` inline test modules (`mod tests { ... }`) without ever crossing `;`
	// (so `#[cfg(test)] mod tests;` or `#[cfg(test)] use foo;` never erases the next production function).
	masked := string(b)
	for _, loc := range reCfgTestAttr.FindAllStringIndex(masked, -1) {
		scanLimit := minInt(len(masked), loc[1]+512)
		openIdx := -1
		for k := loc[1]; k < scanLimit; k++ {
			if masked[k] == ';' {
				break
			}
			if masked[k] == '{' {
				openIdx = k
				break
			}
		}
		if openIdx < 0 {
			continue
		}
		endIdx := findMatchingBrace(masked, openIdx, len(masked)-openIdx, ".rs")
		if endIdx <= openIdx {
			continue
		}
		for k := loc[0]; k < endIdx; k++ {
			if b[k] != '\n' {
				b[k] = ' '
			}
		}
	}
	return string(b)
}

func skipRustRawString(b []byte, i int) (int, bool) {
	n := len(b)
	if i >= n {
		return i, false
	}
	c := b[i]
	if i > 0 && isIdentChar(b[i-1]) {
		return i, false
	}
	j := i
	if c == 'r' {
		j = i + 1
	} else if (c == 'b' || c == 'c') && i+1 < n && b[i+1] == 'r' {
		j = i + 2
	} else {
		return i, false
	}
	hashes := 0
	for j < n && b[j] == '#' {
		hashes++
		j++
	}
	if j >= n || b[j] != '"' {
		return i, false
	}
	j++
	for j < n {
		if b[j] == '"' {
			k := j + 1
			matched := 0
			for matched < hashes && k < n && b[k] == '#' {
				matched++
				k++
			}
			if matched == hashes {
				return k, true
			}
		}
		j++
	}
	return n, true
}

func skipRustCharLiteral(b []byte, start int) (int, bool) {
	n := len(b)
	if start+2 >= n || b[start] != '\'' {
		return start, false
	}
	if b[start+1] == '\\' {
		limit := minInt(n, start+14)
		for i := start + 2; i < limit; i++ {
			if b[i] == '\n' {
				return start, false
			}
			if b[i] == '\'' {
				return i + 1, true
			}
		}
		return start, false
	}
	r, sz := utf8.DecodeRune(b[start+1:])
	if sz <= 0 || r == utf8.RuneError || r == '\n' || r == '\'' {
		return start, false
	}
	if start+1+sz < n && b[start+1+sz] == '\'' {
		return start + 1 + sz + 1, true
	}
	return start, false
}

func isIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func maskPyComments(s string) string {
	b := []byte(s)
	n := len(b)
	for i := 0; i < n; {
		if i+2 < n && ((b[i] == '"' && b[i+1] == '"' && b[i+2] == '"') || (b[i] == '\'' && b[i+1] == '\'' && b[i+2] == '\'')) {
			q := b[i]
			// Preserve RHS / argument triple-quoted strings (e.g. `script = f"""..."""`), only blank standalone docstrings.
			isExpr := isPyTripleStringExpr(b, i)
			i += 3
			for i < n {
				if b[i] == '\\' && i+1 < n {
					if !isExpr {
						if b[i] != '\n' {
							b[i] = ' '
						}
						if b[i+1] != '\n' {
							b[i+1] = ' '
						}
					}
					i += 2
					continue
				}
				if i+2 < n && b[i] == q && b[i+1] == q && b[i+2] == q {
					i += 3
					break
				}
				if !isExpr && b[i] != '\n' {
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

func isPyTripleStringExpr(b []byte, quoteIdx int) bool {
	j := quoteIdx - 1
	// Skip Python string prefix letters (f, r, b, u)
	for j >= 0 && (b[j] == 'f' || b[j] == 'F' || b[j] == 'r' || b[j] == 'R' || b[j] == 'b' || b[j] == 'B' || b[j] == 'u' || b[j] == 'U') {
		j--
	}
	for j >= 0 && (b[j] == ' ' || b[j] == '\t') {
		j--
	}
	if j < 0 || b[j] == '\n' {
		return false
	}
	switch b[j] {
	case '=', '(', '[', ',', '+', ':':
		return true
	}
	if j >= 5 && string(b[j-5:j+1]) == "return" {
		return true
	}
	return false
}

func maskCStyleComments(s string, isGo bool) string {
	b := []byte(s)
	n := len(b)
	var quote byte
	var prevNonSpace byte
	for i := 0; i < n; i++ {
		c := b[i]
		if c == '\n' {
			if quote != '`' {
				quote = 0
			}
			continue
		}
		if quote != 0 {
			// In Go, backtick raw strings have NO escapes; in JS/TS template literals, \` IS escaped.
			if c == '\\' && !(isGo && quote == '`') && i+1 < n {
				i++
				continue
			}
			if c == quote {
				quote = 0
				prevNonSpace = c
			}
			continue
		}
		if c == '"' || c == '\'' || c == '`' {
			quote = c
			continue
		}
		// JS/TS regex literal `/pattern/flags` (avoid treating `/'/g` as opening a single-quoted string)
		if !isGo && c == '/' && i+1 < n && b[i+1] != '/' && b[i+1] != '*' && canStartJSRegex(prevNonSpace) {
			i++
			inClass := false
			for i < n && b[i] != '\n' {
				if b[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if b[i] == '[' {
					inClass = true
				} else if b[i] == ']' {
					inClass = false
				} else if b[i] == '/' && !inClass {
					prevNonSpace = '/'
					break
				}
				i++
			}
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
			continue
		}
		if c != ' ' && c != '\t' && c != '\r' {
			prevNonSpace = c
		}
	}
	return string(b)
}

func canStartJSRegex(prev byte) bool {
	switch prev {
	case 0, '=', '(', ',', '[', ':', '!', '&', '|', '?', ';', '{', '\n':
		return true
	default:
		return false
	}
}

func findFuncBodyBrace(s string, openParenIdx int, ext string) int {
	if openParenIdx < 0 || openParenIdx >= len(s) || s[openParenIdx] != '(' {
		return -1
	}
	limit := minInt(len(s), openParenIdx+1200)
	parenDepth := 0
	for i := openParenIdx; i < limit; i++ {
		c := s[i]
		if c == '"' {
			i++
			for i < limit {
				if s[i] == '\\' && i+1 < limit {
					i += 2
					continue
				}
				if s[i] == '"' {
					break
				}
				i++
			}
			continue
		}
		if c == '(' {
			parenDepth++
		} else if c == ')' {
			parenDepth--
			if parenDepth == 0 {
				restEnd := minInt(len(s), i+400)
				angleDepth := 0
				for j := i + 1; j < restEnd; j++ {
					ch := s[j]
					if ch == '<' {
						angleDepth++
						continue
					}
					if ch == '>' && angleDepth > 0 {
						angleDepth--
						continue
					}
					if ch == '{' {
						// Skip TypeScript inline object return types inside `<...>` (e.g. `: Promise<{ result: any }> {`)
						if angleDepth > 0 {
							endObj := findMatchingBrace(s, j, restEnd-j, ext)
							if endObj > j {
								j = endObj - 1
							}
							continue
						}
						return j
					}
					if ch == ';' && angleDepth == 0 {
						return -1
					}
				}
				return -1
			}
		}
	}
	return -1
}

func findMatchingBrace(s string, openIdx, maxLen int, ext string) int {
	if openIdx < 0 || openIdx >= len(s) || s[openIdx] != '{' {
		return -1
	}
	limit := minInt(len(s), openIdx+maxLen)
	b := []byte(s)
	depth := 0
	for i := openIdx; i < limit; i++ {
		c := b[i]
		if ext == ".rs" {
			if next, ok := skipRustRawString(b, i); ok {
				i = next - 1
				continue
			}
			if c == '\'' {
				if next, ok := skipRustCharLiteral(b, i); ok {
					i = next - 1
					continue
				}
				continue
			}
		}
		if c == '"' || (ext != ".rs" && (c == '\'' || c == '`')) {
			q := c
			i++
			for i < limit {
				if b[i] == '\\' && !(ext == ".go" && q == '`') && i+1 < limit {
					i += 2
					continue
				}
				if b[i] == q {
					break
				}
				i++
			}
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

func extractContainerOrLine(s string, start, maxLen int) string {
	if start < 0 || start >= len(s) {
		return ""
	}
	limit := minInt(len(s), start+maxLen)
	for i := start; i < limit; i++ {
		c := s[i]
		if c == '[' || c == '{' || c == '(' {
			closeCh := byte(']')
			if c == '{' {
				closeCh = '}'
			} else if c == '(' {
				closeCh = ')'
			}
			depth := 0
			for j := i; j < limit; j++ {
				if s[j] == '"' {
					j++
					for j < limit {
						if s[j] == '\\' && j+1 < limit {
							j += 2
							continue
						}
						if s[j] == '"' {
							break
						}
						j++
					}
					continue
				}
				if s[j] == c {
					depth++
				} else if s[j] == closeCh {
					depth--
					if depth == 0 {
						return s[start : j+1]
					}
				}
			}
			return s[start:limit]
		}
		if c == ';' || c == '\n' {
			return s[start:i]
		}
	}
	return s[start:limit]
}

func containsUnquoted(s, token string) bool {
	offset := 0
	for {
		idx := strings.Index(s[offset:], token)
		if idx < 0 {
			return false
		}
		abs := offset + idx
		if abs == 0 || (s[abs-1] != '"' && s[abs-1] != '\'' && s[abs-1] != '`') {
			return true
		}
		offset = abs + len(token)
	}
}

func findUnquotedMatch(re *regexp.Regexp, s string) []int {
	for _, loc := range re.FindAllStringIndex(s, -1) {
		if loc[0] == 0 || (s[loc[0]-1] != '"' && s[loc[0]-1] != '\'' && s[loc[0]-1] != '`') {
			return loc
		}
	}
	return nil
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
		if seg == "src" || seg == "lib" || seg == "app" || seg == "packages" || seg == "crates" || seg == "server" {
			prefix := strings.Join(parts[:i], "/")
			if prefix != "" && !(isWinDrive && i == 1) {
				return prefix
			}
		}
	}
	return filepath.Dir(filepath.Clean(a.Path))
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

func firstLine(s string) string {
	if idx := strings.IndexByte(s, '\n'); idx >= 0 {
		return s[:idx]
	}
	return s
}

func compactSnippet(s string) string {
	out := strings.Join(strings.Fields(s), " ")
	if len(out) > 150 {
		return out[:147] + "..."
	}
	return out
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
