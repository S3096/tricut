package bridgeguard

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

var (
	// --- TRICUT-BRIDGE-001 Sub-check 1C: Loopback /admin/* without Host/Origin/token & Windows static named pipe ---
	reLoopbackAdminRoute = regexp.MustCompile(`(?i)(?:["']/admin(?:/|["'])|route\s*\(\s*["']/admin)`)
	reLoopbackBindCue    = regexp.MustCompile(`(?i)(?:127\.0\.0\.1|localhost|::1|SocketAddr::from\s*\(\s*\[\s*127|TcpListener::bind|axum::Router|actix_web|warp::path|http\.ListenAndServe|FastAPI|createServer)`)
	reAdminAuthOrHostChk = regexp.MustCompile(`(?i)(?:x-auth-token|authorization|bearer|verify_?token|check_?auth|require_?auth|validate_?origin|check_?origin|CheckOrigin|host_?allowlist|trusted_?hosts|allowed_?hosts|sec-fetch-site|csrf|auth_?middleware|AuthLayer|RequireAuth)`)

	reWinStaticNamedPipe = regexp.MustCompile(`(?i)(?:\\\\\.\\pipe\\[A-Za-z0-9_.-]+|\\\\\\\\\.\\\\pipe\\\\[A-Za-z0-9_.-]+)`)
	reWinPipeDynamicTail = regexp.MustCompile(`^(?:\{\}|\$\{|%[svdx]|[ \t]*\+|[ \t]*,|\{)`)
	reWinPipeServerCue   = regexp.MustCompile(`(?i)(?:CreateNamedPipe|ServerOptions::new|winio\.ListenPipe|net\.createServer|NamedPipeServer|create_named_pipe)`)
	reWinPipeACLGuard    = regexp.MustCompile(`(?i)(?:SECURITY_ATTRIBUTES|SecurityDescriptor|SDDL|SetSecurityDescriptorDacl|DACL|access_control|owner_sid|current_user_sid|ConvertStringSecurityDescriptorToSecurityDescriptor|with_security_descriptor|PipeConfig\s*\{[^}]{0,200}SecurityDescriptor)`)

	// --- TRICUT-BRIDGE-002 Variant 2C: PowerShell QuoteState smart-quote parser desync ---
	reSmartQuoteCodepoint = regexp.MustCompile(`(?i)(?:\\u\{?201[89a-e]\}?|0x201[89a-e]|'\x{2018}'|'\x{2019}'|'\x{201c}'|'\x{201d}'|\x{2018}|\x{2019})`)
	reQuoteStateBranch    = regexp.MustCompile(`(?s)(?:match\s+[a-zA-Z0-9_.]*quote[_a-zA-Z0-9]*\s*\{|switch\s*\(?\s*[a-zA-Z0-9_.]*quote[a-zA-Z0-9_]*\s*\)?\s*\{|if\s+[^\n]*(?:in_?single_?quote|inSingleQuote|quote_?state\s*==))`)
	reQuoteStateAnyArm    = regexp.MustCompile(`(?s)(?:QuoteState::(?:None|Single|Double)\s*=>|case\s+QuoteState\.(?:None|Single|Double)\s*:|case\s+["'](?:none|single|double)["']\s*:)`)
	reQuoteStateNoneArm   = regexp.MustCompile(`(?s)(?:QuoteState::None\s*=>|case\s+QuoteState\.None\s*:|case\s+["']none["']\s*:|if\s+quote_?state\s*==\s*["']none["']\s*:)`)
	reQuoteStateSingleArm = regexp.MustCompile(`(?s)(?:QuoteState::Single\s*=>|QuoteState::Double\s*=>|case\s+QuoteState\.(?:Single|Double)\s*:|case\s+["'](?:single|double)["']\s*:|in_?single_?quote|inSingleQuote)`)
	rePowerShellPolicyCtx = regexp.MustCompile(`(?i)(?:powershell|pwsh|split_powershell|powershell_pipeline|command_policy|security_policy|shell_policy)`)
	reFnBoundary          = regexp.MustCompile(`(?m)^[ \t]*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:fn|func|def|function)\s+[A-Za-z_][A-Za-z0-9_]*`)

	// --- TRICUT-BRIDGE-004: Interactive PTY / tmux send-keys injection ---
	reTmuxSendKeys      = regexp.MustCompile(`(?i)(?:["']send-keys["']|tmux\s+send-keys\b)`)
	reTmuxCtx           = regexp.MustCompile(`(?i)(?:\btmux\b|new-session)`)
	reTmuxProcExecSink  = regexp.MustCompile(`(?i)(?:Command::new|exec\.Command(?:Context)?|subprocess\.(?:run|Popen|call|check_output|check_call)|\bPopen\s*\(|\b(?:spawn|execFile|exec)(?:Sync)?\s*\(|\bos\.system\s*\(|\bchild_process\b)`)
	reTmuxLiteralFlag   = regexp.MustCompile(`(?i)(?:["']-l["']|\bsend-keys\s+-l\b|\s-l\s)`)
	reCtrlByteFilter    = regexp.MustCompile(`(?i)(?:is_control\s*\(|is_ascii_control\s*\(|0x1f|0x7f|\\x00-\\x1f|\\x1f|strip_control|reject_control|has_control_char|unicode\.IsControl|unicodedata\.category)`)
	reTmuxDynamicArgCue = regexp.MustCompile(`(?i)(?:format!\s*\(|shell_escape|shlex\.quote|fmt\.Sprintf|\$\{|\.arg\s*\(\s*&?[a-zA-Z_][a-zA-Z0-9_]*\s*\)|,\s*(?:cmd|command|full_command|prompt|input|script|line|payload)\b)`)
	reTmuxStaticKeyOnly = regexp.MustCompile(`(?i)["']send-keys["']\s*,\s*(?:["']-t["']\s*,\s*[^,\n]+,\s*)?["'](?:C-c|C-d|C-z|Enter|Escape|q|y|n)["']\s*[\)\]]`)

	// --- TRICUT-BRIDGE-005: Browser-Agent Subframe Exemption, DNR ^https?:// vs websocket, and file:// Initiator Gap ---
	// 5A: DNR rule builder includes websocket/webtransport while anchoring regexFilter strictly to ^https?://
	reDNRResourceWS   = regexp.MustCompile(`(?i)["'](?:websocket|webtransport)["']`)
	reDNRContext      = regexp.MustCompile(`(?i)(?:declarativeNetRequest|resourceTypes|regexFilter|updateSessionRules|updateDynamicRules)`)
	reDNRHTTPOnlyRe   = regexp.MustCompile(`regexFilter\s*:\s*["'\x60]\^https\?://`)
	reDNRIncludesWS   = regexp.MustCompile(`(?i)regexFilter\s*:\s*["'\x60]\^(?:\(\?:)?(?:https\?\|wss\?|wss\?\|https\?|https\?\|ws|wss?\?://)`)
	reDNRStandaloneWS = regexp.MustCompile(`(?i)regexFilter\s*:\s*["'\x60]\^wss?\?://`)

	// 5B: Subframe (<iframe> / OOPIF) navigation or HITL confirmation exemption
	reSubframeNavExempt   = regexp.MustCompile(`(?i)(?:!\s*mainFrame\s*\|\|[^\n;]{0,120}(?:allowed|urlPolicy|blocked|checkUrl)|if\s*\(\s*(?:frame\.parentFrameId|parentFrameId|frameId\s*!==\s*mainFrameId)[^)\n]{0,60}\)\s*(?:\{\s*)?(?:return\s+(?:nav|true|\{\s*action\s*:\s*["']allow)|continue))`)
	reBrowserFrameCtx     = regexp.MustCompile(`(?i)(?:frameId|mainFrameId|parentFrameId|webNavigation|resourceType)`)
	reHITLTabURLOnlyGate  = regexp.MustCompile(`(?is)\b(?:decideWrite|checkWritePolicy|evaluateWritePolicy)\s*\([^)]{0,160}(?:tabUrl|tab\.url)[^)]{0,80}\)`)
	reHITLFrameAfterGate  = regexp.MustCompile(`(?i)(?:input\.frame\.url|frame\.url|frameHost|destination\.url|destinationHost)`)
	reHITLFrameBeforeGate = regexp.MustCompile(`(?i)(?:frameHost|frame\.url|destinationHost|destination\.url)`)

	// 5C: Custom browser / network loader handling file:// under allow_file_access without initiator scheme check
	reFileSchemeLoader   = regexp.MustCompile(`(?i)(?:scheme\s*\(\s*\)\s*==\s*["']file["']|protocol\s*===?\s*["']file:["']|\.scheme\s*==\s*["']file["'])`)
	reFileFetchSink      = regexp.MustCompile(`(?i)(?:fetch_file_url|load_file_url|read_file_url|allow_file_access|set_allow_file_access)`)
	reInitiatorSchemeChk = regexp.MustCompile(`(?is)(?:initiator[\s\S]{0,160}(?:scheme|protocol|["']file["'])|(?:document_url|caller_origin|origin_scheme)[\s\S]{0,120}["']file["']|(?:subresource|render_resource|file_resource)_?url_?allowed)`)
)

// checkLoopbackAdminAndNamedPipe implements TRICUT-BRIDGE-001 Sub-check 1C:
//  1. Unauthenticated loopback `/admin/*` HTTP control routes missing Host/Origin/token guards (DNS-rebinding).
//  2. Windows global static named pipes (`\\.\pipe\<static>`) created without DACL/SID/SecurityDescriptor ACLs.
func checkLoopbackAdminAndNamedPipe(a model.Asset, masked string, _ bool) []model.Finding {
	// 1C-a: Windows static global named pipe without ACL / SecurityDescriptor.
	if reWinPipeServerCue.MatchString(masked) && !reWinPipeACLGuard.MatchString(masked) {
		for _, loc := range reWinStaticNamedPipe.FindAllStringIndex(masked, -1) {
			tail := masked[loc[1]:minInt(len(masked), loc[1]+24)]
			// Skip dynamic per-session / per-UUID pipe names like `format!(r"\\.\pipe\agent-{}", uuid)`
			if reWinPipeDynamicTail.MatchString(tail) {
				continue
			}
			line := lineNumber(a.Content, loc[0])
			ev := compactSnippet(masked[loc[0]:minInt(len(masked), loc[1])])
			return []model.Finding{{
				ID:            fmt.Sprintf("TRICUT-BRIDGE-001:%s:%d", a.ID, line),
				RuleID:        "TRICUT-BRIDGE-001",
				Title:         "Local Bridge Exposes Static Windows Named Pipe Without DACL / SID Access Control",
				TitleZH:       "本地桥接守护进程创建静态 Windows 命名管道且缺少 DACL/SID 权限控制",
				Description:   "Local bridge daemon exposes a static global Windows named pipe (`\\\\.\\pipe\\...`) without an explicit DACL/SID security descriptor, permitting any local process or low-integrity sandbox to connect and invoke privileged host operations.",
				DescriptionZH: "本地桥接进程以静态全局名称创建 Windows 命名管道（`\\\\.\\pipe\\...`）且未配置显式 DACL/SID 安全描述符，本机任意低权限进程或沙箱均可连接并触发高权限操作。",
				Severity:      model.SeverityHigh,
				CVSS:          8.4,
				OWASPASI:      []string{"ASI03", "ASI07"},
				CWE:           []string{"CWE-306", "CWE-284"},
				Adapter:       a.Adapter,
				AssetID:       a.ID,
				FilePath:      a.Path,
				Line:          line,
				Evidence:      fmt.Sprintf("Windows static named pipe %s created without DACL/SID SecurityDescriptor", ev),
				Remediation:   "Configure an explicit `SECURITY_ATTRIBUTES` / SDDL DACL restricting the named pipe to the current user SID (and generate a per-instance random suffix or enforce caller token verification).",
				RemediationZH: "为命名管道显式配置仅允许当前用户 SID 访问的 `SECURITY_ATTRIBUTES`/SDDL DACL，并采用随机实例后缀或双向令牌认证。",
				FixCost:       1,
			}}
		}
	}

	// 1C-b: Loopback-bound `/admin/*` control listener missing Host/Origin/token verification.
	if reLoopbackAdminRoute.MatchString(masked) && reLoopbackBindCue.MatchString(masked) && !reAdminAuthOrHostChk.MatchString(masked) {
		loc := reLoopbackAdminRoute.FindStringIndex(masked)
		line := lineNumber(a.Content, loc[0])
		ev := compactSnippet(masked[loc[0]:minInt(len(masked), loc[0]+96)])
		return []model.Finding{{
			ID:            fmt.Sprintf("TRICUT-BRIDGE-001:%s:%d", a.ID, line),
			RuleID:        "TRICUT-BRIDGE-001",
			Title:         "Unauthenticated Loopback `/admin/*` Control Route Vulnerable to DNS Rebinding / CSRF",
			TitleZH:       "本地回环 `/admin/*` 管理接口缺少 Host/Origin 与令牌校验（存在 DNS 重绑定接管风险）",
			Description:   "Local agent/daemon exposes `/admin/*` control routes on loopback (`127.0.0.1`/`localhost`) without bearer authentication or `Host`/`Origin` allowlist checks, enabling DNS-rebinding or cross-origin takeover from visited webpages.",
			DescriptionZH: "本地智能体/守护进程在回环地址（`127.0.0.1`/`localhost`）暴露 `/admin/*` 控制路由，但未校验 Bearer 令牌或 `Host`/`Origin` 白名单，用户访问恶意网页即可经 DNS 重绑定接管本地控制面。",
			Severity:      model.SeverityHigh,
			CVSS:          8.6,
			OWASPASI:      []string{"ASI03", "ASI07"},
			CWE:           []string{"CWE-306", "CWE-350"},
			Adapter:       a.Adapter,
			AssetID:       a.ID,
			FilePath:      a.Path,
			Line:          line,
			Evidence:      fmt.Sprintf("loopback /admin route (%s) lacks Host/Origin and bearer-token validation", ev),
			Remediation:   "Require a per-launch random bearer token (`Authorization` / `X-Auth-Token`) and strict `Host` + `Origin` allowlist verification on all loopback `/admin/*` endpoints.",
			RemediationZH: "对所有本地回环 `/admin/*` 路由强制要求随机启动令牌（`Authorization`/`X-Auth-Token`）以及严格的 `Host` 与 `Origin` 白名单校验。",
			FixCost:       1,
		}}
	}
	return nil
}

// checkPowerShellQuoteStateDesync implements TRICUT-BRIDGE-002 Variant 2C:
// A PowerShell shell-policy parser tracks QuoteState (None/Single/Double) and rejects Unicode
// smart quotes (U+2018-U+201E) ONLY inside QuoteState::None (unquoted state), leaving
// QuoteState::Single/Double vulnerable to ASCII-opened / Unicode-closed quote desynchronization.
func checkPowerShellQuoteStateDesync(a model.Asset, masked string) []model.Finding {
	if !rePowerShellPolicyCtx.MatchString(masked) || !reSmartQuoteCodepoint.MatchString(masked) {
		return nil
	}
	ext := strings.ToLower(filepath.Ext(a.Path))
	for _, branchLoc := range reQuoteStateBranch.FindAllStringIndex(masked, -1) {
		// Isolate the enclosing function body before `branchLoc[0]` so a smart-quote helper defined
		// in an earlier function never suppresses a genuine desync in this tokenizer, while a loop-top
		// or pre-branch guard inside the same function cleanly suppresses it.
		preStart := 0
		fnLocs := reFnBoundary.FindAllStringIndex(masked[:branchLoc[0]], -1)
		if len(fnLocs) > 0 {
			preStart = fnLocs[len(fnLocs)-1][0]
		}
		if reSmartQuoteCodepoint.MatchString(masked[preStart:branchLoc[0]]) {
			continue
		}

		// Isolate the exact `match`/`switch` brace block so arm checks never spill into later functions.
		openBrace := strings.IndexByte(masked[branchLoc[0]:branchLoc[1]], '{')
		if openBrace < 0 {
			continue
		}
		blockStart := branchLoc[0] + openBrace
		blockEnd := findMatchingBrace(masked, blockStart, 16384, ext)
		if blockEnd <= blockStart {
			blockEnd = minInt(len(masked), blockStart+2400)
		}
		block := masked[blockStart:blockEnd]

		arms := reQuoteStateAnyArm.FindAllStringIndex(block, -1)
		if len(arms) < 2 {
			continue
		}

		noneHasSmartQuote := false
		noneAbs := -1
		singleOrDoubleMissingSmartQuote := false
		hasSingleOrDoubleArm := false

		for i, arm := range arms {
			armEnd := len(block)
			if i+1 < len(arms) {
				armEnd = arms[i+1][0]
			}
			armHeader := block[arm[0]:arm[1]]
			armBody := block[arm[0]:armEnd]
			if reQuoteStateNoneArm.MatchString(armHeader) {
				if reSmartQuoteCodepoint.MatchString(armBody) {
					noneHasSmartQuote = true
					noneAbs = blockStart + arm[0]
				}
			} else if reQuoteStateSingleArm.MatchString(armHeader) {
				hasSingleOrDoubleArm = true
				if !reSmartQuoteCodepoint.MatchString(armBody) {
					singleOrDoubleMissingSmartQuote = true
				}
			}
		}

		if !noneHasSmartQuote || !hasSingleOrDoubleArm || !singleOrDoubleMissingSmartQuote {
			continue
		}

		line := lineNumber(a.Content, noneAbs)
		return []model.Finding{{
			ID:            fmt.Sprintf("TRICUT-BRIDGE-002:%s:%d", a.ID, line),
			RuleID:        "TRICUT-BRIDGE-002",
			Title:         "PowerShell Unicode Smart-Quote Rejection Restricted to Unquoted State (`QuoteState::None` Desync)",
			TitleZH:       "PowerShell 策略解析器仅在非引号态（`QuoteState::None`）拦截 Unicode 智能引号（解析差分绕过）",
			Description:   "This PowerShell security-policy tokenizer checks for Unicode smart quotes (`U+2018`–`U+201E`) only inside the unquoted branch (`QuoteState::None`), while `QuoteState::Single`/`QuoteState::Double` only check ASCII quotes. Because PowerShell's lexer closes an ASCII-opened string at a Unicode smart quote, trailing commands execute while the policy parser treats them as inert quoted text, bypassing command allowlists, approvals, and path confinement.",
			DescriptionZH: "该 PowerShell 命令策略分词器仅在未加引号分支（`QuoteState::None`）拒绝 Unicode 弯引号（`U+2018`–`U+201E`），而在单/双引号分支内只识别 ASCII 引号。由于 PowerShell 词法器会用 Unicode 弯引号闭合 ASCII 引号字符串，攻击者可借此绕过命令白名单、人工审批与路径限制。",
			Severity:      model.SeverityHigh,
			CVSS:          8.8,
			OWASPASI:      []string{"ASI02", "ASI05"},
			CWE:           []string{"CWE-78", "CWE-116", "CWE-436"},
			Adapter:       a.Adapter,
			AssetID:       a.ID,
			FilePath:      a.Path,
			Line:          line,
			Evidence:      "Unicode smart-quote check (U+2018-U+201E) placed inside QuoteState::None arm while omitted in Single/Double quote states",
			Remediation:   "Reject Unicode smart quotes (`U+2018`–`U+201E`), Unicode dashes (`U+2013`–`U+2015`), and Unicode line separators unconditionally at the top of the character loop (before branching on `QuoteState`) or across the full input string prior to tokenization.",
			RemediationZH: "将 Unicode 弯引号（`U+2018`–`U+201E`）、Unicode 破折号及行分隔符的拒绝检查上移至循环最顶部（`QuoteState` 分支之前）或在分词前对整串统一预检。",
			FixCost:       1,
		}}
	}
	return nil
}

// checkTmuxSendKeysInjection detects TRICUT-BRIDGE-004:
// Coding-agent runners invoking `tmux send-keys` with dynamic strings without `-l` (literal mode)
// and without ASCII control-character filtering (`0x00`-`0x1F`, `0x7F`), enabling interactive PTY
// command injection even when POSIX single-quoting is applied.
func checkTmuxSendKeysInjection(a model.Asset, masked string) []model.Finding {
	if !reTmuxCtx.MatchString(masked) || !reTmuxSendKeys.MatchString(masked) || !reTmuxProcExecSink.MatchString(masked) {
		return nil
	}
	for _, loc := range reTmuxSendKeys.FindAllStringIndex(masked, -1) {
		// Require a genuine process execution sink near `send-keys` so documentation, analyzer
		// titles, or CLI help prose mentioning `tmux send-keys` never false-positive.
		sinkWin := masked[maxInt(0, loc[0]-260):minInt(len(masked), loc[1]+260)]
		if !reTmuxProcExecSink.MatchString(sinkWin) {
			continue
		}
		// Inspect the single call/line itself first: skip static control-key sends like
		// `["send-keys", "-t", session, "C-c"]` even if a nearby line calls format!()/fmt.Sprintf().
		callEnd := minInt(len(masked), loc[1]+160)
		if nl := strings.IndexByte(masked[loc[0]:callEnd], '\n'); nl >= 0 {
			callEnd = loc[0] + nl
		}
		callLine := masked[loc[0]:callEnd]
		if reTmuxStaticKeyOnly.MatchString(callLine) {
			continue
		}

		winStart := maxInt(0, loc[0]-420)
		winEnd := minInt(len(masked), loc[1]+420)
		win := masked[winStart:winEnd]

		if !reTmuxDynamicArgCue.MatchString(win) {
			continue
		}
		// Safe only when BOTH literal mode `-l` is enabled AND control bytes are rejected/stripped.
		if reTmuxLiteralFlag.MatchString(win) && reCtrlByteFilter.MatchString(masked) {
			continue
		}
		line := lineNumber(a.Content, loc[0])
		ev := compactSnippet(masked[loc[0]:minInt(len(masked), loc[0]+110)])
		return []model.Finding{{
			ID:            fmt.Sprintf("TRICUT-BRIDGE-004:%s:%d", a.ID, line),
			RuleID:        "TRICUT-BRIDGE-004",
			Title:         "Interactive PTY / `tmux send-keys` Command Injection Without `-l` or Control-Byte Filtering",
			TitleZH:       "交互式 PTY / `tmux send-keys` 缺少 `-l` 与控制字符过滤（可突破单引号注入宿主机命令）",
			Description:   "This coding-agent runner types dynamic prompts or commands into an interactive `tmux` PTY via `tmux send-keys` without `-l` (literal mode) and without rejecting ASCII control bytes (`0x00`–`0x1F`, `0x7F`). Even after POSIX single-quote escaping, embedded control characters (Ctrl-C, Ctrl-U, CR/LF) interrupt the pending command line and execute subsequent bytes directly in the host shell.",
			DescriptionZH: "该编程智能体运行器通过 `tmux send-keys` 向交互式终端键入动态提示词或命令，未启用 `-l` 字面模式且未过滤 ASCII 控制字符（`0x00`–`0x1F`、`0x7F`）。即使做了 POSIX 单引号转义，内嵌控制字节仍可打断当前命令行并直接在宿主机 Shell 中执行任意命令。",
			Severity:      model.SeverityHigh,
			CVSS:          8.8,
			OWASPASI:      []string{"ASI02", "ASI05"},
			CWE:           []string{"CWE-78"},
			Adapter:       a.Adapter,
			AssetID:       a.ID,
			FilePath:      a.Path,
			Line:          line,
			Evidence:      fmt.Sprintf("tmux send-keys with dynamic input lacks -l / control-byte sanitization (%s)", ev),
			Remediation:   "Eliminate typing commands into an interactive shell via `tmux send-keys`; pass argv directly to `tmux new-session -d -- <binary> <args...>` (or pass prompts via a `0600` temp file / stdin) and reject ASCII control bytes (`0x00`–`0x1F`, `0x7F`).",
			RemediationZH: "避免通过 `tmux send-keys` 向交互式 Shell 模拟输入，改为直接以 argv 数组调用 `tmux new-session -d -- <binary> <args...>`（或通过 `0600` 临时文件/stdin 传参），并严格过滤控制字符。",
			FixCost:       1,
		}}
	}
	return nil
}

// checkBrowserSubframeDNRAndFileInitiator detects TRICUT-BRIDGE-005 across 3 high-impact browser-agent gaps:
//   - 5A: MV3 declarativeNetRequest rule builder lists "websocket"/"webtransport" in resourceTypes
//     while anchoring regexFilter strictly to `^https?://` (leaving ws:// and wss:// unblocked).
//   - 5B: Browser navigation guard or HITL write gate exempts cross-origin subframes (<iframe>/OOPIF)
//     by skipping URL policy checks when `!mainFrame` / `parentFrameId` or checking only top-level `tabUrl`.
//   - 5C: Custom browser/network loader serves `file://` URLs under `allow_file_access` without verifying
//     that `request.initiator` is absent or also `file://`.
func checkBrowserSubframeDNRAndFileInitiator(a model.Asset, masked, ext string) []model.Finding {
	var out []model.Finding

	// 5A: DNR ^https?:// vs websocket/webtransport mismatch (TS/JS extensions)
	if (ext == ".ts" || ext == ".tsx" || ext == ".js" || ext == ".jsx" || ext == ".mjs") &&
		reDNRContext.MatchString(masked) && reDNRResourceWS.MatchString(masked) &&
		!reDNRIncludesWS.MatchString(masked) && !reDNRStandaloneWS.MatchString(masked) {
		for _, loc := range reDNRHTTPOnlyRe.FindAllStringIndex(masked, -1) {
			ruleWin := masked[maxInt(0, loc[0]-420):minInt(len(masked), loc[1]+420)]
			// Require websocket/webtransport resourceTypes to be associated with this rule (or via a shared resourceTypes variable).
			if !reDNRResourceWS.MatchString(ruleWin) && !strings.Contains(ruleWin, "resourceTypes") {
				continue
			}
			line := lineNumber(a.Content, loc[0])
			ev := compactSnippet(masked[loc[0]:minInt(len(masked), loc[0]+96)])
			out = append(out, model.Finding{
				ID:            fmt.Sprintf("TRICUT-BRIDGE-005:%s:%d", a.ID, line),
				RuleID:        "TRICUT-BRIDGE-005",
				Title:         "Browser Extension DNR Policy Anchors `regexFilter` to `^https?://`, Leaving `ws://`/`wss://` Unblocked",
				TitleZH:       "浏览器扩展 DNR 策略仅匹配 `^https?://`，漏放 `ws://`/`wss://` WebSocket 外泄通道",
				Description:   "This Declarative Net Request domain-policy rule builder includes `\"websocket\"` or `\"webtransport\"` in `condition.resourceTypes`, yet compiles `condition.regexFilter` anchored strictly to `^https?://`. Because WebSocket URLs use `ws://` or `wss://`, blocked-domain and allowlist policies are silently bypassed for WebSocket exfiltration.",
				DescriptionZH: "该扩展 DNR 域名策略在 `resourceTypes` 中声明拦截 `websocket`/`webtransport`，但 `regexFilter` 仅以 `^https?://` 开头，无法匹配 `ws://`/`wss://` 地址，导致域名黑白名单对 WebSocket 外泄完全失效。",
				Severity:      model.SeverityHigh,
				CVSS:          7.7,
				OWASPASI:      []string{"ASI02", "ASI07"},
				CWE:           []string{"CWE-863", "CWE-284"},
				Adapter:       a.Adapter,
				AssetID:       a.ID,
				FilePath:      a.Path,
				Line:          line,
				Evidence:      fmt.Sprintf("DNR resourceTypes includes websocket/webtransport but %s omits wss?://", ev),
				Remediation:   "Update DNR `regexFilter` anchors from `^https?://` to `^(?:https?|wss?)://` and fail-closed on non-HTTP(S) schemes when an `allowedDomains` policy is active.",
				RemediationZH: "将 DNR `regexFilter` 前缀更新为 `^(?:https?|wss?)://`，并在启用域名白名单时对非 HTTP(S) 协议默认拒绝。",
				FixCost:       1,
			})
			return out
		}
	}

	// 5B: Subframe (<iframe> / OOPIF) exemption in navigation guard or HITL write gate
	if ext == ".ts" || ext == ".tsx" || ext == ".js" || ext == ".jsx" || ext == ".mjs" {
		if loc := reSubframeNavExempt.FindStringIndex(masked); loc != nil && (reBrowserBridgeCtx.MatchString(masked) || reBrowserFrameCtx.MatchString(masked)) {
			line := lineNumber(a.Content, loc[0])
			ev := compactSnippet(masked[loc[0]:minInt(len(masked), loc[1])])
			out = append(out, model.Finding{
				ID:            fmt.Sprintf("TRICUT-BRIDGE-005:%s:%d", a.ID, line),
				RuleID:        "TRICUT-BRIDGE-005",
				Title:         "Browser-Agent Navigation / URL Policy Guard Exempts Cross-Origin Subframes (`<iframe>` / OOPIF)",
				TitleZH:       "浏览器智能体导航与 URL 策略守卫豁免子帧（`<iframe>` / OOPIF），可绕过站点封禁规则",
				Description:   "This browser-agent navigation/preflight guard explicitly bypasses URL allowlist/blocklist evaluation for child frames (`!mainFrame` or `frame.parentFrameId`). An untrusted webpage can frame a blocked or internal site inside an `<iframe>` so the agent reads or acts on it without triggering the site policy.",
				DescriptionZH: "该浏览器智能体导航守卫显式跳过了非主帧（`!mainFrame` / `frame.parentFrameId`）的 URL 策略校验。恶意网页只需用 `<iframe>` 嵌套被封禁或受保护站点，即可绕过黑名单与拦截规则。",
				Severity:      model.SeverityHigh,
				CVSS:          7.5,
				OWASPASI:      []string{"ASI01", "ASI09"},
				CWE:           []string{"CWE-863", "CWE-346"},
				Adapter:       a.Adapter,
				AssetID:       a.ID,
				FilePath:      a.Path,
				Line:          line,
				Evidence:      ev,
				Remediation:   "Evaluate `urlPolicy` / `blockedSites` against every frame's URL (main frame and all child frames/OOPIFs) across navigation guards, perception capture, and action dispatch.",
				RemediationZH: "在导航拦截、页面感知抓取与动作分发全链路中，对主帧和所有跨源子帧（`<iframe>`/OOPIF）统一强制执行 URL 策略校验。",
				FixCost:       1,
			})
			return out
		}
		if loc := reHITLTabURLOnlyGate.FindStringIndex(masked); loc != nil {
			before := masked[maxInt(0, loc[0]-420):loc[0]]
			after := masked[loc[1]:minInt(len(masked), loc[1]+900)]
			if !reHITLFrameBeforeGate.MatchString(before) && reHITLFrameAfterGate.MatchString(after) {
				line := lineNumber(a.Content, loc[0])
				ev := compactSnippet(masked[loc[0]:minInt(len(masked), loc[1])])
				out = append(out, model.Finding{
					ID:            fmt.Sprintf("TRICUT-BRIDGE-005:%s:%d", a.ID, line),
					RuleID:        "TRICUT-BRIDGE-005",
					Title:         "Browser-Agent HITL Write Gate Evaluates Only Top-Level `tab.url` Before Subframe `frame.url`",
					TitleZH:       "浏览器智能体人工审批闸门仅校验顶层 `tab.url`，绕过跨源子帧逐站 `Ask`/`Block` 策略",
					Description:   "This human-in-the-loop write-confirmation gate authorizes actions using only top-level `tabUrl`/`tab.url` before inspecting `frame.url` or `destination.url`. Actions inside a cross-origin `<iframe>` pointing to an `Ask`- or `Block`-protected site inherit the outer page's `Allow` policy and skip confirmation.",
					DescriptionZH: "该人工审批闸门先仅凭顶层 `tab.url` 放行写操作，之后才读取 `frame.url`/`destination.url`，导致嵌套在允许站点内的跨源子帧可静默绕过逐站 `Ask`/`Block` 确认策略。",
					Severity:      model.SeverityHigh,
					CVSS:          7.5,
					OWASPASI:      []string{"ASI01", "ASI09"},
					CWE:           []string{"CWE-863", "CWE-346"},
					Adapter:       a.Adapter,
					AssetID:       a.ID,
					FilePath:      a.Path,
					Line:          line,
					Evidence:      ev + " evaluates tab.url before frame.url/destination.url",
					Remediation:   "Compute `tabUrl`, `frame.url`, and `destination.url` hosts before calling `decideWrite` and enforce the most-restrictive precedence (`block` > `ask` > `allow`) across all involved origins.",
					RemediationZH: "在调用审批决策前先提取 `tab.url`、`frame.url` 与 `destination.url` 所属站点，并按最严格优先级（`block` > `ask` > `allow`）合并判定。",
					FixCost:       1,
				})
				return out
			}
		}
	}

	// 5C: Custom browser/network loader serving `file://` without verifying `request.initiator` scheme
	if reFileSchemeLoader.MatchString(masked) && reFileFetchSink.MatchString(masked) && !reInitiatorSchemeChk.MatchString(masked) {
		for _, loc := range reFileSchemeLoader.FindAllStringIndex(masked, -1) {
			winStart := maxInt(0, loc[0]-260)
			winEnd := minInt(len(masked), loc[1]+360)
			if reFileFetchSink.MatchString(masked[winStart:winEnd]) {
				line := lineNumber(a.Content, loc[0])
				ev := compactSnippet(masked[loc[0]:minInt(len(masked), loc[1]+64)])
				out = append(out, model.Finding{
					ID:            fmt.Sprintf("TRICUT-BRIDGE-005:%s:%d", a.ID, line),
					RuleID:        "TRICUT-BRIDGE-005",
					Title:         "Browser Network Loader Serves `file://` Without Validating `request.initiator` Scheme",
					TitleZH:       "浏览器网络加载器处理 `file://` 时缺失 `request.initiator` 来源协议校验（跨协议本地文件读取）",
					Description:   "This browser/network loader dispatches `file://` requests whenever `allow_file_access` is enabled without verifying that `request.initiator` is absent or itself `file://`. Remote `http(s)://` pages can load local files, read local image/SVG pixels via `<canvas>`, or execute local JS modules.",
					DescriptionZH: "该浏览器网络加载器在 `allow_file_access` 开启时直接响应 `file://` 请求，却未校验 `request.initiator` 为空或同属 `file://`，远端网页可跨协议读取本地图像/文件或加载本地脚本模块。",
					Severity:      model.SeverityHigh,
					CVSS:          8.2,
					OWASPASI:      []string{"ASI02"},
					CWE:           []string{"CWE-200", "CWE-346"},
					Adapter:       a.Adapter,
					AssetID:       a.ID,
					FilePath:      a.Path,
					Line:          line,
					Evidence:      ev + " without initiator scheme == file check",
					Remediation:   "Enforce centrally in the network layer that `url.scheme == \"file\"` is rejected whenever `request.initiator` is present with a non-`file` scheme, and only enable `allow_file_access` when the top-level target itself uses `file://`.",
					RemediationZH: "在网络层统一强制拦截 `request.initiator` 非空且协议不为 `file` 的 `file://` 请求，且仅在顶层目标本身为 `file://` 时开启 `allow_file_access`。",
					FixCost:       1,
				})
				break
			}
		}
	}

	return out
}
