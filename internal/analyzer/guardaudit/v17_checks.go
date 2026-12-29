package guardaudit

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

var (
	// --- TRICUT-ASYM-013A: Python Same-File LLM follow_redirects=False Asymmetry ---
	rePyFollowRedirectsFalse = regexp.MustCompile(`(?i)\bfollow_redirects\s*=\s*False\b`)
	rePyLLMDispatchCall      = regexp.MustCompile(`\b(?:litellm\.acompletion|litellm\.completion|openai\.AsyncOpenAI|openai\.OpenAI)\s*\(`)
	rePyCustomHTTPClientArg  = regexp.MustCompile(`(?i)(?:\b(?:client|http_client)\s*=|\[\s*["'](?:client|http_client)["']\s*\]\s*=|build_[a-z0-9_]*http_client|custom_http_client)`)
	rePyIfBranchHeader       = regexp.MustCompile(`^\s*(?:if|elif)\b[^#]*:\s*$`)

	// --- TRICUT-ASYM-013B: Python Intra-Repo CDP webSocketDebuggerUrl / IP-Pinning SSRF Asymmetry ---
	rePyCDPDebuggerURLGuard = regexp.MustCompile(`(?i)(?:webSocketDebuggerUrl|cdp_discovery|pinned_?cdp_?relay|cdp_?relay|validate_browser_host|resolve_[a-z0-9_]*host_?ips)`)
	rePyCDPRawConnect       = regexp.MustCompile(`\bconnect_over_cdp\s*\(`)
	rePyCDPLoopbackConst    = regexp.MustCompile(`^\(\s*(?:endpoint_url\s*=\s*)?["'](?:https?|wss?)://(?:127\.0\.0\.1|localhost|\[::1\])`)
	rePyCDPRelayOrPinned    = regexp.MustCompile(`(?i)(?:pinned_?cdp_?relay|cdp_?relay|webSocketDebuggerUrl|cdp_retry|connect_over_cdp_with_retry|fetch_discovery|relay_url)`)
)

// checkPythonLLMAndCDPSSRFAsymmetry detects TRICUT-ASYM-013:
//   - 13A: Same-file Python LLM dispatch asymmetry where one LLM branch explicitly enforces
//     `follow_redirects=False` while a sibling `litellm.acompletion`/`completion` branch omits
//     a redirect-disabled client (or guards only a single conditional provider like OpenRouter).
//   - 13B: Intra-repo Python CDP SSRF asymmetry where one module re-validates `/json/version`'s
//     `webSocketDebuggerUrl` and pins IPs, while a sibling function passes a dynamic browser URL
//     directly to `connect_over_cdp(...)`.
func checkPythonLLMAndCDPSSRFAsymmetry(group []model.Asset, maskedByIdx []string) []model.Finding {
	var out []model.Finding

	// Pass 1: Detect whether the Python repo has a real guarded CDP discovery / webSocketDebuggerUrl validator.
	cdpGuardFile := ""
	for i, a := range group {
		if !strings.EqualFold(filepath.Ext(a.Path), ".py") {
			continue
		}
		m := maskedByIdx[i]
		if rePyCDPDebuggerURLGuard.MatchString(m) &&
			(strings.Contains(m, "webSocketDebuggerUrl") || strings.Contains(strings.ToLower(m), "cdp_relay") || strings.Contains(strings.ToLower(m), "cdprelay")) &&
			(reSSRFBlockingSemantics.MatchString(m) || rePyFollowRedirectsFalse.MatchString(m) || strings.Contains(strings.ToLower(m), "validate_browser_host")) {
			cdpGuardFile = filepath.Base(a.Path)
			break
		}
	}

	for i, a := range group {
		if !strings.EqualFold(filepath.Ext(a.Path), ".py") {
			continue
		}
		m := maskedByIdx[i]
		funcs := extractPythonFunctions(m)

		// 13A: Same-file Python LLM follow_redirects=False asymmetry
		if rePyFollowRedirectsFalse.MatchString(m) && rePyLLMDispatchCall.MatchString(m) {
			guardedFnCount := 0
			for _, fn := range funcs {
				if rePyLLMDispatchCall.MatchString(fn.body) && (rePyFollowRedirectsFalse.MatchString(fn.body) || rePyCustomHTTPClientArg.MatchString(fn.body)) {
					guardedFnCount++
				}
			}
			for _, fn := range funcs {
				callLoc := rePyLLMDispatchCall.FindStringIndex(fn.body)
				if callLoc == nil {
					continue
				}
				// Case 1: Function has NO follow_redirects=False and NO custom client binding while a sibling in the same file does.
				hasDirectClient := rePyCustomHTTPClientArg.MatchString(fn.body)
				hasDirectFollowFalse := rePyFollowRedirectsFalse.MatchString(fn.body)
				// Case 2: Inside the SAME function, `follow_redirects=False` is set ONLY inside a conditional `if <provider>:`
				// branch (strictly indented under `if`/`elif`), leaving other custom LLM providers falling through to `litellm.*(...)`!
				isConditionalOnly := hasDirectFollowFalse && hasConditionalOnlyFollowRedirectsFalse(fn.body) &&
					strings.Contains(fn.body[maxInt(0, callLoc[0]-120):minInt(len(fn.body), callLoc[1]+160)], "litellm.")

				if (!hasDirectClient && !hasDirectFollowFalse && guardedFnCount >= 1) || isConditionalOnly {
					line := lineNumber(a.Content, fn.startByte+callLoc[0])
					ev := fmt.Sprintf("%s() dispatches %s without unconditional follow_redirects=False client", fn.name, strings.TrimSpace(fn.body[callLoc[0]:callLoc[1]]))
					out = append(out, model.Finding{
						ID:            fmt.Sprintf("TRICUT-ASYM-013:%s:%d", a.ID, line),
						RuleID:        "TRICUT-ASYM-013",
						Title:         fmt.Sprintf("Same-File Python LLM SSRF Asymmetry: `%s()` Omits `follow_redirects=False` Client", fn.name),
						TitleZH:       fmt.Sprintf("Python 同文件 LLM 重定向 SSRF 不对称：`%s()` 遗漏 `follow_redirects=False` 客户端约束", fn.name),
						Description:   fmt.Sprintf("This module explicitly disables HTTP redirects (`follow_redirects=False`) on one LLM dispatch path to block redirect SSRF, yet `%s()` invokes `%s` without unconditionally attaching a redirect-disabled, IP-pinned HTTP client across all custom LLM providers.", fn.name, strings.TrimSpace(fn.body[callLoc[0]:callLoc[1]])),
						DescriptionZH: fmt.Sprintf("当前模块已在部分 LLM 调用分支通过 `follow_redirects=False` 防范 3xx 重定向 SSRF，但同文件的 `%s()` 在调用 `%s` 时未对所有自定义模型提供商统一挂载禁用重定向与 IP 钉扎的 HTTP 客户端。", fn.name, strings.TrimSpace(fn.body[callLoc[0]:callLoc[1]])),
						Severity:      model.SeverityHigh,
						CVSS:          7.7,
						OWASPASI:      []string{"ASI02"},
						CWE:           []string{"CWE-918"},
						Adapter:       a.Adapter,
						AssetID:       a.ID,
						FilePath:      a.Path,
						Line:          line,
						Evidence:      ev,
						Remediation:   "Attach one shared `httpx.AsyncClient(follow_redirects=False)` backed by a connect-time IP-pinning transport to every custom LLM provider dispatch branch.",
						RemediationZH: "对所有自定义 LLM 调度分支统一挂载禁用了 `follow_redirects=False` 且带连接期 IP 钉扎的共享 `httpx.AsyncClient`。",
						FixCost:       1,
					})
					break
				}
			}
		}

		// 13B: Intra-repo Python CDP webSocketDebuggerUrl / IP-pinning asymmetry
		if cdpGuardFile != "" && rePyCDPRawConnect.MatchString(m) {
			for _, fn := range funcs {
				callLoc := rePyCDPRawConnect.FindStringIndex(fn.body)
				if callLoc == nil {
					continue
				}
				if rePyCDPRelayOrPinned.MatchString(fn.body) {
					continue
				}
				args := extractBalancedParens(fn.body, callLoc[1]-1, 240)
				if rePyCDPLoopbackConst.MatchString(args) || reStaticSafeURL.MatchString(strings.TrimPrefix(args, "(")) {
					continue
				}
				line := lineNumber(a.Content, fn.startByte+callLoc[0])
				ev := fmt.Sprintf("%s() calls connect_over_cdp() directly bypassing webSocketDebuggerUrl/IP-pinning guard in %s", fn.name, cdpGuardFile)
				out = append(out, model.Finding{
					ID:            fmt.Sprintf("TRICUT-ASYM-013:%s:%d", a.ID, line),
					RuleID:        "TRICUT-ASYM-013",
					Title:         fmt.Sprintf("CDP SSRF Guard Asymmetry: `%s()` Calls Raw `connect_over_cdp()` Bypassing `%s`", fn.name, cdpGuardFile),
					TitleZH:       fmt.Sprintf("CDP SSRF 防线不对称：`%s()` 直接调用裸 `connect_over_cdp()`，绕过 `%s` 的二次校验与 IP 固定", fn.name, cdpGuardFile),
					Description:   fmt.Sprintf("Sibling module `%s` enforces guarded `/json/version` discovery, `webSocketDebuggerUrl` re-validation, and IP pinning before connecting to external CDP endpoints, yet `%s()` hands a dynamic URL directly to `connect_over_cdp(...)`, letting an attacker's `/json/version` redirect Playwright to internal/loopback services or hijack internal Chromium instances.", cdpGuardFile, fn.name),
					DescriptionZH: fmt.Sprintf("同仓 `%s` 已实现受保护的 `/json/version` 发现、`webSocketDebuggerUrl` 二次校验与 IP 钉扎，但 `%s()` 直接将动态地址传入 `connect_over_cdp(...)`，攻击者可借恶意 `/json/version` 重定向至内网服务或劫持内网浏览器会话。", cdpGuardFile, fn.name),
					Severity:      model.SeverityHigh,
					CVSS:          8.6,
					OWASPASI:      []string{"ASI02"},
					CWE:           []string{"CWE-918"},
					Adapter:       a.Adapter,
					AssetID:       a.ID,
					FilePath:      a.Path,
					Line:          line,
					Evidence:      ev,
					Remediation:   fmt.Sprintf("Route `%s()` through the guarded CDP discovery, `webSocketDebuggerUrl` validation, and IP-pinned relay pipeline in `%s`.", fn.name, cdpGuardFile),
					RemediationZH: fmt.Sprintf("将 `%s()` 统一收口至 `%s` 中的受保护 CDP 发现、`webSocketDebuggerUrl` 二次校验与 IP 钉扎中继链路。", fn.name, cdpGuardFile),
					FixCost:       1,
				})
				break
			}
		}
	}

	return out
}

// hasConditionalOnlyFollowRedirectsFalse inspects Python indentation line-by-line and returns true
// ONLY when every `follow_redirects=False` occurrence in fnBody sits strictly nested inside an
// `if`/`elif` block (never at the function's unconditional body level).
func hasConditionalOnlyFollowRedirectsFalse(fnBody string) bool {
	lines := strings.Split(fnBody, "\n")
	var ifIndentStack []int
	seenConditional := false
	seenUnconditional := false

	for idx, raw := range lines {
		if idx == 0 {
			// Skip `def ...:` header line.
			continue
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		indent := countLeadingSpaces(raw)
		for len(ifIndentStack) > 0 && indent <= ifIndentStack[len(ifIndentStack)-1] {
			ifIndentStack = ifIndentStack[:len(ifIndentStack)-1]
		}
		if rePyIfBranchHeader.MatchString(raw) {
			ifIndentStack = append(ifIndentStack, indent)
			continue
		}
		if rePyFollowRedirectsFalse.MatchString(raw) {
			if len(ifIndentStack) > 0 {
				seenConditional = true
			} else {
				seenUnconditional = true
			}
		}
	}
	return seenConditional && !seenUnconditional
}

func countLeadingSpaces(line string) int {
	n := 0
	for i := 0; i < len(line); i++ {
		if line[i] == ' ' {
			n++
		} else if line[i] == '\t' {
			n += 4
		} else {
			break
		}
	}
	return n
}
