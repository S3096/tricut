package browsersec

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
	// --- TRICUT-ELECTRON-004A: Preload `process.contextIsolated` Guard Asymmetry ---
	reElectronCtxIsolated   = regexp.MustCompile(`\bprocess\.contextIsolated\b`)
	reElectronRegPreload    = regexp.MustCompile(`\bregisterPreloadScript\s*\(`)
	reElectronLoadExt       = regexp.MustCompile(`\bloadExtension\s*\(`)
	reElectronPreloadPath   = regexp.MustCompile(`(?i)(?:preload|contextbridge)`)
	reElectronIPCRenderer   = regexp.MustCompile(`\bipcRenderer\.(?:on|once|send|sendSync|invoke|postMessage)\s*\(`)
	reElectronCtxBridgeCall = regexp.MustCompile(`\bcontextBridge\.exposeInMainWorld\s*\(`)
	rePreloadScriptFileRef  = regexp.MustCompile(`["']([^"'\n]*preload[^"'\n]*\.(?:[cm]?[jt]s))["']`)

	// --- TRICUT-ELECTRON-004B: `ipcMain.handle` / `ipcMain.on` Sender-Trust Asymmetry ---
	reElectronIPCMainReg    = regexp.MustCompile(`\bipcMain\.(?:handle|on)\s*\(\s*["'\x60]([^"'\x60\n]+)["'\x60]\s*,`)
	reElectronNamedHandler  = regexp.MustCompile(`^\(\s*["'\x60][^"'\x60\n]+["'\x60]\s*,\s*([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\)$`)
	reElectronSenderTrustFn = regexp.MustCompile(`(?i)\b((?:is|assert|verify|validate|check|ensure)[A-Za-z0-9_]*(?:Trusted|Allowed|Valid|Main|App)?(?:Ipc)?Sender[A-Za-z0-9_]*|(?:is|assert|verify)TrustedWebContents[A-Za-z0-9_]*)\s*\(`)
	reElectronSenderGetType = regexp.MustCompile(`(?i)\.sender\.getType\s*\(\s*\)\s*===?\s*["']window["']`)
	reElectronHighRiskChan  = regexp.MustCompile(`(?i)(?:pty|terminal|shell|exec|spawn|runtime|rpc|fs|file|write|plugin|extension|install|openexternal|openpath|settings|config|env|mcp|tool|command|process|worker|workspace)`)
	reElectronHighRiskSink  = regexp.MustCompile(`(?i)(?:child_process|\bspawn(?:Sync)?\s*\(|\bexecFile(?:Sync)?\s*\(|\bexecSync\s*\(|pty\.spawn|node-pty|shell\.openExternal|shell\.openPath|writeFile(?:Sync)?\s*\(|loadExtension\s*\(|installPlugin|dispatchRpc|runCommand)`)

	// --- TRICUT-ELECTRON-004C: Unscoped `defaultSession.webRequest.onHeadersReceived` Wildcard CORS Bypass ---
	reElectronImportOrAPI    = regexp.MustCompile(`(?i)(?:from\s+["']electron["']|require\s*\(\s*["']electron["']\s*\)|\bdefaultSession\b|\bBrowserWindow\b|\bwebContents\b)`)
	reElectronHeadersRecv    = regexp.MustCompile(`\bwebRequest\.onHeadersReceived\s*\(`)
	reElectronWildcardACAO   = regexp.MustCompile(`(?i)["']access-control-allow-origin["'](?:\s*:\s*|\s*\]\s*=\s*)(?:\[\s*["']\*["']\s*\]|["']\*["'])`)
	reElectronScopedURLFilt  = regexp.MustCompile(`(?is)urls\s*:\s*\[\s*["']https?://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/`)
	reElectronWildcardURLFlt = regexp.MustCompile(`(?i)(?:\*://\*/\*|<all_urls>|https?\*://\*/\*|http://\*/\*|https://\*/\*)`)
	reElectronOriginAllowChk = regexp.MustCompile(`(?i)(?:allowedOrigins|ALLOWED_ORIGINS|isAllowedOrigin|trustedOrigins)`)
)

// AnalyzeAssets runs cross-file Electron IPC, preload isolation, and session CORS checks
// (`TRICUT-ELECTRON-004`) across JS/TS assets grouped by repository root.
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
		case ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs":
		default:
			continue
		}
		key := electronRepoScopeKey(a)
		if _, seen := groups[key]; !seen {
			groupOrder = append(groupOrder, key)
		}
		groups[key] = append(groups[key], a)
	}
	sort.Strings(groupOrder)

	var out []model.Finding
	for _, key := range groupOrder {
		out = append(out, analyzeElectronRepoGroup(groups[key])...)
	}
	return out
}

func analyzeElectronRepoGroup(group []model.Asset) []model.Finding {
	maskedByIdx := make([]string, len(group))
	repoHasContextIsolatedGuard := false
	repoHasFramePreloadAndExt := false
	hasRegPreload := false
	hasLoadExt := false
	registeredPreloadBases := map[string]bool{}

	// Sender-trust oracle discovery for 4B
	senderTrustPreds := map[string]string{} // lower(name) -> original name
	senderTrustFile := ""

	for i, a := range group {
		ext := strings.ToLower(filepath.Ext(a.Path))
		m := sourcemask.MaskComments(a.Content, ext)
		maskedByIdx[i] = m

		if reElectronCtxIsolated.MatchString(m) {
			repoHasContextIsolatedGuard = true
		}
		if reElectronRegPreload.MatchString(m) {
			hasRegPreload = true
			for _, pm := range rePreloadScriptFileRef.FindAllStringSubmatch(m, -1) {
				if len(pm) >= 2 {
					base := strings.ToLower(strings.TrimSuffix(filepath.Base(pm[1]), filepath.Ext(pm[1])))
					if base != "" {
						registeredPreloadBases[base] = true
					}
				}
			}
		}
		if reElectronLoadExt.MatchString(m) {
			hasLoadExt = true
		}
		if reElectronIPCMainReg.MatchString(m) {
			for _, tm := range reElectronSenderTrustFn.FindAllStringSubmatch(m, -1) {
				if len(tm) >= 2 {
					key := strings.ToLower(tm[1])
					if _, ok := senderTrustPreds[key]; !ok {
						senderTrustPreds[key] = tm[1]
					}
					if senderTrustFile == "" {
						senderTrustFile = filepath.Base(a.Path)
					}
				}
			}
			if reElectronSenderGetType.MatchString(m) {
				senderTrustPreds["sender.gettype"] = "sender.getType() === 'window'"
				if senderTrustFile == "" {
					senderTrustFile = filepath.Base(a.Path)
				}
			}
		}
	}
	if hasRegPreload && hasLoadExt {
		repoHasFramePreloadAndExt = true
	}

	var out []model.Finding

	for i, a := range group {
		ext := strings.ToLower(filepath.Ext(a.Path))
		m := maskedByIdx[i]

		// --- 4A: Electron Preload missing or post-binding `process.contextIsolated` guard ---
		if repoHasContextIsolatedGuard || repoHasFramePreloadAndExt {
			stem := strings.ToLower(strings.TrimSuffix(filepath.Base(a.Path), filepath.Ext(a.Path)))
			isPreloadFile := reElectronPreloadPath.MatchString(a.Path) || registeredPreloadBases[stem] || strings.Contains(m, "contextBridge")
			if isPreloadFile {
				if ipcLoc := findUnguardedTopLevelIPCRenderer(m); ipcLoc != nil {
					isoLoc := reElectronCtxIsolated.FindStringIndex(m)
					if isoLoc == nil || ipcLoc[0] < isoLoc[0] {
						line := strings.Count(a.Content[:ipcLoc[0]], "\n") + 1
						ev := strings.TrimSpace(m[ipcLoc[0]:minInt(len(m), ipcLoc[1]+24)])
						reason := "binds `ipcRenderer` without checking `process.contextIsolated`"
						if isoLoc != nil {
							reason = "binds `ipcRenderer` before checking `process.contextIsolated`"
						}
						out = append(out, model.Finding{
							ID:            fmt.Sprintf("TRICUT-ELECTRON-004:%s:%d", a.ID, line),
							RuleID:        "TRICUT-ELECTRON-004",
							Title:         "Electron Preload Binds `ipcRenderer` Without Prior `process.contextIsolated` Guard",
							TitleZH:       "Electron Preload 未先校验 `process.contextIsolated` 即绑定 `ipcRenderer`（跨隔离上下文越权）",
							Description:   fmt.Sprintf("This Electron preload script %s, whereas sibling preload/extension code relies on `process.contextIsolated`. In sessions hosting browser extensions (MV3 offscreen documents) or non-isolated frames (`contextIsolation: false`), untrusted page/extension scripts share globals with the preload and can hijack `ipcRenderer` channels.", reason),
							DescriptionZH: fmt.Sprintf("该 Electron Preload 脚本%s，而同仓其他 Preload/扩展逻辑依赖 `process.contextIsolated` 隔离。在加载扩展（MV3 offscreen 文档）或关闭 `contextIsolation` 的帧中，不可信脚本可共享全局对象并劫持 `ipcRenderer` 通道。", reason),
							Severity:      model.SeverityCritical,
							CVSS:          9.6,
							OWASPASI:      []string{"ASI02", "ASI05"},
							CWE:           []string{"CWE-668", "CWE-284"},
							Adapter:       a.Adapter,
							AssetID:       a.ID,
							FilePath:      a.Path,
							Line:          line,
							Evidence:      fmt.Sprintf("%s (%s)", ev, reason),
							Remediation:   "Check `if (!process.contextIsolated) return;` at the very top of every Electron preload script before importing/binding `ipcRenderer` or exposing APIs via `contextBridge`.",
							RemediationZH: "在每个 Electron Preload 脚本最顶部（绑定 `ipcRenderer` 或 `contextBridge` 之前）强制执行 `if (!process.contextIsolated) return;`。",
							FixCost:       1,
						})
					}
				}
			}
		}

		// --- 4B: `ipcMain.handle` / `ipcMain.on` high-risk channel omitting repo sender-trust predicate ---
		if len(senderTrustPreds) > 0 && reElectronIPCMainReg.MatchString(m) {
			repPred := pickElectronOracle(senderTrustPreds)
			for _, loc := range reElectronIPCMainReg.FindAllStringSubmatchIndex(m, -1) {
				if len(loc) < 4 {
					continue
				}
				channel := m[loc[2]:loc[3]]
				openParen := strings.IndexByte(m[loc[0]:loc[1]], '(')
				if openParen < 0 {
					continue
				}
				callSlice := extractBalancedParensLocal(m, loc[0]+openParen, 2600)
				if callSlice == "" {
					continue
				}
				inspectSlice := callSlice
				if nm := reElectronNamedHandler.FindStringSubmatch(strings.TrimSpace(callSlice)); len(nm) >= 2 {
					if fnBody := findSameFileJSFuncBody(m, nm[1], ext); fnBody != "" {
						inspectSlice = callSlice + "\n" + fnBody
					}
				}
				isHighRisk := reElectronHighRiskChan.MatchString(channel) || reElectronHighRiskSink.MatchString(inspectSlice)
				if !isHighRisk {
					continue
				}
				if hasAnySenderTrustCheck(inspectSlice, senderTrustPreds) {
					continue
				}
				line := strings.Count(a.Content[:loc[0]], "\n") + 1
				out = append(out, model.Finding{
					ID:            fmt.Sprintf("TRICUT-ELECTRON-004:%s:%d", a.ID, line),
					RuleID:        "TRICUT-ELECTRON-004",
					Title:         fmt.Sprintf("Electron `ipcMain` High-Risk Channel `%s` Omits Sender-Trust Guard `%s`", channel, repPred),
					TitleZH:       fmt.Sprintf("Electron 高危 `ipcMain` 通道 `%s` 遗漏同仓发送方信任校验 `%s`", channel, repPred),
					Description:   fmt.Sprintf("Sibling IPC handlers enforce sender-trust validation (`%s` in `%s`), yet high-risk channel `%s` registers directly on `ipcMain` without calling the sender-trust predicate. Any compromised renderer, webview, or extension offscreen frame with `ipcRenderer` access can invoke this privileged host handler.", repPred, senderTrustFile, channel),
					DescriptionZH: fmt.Sprintf("同仓 `%s` 已在 IPC 处理器中强制校验发送方信任（`%s`），但高危通道 `%s` 直接注册在 `ipcMain` 上并遗漏该校验，任意受控渲染进程、Webview 或扩展 offscreen 帧均可越权调用宿主机能力。", senderTrustFile, repPred, channel),
					Severity:      model.SeverityCritical,
					CVSS:          9.3,
					OWASPASI:      []string{"ASI03", "ASI05"},
					CWE:           []string{"CWE-862", "CWE-284"},
					Adapter:       a.Adapter,
					AssetID:       a.ID,
					FilePath:      a.Path,
					Line:          line,
					Evidence:      fmt.Sprintf("ipcMain channel %q omits sender-trust predicate %s (%s)", channel, repPred, senderTrustFile),
					Remediation:   fmt.Sprintf("Verify `event.sender` via `%s(event)` at the top of channel `%s` (or wrap all registrations in one trusted-sender `ipcMain` helper).", repPred, channel),
					RemediationZH: fmt.Sprintf("在通道 `%s` 入口强制调用 `%s(event)` 校验 `event.sender`（或将所有 `ipcMain` 注册统一收口到带发送方白名单校验的封装函数）。", channel, repPred),
					FixCost:       1,
				})
				break
			}
		}

		// --- 4C: Electron `defaultSession.webRequest.onHeadersReceived` Global Wildcard CORS Bypass ---
		if reElectronImportOrAPI.MatchString(m) && reElectronHeadersRecv.MatchString(m) {
			for _, loc := range reElectronHeadersRecv.FindAllStringIndex(m, -1) {
				parenIdx := loc[1] - 1
				callSlice := extractBalancedParensLocal(m, parenIdx, 1800)
				if !reElectronWildcardACAO.MatchString(callSlice) {
					continue
				}
				if reElectronOriginAllowChk.MatchString(callSlice) {
					continue
				}
				// Exempt strictly domain-scoped URL filters (without *://*/* / <all_urls> / http://*/*).
				if reElectronScopedURLFilt.MatchString(callSlice) && !reElectronWildcardURLFlt.MatchString(callSlice) {
					continue
				}
				line := strings.Count(a.Content[:loc[0]], "\n") + 1
				out = append(out, model.Finding{
					ID:            fmt.Sprintf("TRICUT-ELECTRON-004:%s:%d", a.ID, line),
					RuleID:        "TRICUT-ELECTRON-004",
					Title:         "Electron `webRequest.onHeadersReceived` Injects Global Wildcard `Access-Control-Allow-Origin: *`",
					TitleZH:       "Electron `webRequest.onHeadersReceived` 全局注入 `Access-Control-Allow-Origin: *`（击穿同源隔离）",
					Description:   "Injecting `Access-Control-Allow-Origin: *` globally across Electron's `defaultSession` (or wildcard URL filters) dismantles the Same-Origin Policy for every sandboxed preview iframe and webview in the session, allowing untrusted rendered content to read cross-origin and localhost responses.",
					DescriptionZH: "在 Electron `defaultSession` 的 `webRequest.onHeadersReceived` 中无域名限定地全局注入 `Access-Control-Allow-Origin: *`，会直接击穿沙箱预览 iframe 与 Webview 的同源策略，使不可信页面可跨域读取本地或内网接口响应。",
					Severity:      model.SeverityHigh,
					CVSS:          8.2,
					OWASPASI:      []string{"ASI02", "ASI07"},
					CWE:           []string{"CWE-942", "CWE-346"},
					Adapter:       a.Adapter,
					AssetID:       a.ID,
					FilePath:      a.Path,
					Line:          line,
					Evidence:      "webRequest.onHeadersReceived injects global Access-Control-Allow-Origin: * without domain-scoped URL filter",
					Remediation:   "Remove global wildcard CORS injection from `defaultSession`; scope any required CORS override strictly to an explicit partition and narrow HTTPS origin allowlist.",
					RemediationZH: "移除 `defaultSession` 上的全局通配符 CORS 注入；确有跨域需求时须隔离在专用 session partition 并严格限定具体 HTTPS 目标域名与受信任 Origin 白名单。",
					FixCost:       1,
				})
				break
			}
		}
		_ = ext
	}

	return out
}

func findUnguardedTopLevelIPCRenderer(m string) []int {
	// Track spans inside `contextBridge.exposeInMainWorld(...)`, which automatically throws when
	// `!process.contextIsolated`, so callbacks strictly inside exposeInMainWorld are not active
	// top-level bindings. Also skip ipcRenderer calls nested inside uncalled function declarations
	// above a top-level `if (!process.contextIsolated) return;` guard.
	var bridgeSpans [][2]int
	for _, bLoc := range reElectronCtxBridgeCall.FindAllStringIndex(m, -1) {
		openParen := bLoc[1] - 1
		slice := extractBalancedParensLocal(m, openParen, 8000)
		if len(slice) > 0 {
			bridgeSpans = append(bridgeSpans, [2]int{openParen, openParen + len(slice)})
		}
	}
	inBridge := func(pos int) bool {
		for _, sp := range bridgeSpans {
			if pos >= sp[0] && pos < sp[1] {
				return true
			}
		}
		return false
	}
	isoLoc := reElectronCtxIsolated.FindStringIndex(m)
	for _, loc := range reElectronIPCRenderer.FindAllStringIndex(m, -1) {
		if inBridge(loc[0]) {
			continue
		}
		// If `process.contextIsolated` is checked later in the file, skip `ipcRenderer.*` inside a helper function body
		// defined before the guard (only flag top-level brace-depth == 0 calls executed before the check).
		if isoLoc != nil && loc[0] < isoLoc[0] && braceDepthAt(m, loc[0]) > 0 {
			continue
		}
		return loc
	}
	return nil
}

func braceDepthAt(s string, pos int) int {
	depth := 0
	var quote byte
	for i := 0; i < pos && i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' && quote != '`' && i+1 < pos {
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
		} else if c == '}' && depth > 0 {
			depth--
		}
	}
	return depth
}

func findSameFileJSFuncBody(m, fnName, ext string) string {
	reDecl := regexp.MustCompile(`(?m)^[ \t]*(?:export\s+)?(?:async\s+)?(?:function\s+` + regexp.QuoteMeta(fnName) + `\s*\(|(?:const|let|var)\s+` + regexp.QuoteMeta(fnName) + `\s*=\s*(?:async\s*)?\()`)
	loc := reDecl.FindStringIndex(m)
	if loc == nil {
		return ""
	}
	scanEnd := minInt(len(m), loc[1]+240)
	brace := strings.IndexByte(m[loc[1]:scanEnd], '{')
	if brace < 0 {
		return ""
	}
	openIdx := loc[1] + brace
	endIdx := sourcemask.FindMatchingBrace(m, openIdx, 3000, ext)
	if endIdx <= openIdx {
		endIdx = minInt(len(m), openIdx+900)
	}
	return m[loc[0]:endIdx]
}

func hasAnySenderTrustCheck(callSlice string, preds map[string]string) bool {
	if reElectronSenderGetType.MatchString(callSlice) || reElectronSenderTrustFn.MatchString(callSlice) {
		return true
	}
	low := strings.ToLower(callSlice)
	for k := range preds {
		if k != "sender.gettype" && len(k) >= 6 && strings.Contains(low, k) {
			return true
		}
	}
	return false
}

func pickElectronOracle(preds map[string]string) string {
	keys := make([]string, 0, len(preds))
	for k := range preds {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		return ""
	}
	return preds[keys[0]]
}

func electronRepoScopeKey(a model.Asset) string {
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
		if seg == "src" || seg == "electron" || seg == "main" || seg == "preload" || seg == "packages" || seg == "app" {
			prefix := strings.Join(parts[:i], "/")
			if prefix != "" && !(isWinDrive && i == 1) {
				return prefix
			}
		}
	}
	return filepath.Dir(filepath.Clean(a.Path))
}

func extractBalancedParensLocal(s string, openIdx, maxLen int) string {
	if openIdx < 0 || openIdx >= len(s) || s[openIdx] != '(' {
		return ""
	}
	limit := minInt(len(s), openIdx+maxLen)
	depth := 0
	var quote byte
	for i := openIdx; i < limit; i++ {
		c := s[i]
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

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
