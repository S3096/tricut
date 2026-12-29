package browsersec

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
	"github.com/S3096/tricut/internal/sourcemask"
)

func isLocalDocQAScript(path, content string) bool {
	norm := "/" + strings.ToLower(filepath.ToSlash(strings.ReplaceAll(path, `\`, "/")))
	base := filepath.Base(norm)
	isBenchFile := strings.HasPrefix(base, "bench") || strings.Contains(base, "_bench") || strings.Contains(base, "-bench")
	if !strings.Contains(norm, "/docs/scripts/") && !strings.Contains(norm, "/scripts/visual_qa") && !strings.Contains(norm, "/scripts/test-") && !strings.Contains(norm, "/bench/") && !strings.Contains(norm, "/benchmarks/") && !isBenchFile {
		return false
	}
	low := strings.ToLower(content)
	if strings.Contains(low, "--remote-debugging-address=0.0.0.0") || strings.Contains(low, "--disable-web-security") {
		return false
	}
	return strings.Contains(low, "127.0.0.1") || strings.Contains(low, "localhost") || strings.Contains(norm, "/bench") || isBenchFile
}

var (
	reEphemeralDirInit   = regexp.MustCompile(`(?i)\b(?:mkdtemp(?:Sync)?|os\.tmpdir|TemporaryDirectory|os\.MkdirTemp|tempfile\.mkdtemp|tempfile\.TemporaryDirectory|tempdir\s*\(|NamedTempFile)\b`)
	reUserDataDirCleanup = regexp.MustCompile(`(?i)(?:psutil|cmdline|pgrep|startswith\s*\(\s*["']--user-data-dir|includes\s*\(\s*["']--user-data-dir|contains\s*\(\s*["']--user-data-dir)`)
	reNoSandboxHelpOrCI     = regexp.MustCompile(`(?i)(?:\b(?:help|description|usage)\s*[:=]\s*[^\n]{0,80}--no-sandbox|(?:print|console\.log|eprintln!|println!|fmt\.Println|log\.(?:info|warn|debug))\s*\([^\n]{0,120}--no-sandbox)`)
	reNoSandboxCIGuard      = regexp.MustCompile(`(?i)(?:geteuid\s*\(\s*\)\s*==\s*0|getuid\s*\(\s*\)\s*===?\s*0|/\.dockerenv|in_?docker|is_?docker|is_?ci\b|os\.environ\.get\s*\(\s*["']CI["']|process\.env\.CI\b)`)
	reBrowserFlagInspection = regexp.MustCompile(`(?i)(?:strings\.Contains|strings\.HasPrefix|\.includes|\.startsWith|\.startswith|\.contains)\s*\([^\n]{0,80}(?:--disable-web-security|--allow-file-access-from-files|--caps=devtools|--remote-debugging-address|--remote-allow-origins|--enable-unsafe-extension-debugging|--no-sandbox)`)
)

var (
	reBrowserAgentCtx = regexp.MustCompile(`(?i)(?:playwright|puppeteer|browser-use|browser_use|computer[-_]use|chromium|chrome|cdp|remote-debugging-port|user-data-dir|storage-state|browser_run_code)`)

	// TRICUT-BROWSER-001: Persistent browser profile / session cookie exposure to AI agents
	reProfileTheft = regexp.MustCompile(`(?i)(?:--user-data-dir(?:=|\s*["']?,?\s*["'])[^"\s,\]]+|["']user_?data_?dir["']\s*:\s*["'][^"']+["']|--storage-state(?:=|\s*["']?,?\s*["'])[^"\s,\]]+|(?:Chrome|Chromium|Edge|BraveSoftware)/User Data|Library/Application Support/Google/Chrome)`)

	// TRICUT-BROWSER-002: Unsandboxed browser, disabled web security, dangerous DevTools/RCE caps, archived Puppeteer MCP, or exposed 0.0.0.0 / wildcard-origin CDP
	reBrowserUnsafe = regexp.MustCompile(`(?i)(?:--disable-web-security|--allow-file-access-from-files|--caps=devtools|browser_run_code_unsafe|@modelcontextprotocol/server-puppeteer|--remote-debugging-address=0\.0\.0\.0|--remote-allow-origins=\*|--enable-unsafe-extension-debugging|--no-sandbox)`)
)

// Analyze inspects MCP server configs, agent code, containers, and workflows deploying
// Playwright MCP, Puppeteer MCP, Browser-Use, or Computer-Use agents for session cookie theft
// (`--user-data-dir` / `--storage-state`), sandbox disabling, and prompt-injection-to-RCE flags.
func Analyze(asset model.Asset) []model.Finding {
	content := asset.Content
	if strings.TrimSpace(content) == "" || !reBrowserAgentCtx.MatchString(content) {
		return nil
	}
	switch asset.Kind {
	case model.AssetMCPServer, model.AssetMCPTool, model.AssetConfig, model.AssetSkill, model.AssetContainer, model.AssetWorkflow:
	default:
		return nil
	}

	active := sourcemask.MaskComments(content, filepath.Ext(asset.Path))
	if !reBrowserAgentCtx.MatchString(active) {
		return nil
	}

	var out []model.Finding

	// Skip --user-data-dir if explicitly isolated into a throwaway ephemeral temp dir (e.g. /tmp/, mkdtempSync/os.tmpdir/tempfile.mkdtemp)
	// or inspected solely for process cleanup (psutil/cmdline matching). Iterate all matches so an earlier cleanup check never masks a real persistent profile mount.
	for _, loc := range reProfileTheft.FindAllStringIndex(active, -1) {
		ev := strings.TrimSpace(active[loc[0]:loc[1]])
		lowEv := strings.ToLower(ev)
		lineStart := strings.LastIndexByte(active[:loc[0]], '\n') + 1
		lineEnd := strings.IndexByte(active[loc[1]:], '\n')
		if lineEnd < 0 {
			lineEnd = len(active)
		} else {
			lineEnd += loc[1]
		}
		curLine := active[lineStart:lineEnd]
		ephemStart := loc[0] - 900
		if ephemStart < 0 {
			ephemStart = 0
		}
		ephemEnd := loc[1] + 400
		if ephemEnd > len(active) {
			ephemEnd = len(active)
		}
		isPersistentOSProfile := strings.Contains(lowEv, "user data") || strings.Contains(lowEv, "application support/google/chrome") || strings.Contains(lowEv, ".config/google-chrome")
		isDynamicTempDir := !isPersistentOSProfile && (strings.Contains(lowEv, "{") || strings.Contains(lowEv, "$") || strings.Contains(lowEv, "tmp") || strings.Contains(lowEv, "temp")) && reEphemeralDirInit.MatchString(active[ephemStart:ephemEnd])
		isCleanupMatch := !isPersistentOSProfile && reUserDataDirCleanup.MatchString(curLine)
		if !strings.Contains(lowEv, "/tmp/") && !strings.Contains(lowEv, "ephemeral") && !isDynamicTempDir && !isCleanupMatch {
			line := strings.Count(content[:loc[0]], "\n") + 1
			out = append(out, model.Finding{
				ID:            fmt.Sprintf("TRICUT-BROWSER-001:%s:%d", asset.ID, line),
				RuleID:        "TRICUT-BROWSER-001",
				Title:         "AI Browser Agent Exposes Persistent User Profile / Session Cookies (`--user-data-dir`)",
				TitleZH:       "AI 浏览器智能体挂载持久化用户配置与登录态 Cookie（`--user-data-dir`）",
				Description:   "Pointing a Playwright/Puppeteer/Browser-Use AI agent to a persistent browser user-data-dir or storage-state file gives any prompt-injected webpage full access to active GitHub, AWS, email, and corporate sessions.",
				DescriptionZH: "将 Playwright / Puppeteer / Browser-Use 智能体指向持久化浏览器配置目录或 storage-state 状态文件，一旦访问遭提示词注入的网页，攻击者即可直接窃取 GitHub、AWS、邮箱与内网登录会话。",
				Severity:      model.SeverityCritical,
				CVSS:          9.1,
				OWASPASI:      []string{"ASI01", "ASI03"},
				CWE:           []string{"CWE-522", "CWE-284"},
				Adapter:       asset.Adapter,
				AssetID:       asset.ID,
				FilePath:      asset.Path,
				Line:          line,
				Evidence:      ev,
				Remediation:   "Run browser MCP servers strictly with `--isolated` (ephemeral in-memory profiles) and zero-privilege test accounts; never commit storage-state.json files.",
				RemediationZH: "始终以 `--isolated`（内存临时隔离模式）配合零权限测试账号运行浏览器 MCP，切勿挂载真实 Chrome Profile 或提交 storage-state.json。",
				AutoFixID:     "browser-enforce-isolated",
				FixCost:       1,
			})
			break
		}
	}

	for _, loc := range reBrowserUnsafe.FindAllStringIndex(active, -1) {
		ev := strings.TrimSpace(active[loc[0]:loc[1]])
		lineStart := strings.LastIndexByte(active[:loc[0]], '\n') + 1
		lineEnd := strings.IndexByte(active[loc[1]:], '\n')
		if lineEnd < 0 {
			lineEnd = len(active)
		} else {
			lineEnd += loc[1]
		}
		curLine := active[lineStart:lineEnd]
		if reBrowserFlagInspection.MatchString(curLine) {
			continue
		}
		if strings.EqualFold(ev, "--no-sandbox") {
			if isLocalDocQAScript(asset.Path, active) {
				continue
			}
			lowActive := strings.ToLower(active)
			if !strings.Contains(lowActive, "playwright") && !strings.Contains(lowActive, "puppeteer") && !strings.Contains(lowActive, "browser") && !strings.Contains(lowActive, "chrome") {
				continue
			}
			if reNoSandboxHelpOrCI.MatchString(curLine) {
				continue
			}
			winStart := loc[0] - 320
			if winStart < 0 {
				winStart = 0
			}
			if reNoSandboxCIGuard.MatchString(active[winStart:loc[0]]) {
				continue
			}
		}
		line := strings.Count(content[:loc[0]], "\n") + 1
		out = append(out, model.Finding{
			ID:            fmt.Sprintf("TRICUT-BROWSER-002:%s:%d", asset.ID, line),
			RuleID:        "TRICUT-BROWSER-002",
			Title:         "Unsandboxed Browser Agent, Arbitrary Code Cap, or Unpatched Puppeteer MCP",
			TitleZH:       "浏览器智能体关闭沙箱、开放高危代码执行能力或使用已停维 Puppeteer MCP",
			Description:   "Disabling Chromium's sandbox (`--no-sandbox`), Same-Origin Policy (`--disable-web-security`), enabling `browser_run_code_unsafe` / `--caps=devtools`, exposing CDP on `0.0.0.0`, or using the archived `@modelcontextprotocol/server-puppeteer` enables prompt-injection-to-RCE escapes.",
			DescriptionZH: "关闭浏览器沙箱（`--no-sandbox`）或同源策略（`--disable-web-security`）、开启 `browser_run_code_unsafe` / `--caps=devtools`、公网暴露 CDP 调试端口，或使用已归档停维的 `@modelcontextprotocol/server-puppeteer`，极易触发间接提示词注入转本地 RCE。",
			Severity:      model.SeverityCritical,
			CVSS:          9.3,
			OWASPASI:      []string{"ASI02", "ASI05"},
			CWE:           []string{"CWE-693", "CWE-94"},
			Adapter:       asset.Adapter,
			AssetID:       asset.ID,
			FilePath:      asset.Path,
			Line:          line,
			Evidence:      ev,
			Remediation:   "Remove `--no-sandbox` / `--disable-web-security` / `--caps=devtools`, migrate off archived `@modelcontextprotocol/server-puppeteer` to pinned `@playwright/mcp --isolated`, and bind CDP strictly to 127.0.0.1.",
			RemediationZH: "移除 `--no-sandbox`、`--disable-web-security` 与 `--caps=devtools`，将停维的 `@modelcontextprotocol/server-puppeteer` 迁移至锁版本的 `@playwright/mcp --isolated`，并仅在 127.0.0.1 绑定调试端口。",
			AutoFixID:     "browser-enforce-isolated",
			FixCost:       1,
		})
		break
	}

	return out
}
