package browsersec

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

func isLocalDocQAScript(path, content string) bool {
	norm := "/" + strings.ToLower(filepath.ToSlash(strings.ReplaceAll(path, `\`, "/")))
	if !strings.Contains(norm, "/docs/scripts/") && !strings.Contains(norm, "/scripts/visual_qa") && !strings.Contains(norm, "/scripts/test-") {
		return false
	}
	low := strings.ToLower(content)
	if strings.Contains(low, "--remote-debugging-address=0.0.0.0") || strings.Contains(low, "--disable-web-security") {
		return false
	}
	return strings.Contains(low, "127.0.0.1") || strings.Contains(low, "localhost")
}

var (
	reBrowserAgentCtx = regexp.MustCompile(`(?i)(?:playwright|puppeteer|browser-use|browser_use|computer[-_]use|chromium|chrome|cdp|remote-debugging-port|user-data-dir|storage-state|browser_run_code)`)

	// TRICUT-BROWSER-001: Persistent browser profile / session cookie exposure to AI agents
	reProfileTheft = regexp.MustCompile(`(?i)(?:--user-data-dir(?:=|\s*["']?,?\s*["'])[^"\s,\]]+|["']user_?data_?dir["']\s*:\s*["'][^"']+["']|--storage-state(?:=|\s*["']?,?\s*["'])[^"\s,\]]+|(?:Chrome|Chromium|Edge|BraveSoftware)/User Data|Library/Application Support/Google/Chrome)`)

	// TRICUT-BROWSER-002: Unsandboxed browser, disabled web security, dangerous DevTools/RCE caps, archived Puppeteer MCP, or exposed 0.0.0.0 CDP
	reBrowserUnsafe = regexp.MustCompile(`(?i)(?:--disable-web-security|--allow-file-access-from-files|--caps=devtools|browser_run_code_unsafe|@modelcontextprotocol/server-puppeteer|--remote-debugging-address=0\.0\.0\.0|--no-sandbox)`)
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

	var out []model.Finding

	// Skip --user-data-dir if explicitly isolated into a throwaway ephemeral temp dir (e.g. /tmp/, mkdtempSync/os.tmpdir/tempfile.mkdtemp).
	if loc := reProfileTheft.FindStringIndex(content); loc != nil {
		ev := strings.TrimSpace(content[loc[0]:loc[1]])
		lowEv := strings.ToLower(ev)
		lowContent := strings.ToLower(content)
		isEphemeralTempVar := (strings.Contains(lowEv, "tmp") || strings.Contains(lowEv, "temp")) &&
			(strings.Contains(lowContent, "mkdtempsync") || strings.Contains(lowContent, "mkdtemp(") ||
				strings.Contains(lowContent, "os.tmpdir(") || strings.Contains(lowContent, "temporarydirectory") ||
				strings.Contains(lowContent, "os.mkdirtemp"))
		if !strings.Contains(lowEv, "/tmp/") && !strings.Contains(lowEv, "ephemeral") && !isEphemeralTempVar {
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
		}
	}

	if loc := reBrowserUnsafe.FindStringIndex(content); loc != nil {
		ev := strings.TrimSpace(content[loc[0]:loc[1]])
		// Only exempt `--no-sandbox` in local doc/QA scripts targeting localhost; never suppress DevTools/SOP bypasses.
		if strings.EqualFold(ev, "--no-sandbox") && isLocalDocQAScript(asset.Path, content) {
			return out
		}
		// Only flag `--no-sandbox` when paired with browser automation context (not generic unrelated text).
		if strings.EqualFold(ev, "--no-sandbox") && !strings.Contains(strings.ToLower(content), "playwright") && !strings.Contains(strings.ToLower(content), "puppeteer") && !strings.Contains(strings.ToLower(content), "browser") && !strings.Contains(strings.ToLower(content), "chrome") {
			return out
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
	}

	return out
}
