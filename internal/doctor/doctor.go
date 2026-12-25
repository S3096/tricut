package doctor

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/model"
	"github.com/S3096/tricut/internal/netutil"
	"github.com/S3096/tricut/internal/scanner"
)

// CheckItem describes one concrete workstation or repository security readiness check.
type CheckItem struct {
	ID       string `json:"id"`
	Status   string `json:"status"` // "pass" | "warn" | "fail"
	Label    string `json:"label"`
	LabelZH  string `json:"label_zh"`
	Detail   string `json:"detail"`
	DetailZH string `json:"detail_zh"`
}

// Report aggregates Tricut's 1-second workstation & repository protection posture diagnosis.
type Report struct {
	Target            string      `json:"target"`
	Score             int         `json:"score"`
	Grade             string      `json:"grade"`
	Ecosystems        []string    `json:"ecosystems"`
	TotalMCPServers   int         `json:"total_mcp_servers"`
	WrappedMCPServers int         `json:"wrapped_mcp_servers"`
	TrifectaPaths     int         `json:"trifecta_paths"`
	Checks            []CheckItem `json:"checks"`
	NextActions       []string    `json:"next_actions"`
	NextActionsZH     []string    `json:"next_actions_zh"`
}

// Diagnose runs a fast workstation/repository protection readiness check (like `brew doctor`).
func Diagnose(repoDir string, hostMode bool) (Report, error) {
	opts := scanner.Options{HostMode: hostMode}
	target := "host"
	if repoDir != "" {
		abs, err := filepath.Abs(repoDir)
		if err == nil {
			repoDir = abs
		}
		opts.RepoDirs = []string{repoDir}
		target = repoDir
	}
	res, err := scanner.Run(opts)
	if err != nil {
		return Report{}, err
	}

	ecoSet := map[string]bool{}
	totalMCP := 0
	wrappedMCP := 0
	for _, a := range res.Assets {
		if a.Adapter != "" && a.Adapter != "host" {
			ecoSet[a.Adapter] = true
		}
		if a.Kind == model.AssetMCPServer {
			totalMCP++
			if strings.Contains(a.Content, `"proxy"`) && strings.Contains(a.Content, "tricut") {
				wrappedMCP++
			}
		}
	}
	ecos := make([]string, 0, len(ecoSet))
	for k := range ecoSet {
		ecos = append(ecos, k)
	}
	sort.Strings(ecos)

	var checks []CheckItem
	var nextEN, nextZH []string

	// 1. Overall Posture Score & Trifecta Chains
	postureStatus := "pass"
	if res.Score < 65 || len(res.TrifectaPaths) > 0 {
		postureStatus = "fail"
		nextEN = append(nextEN, fmt.Sprintf("Run `tricut ui --repo %s` or `tricut fix --repo %s --apply` to sever %d Lethal Trifecta chain(s)", repoDir, repoDir, len(res.TrifectaPaths)))
		nextZH = append(nextZH, fmt.Sprintf("运行 `tricut ui --repo %s --lang zh` 或 `tricut fix --repo %s --apply` 斩断 %d 条致命三角攻击链", repoDir, repoDir, len(res.TrifectaPaths)))
	} else if res.Score < 90 {
		postureStatus = "warn"
	}
	checks = append(checks, CheckItem{
		ID:       "posture",
		Status:   postureStatus,
		Label:    "Security Posture & Trifecta Isolation",
		LabelZH:  "综合安全评分与致命三角隔离度",
		Detail:   fmt.Sprintf("Score %d/100 (Grade %s) · %d findings · %d Trifecta chain(s)", res.Score, res.Grade, len(res.Findings), len(res.TrifectaPaths)),
		DetailZH: fmt.Sprintf("评分 %d/100（%s 级）· %d 项风险 · %d 条致命三角链", res.Score, res.Grade, len(res.Findings), len(res.TrifectaPaths)),
	})

	// 2. MCP Proxy Wrapping Coverage
	wrapStatus := "pass"
	wrapDet := "No unprotected stdio MCP servers detected"
	wrapDetZH := "未发现裸奔的 stdio MCP 服务"
	if totalMCP > 0 {
		wrapDet = fmt.Sprintf("%d/%d MCP server(s) wrapped behind `tricut proxy`", wrappedMCP, totalMCP)
		wrapDetZH = fmt.Sprintf("%d/%d 个 MCP 服务已由 `tricut proxy` 防火墙接管", wrappedMCP, totalMCP)
		if wrappedMCP < totalMCP {
			wrapStatus = "warn"
			nextEN = append(nextEN, fmt.Sprintf("Wrap MCP servers behind HITL firewall: `tricut wrap --repo %s --policy approve --apply`", repoDir))
			nextZH = append(nextZH, fmt.Sprintf("一键将 MCP 服务接入 HITL 审批防火墙：`tricut wrap --repo %s --policy approve --apply`", repoDir))
		}
	}
	checks = append(checks, CheckItem{
		ID:       "mcp-wrap",
		Status:   wrapStatus,
		Label:    "MCP Runtime Firewall Wrapping",
		LabelZH:  "MCP 运行时防火墙接管覆盖率",
		Detail:   wrapDet,
		DetailZH: wrapDetZH,
	})

	// 3. Policy & Cryptographic Lockfile Presence
	if repoDir != "" {
		hasPolicy := fileExists(filepath.Join(repoDir, ".tricut.yaml"))
		hasLock := fileExists(filepath.Join(repoDir, "tricut.lock.json"))
		homeDir, _ := os.UserHomeDir()
		hasHook := fileContains(filepath.Join(repoDir, ".claude", "settings.json"), "hook eval") ||
			(homeDir != "" && fileContains(filepath.Join(homeDir, ".claude", "settings.json"), "hook eval"))

		lockSt := "pass"
		if !hasPolicy || !hasLock {
			lockSt = "warn"
			nextEN = append(nextEN, fmt.Sprintf("Initialize policy & anti-rug-pull lockfile: `tricut init --repo %s`", repoDir))
			nextZH = append(nextZH, fmt.Sprintf("初始化策略与防拉地毯指纹锁：`tricut init --repo %s`", repoDir))
		}
		checks = append(checks, CheckItem{
			ID:       "policy-lock",
			Status:   lockSt,
			Label:    "Policy (.tricut.yaml) & Rug-Pull Lockfile",
			LabelZH:  "策略配置 (.tricut.yaml) 与防拉地毯指纹锁",
			Detail:   fmt.Sprintf(".tricut.yaml=%v · tricut.lock.json=%v", hasPolicy, hasLock),
			DetailZH: fmt.Sprintf(".tricut.yaml=%v · tricut.lock.json=%v", hasPolicy, hasLock),
		})

		hookSt := "pass"
		if !hasHook {
			hookSt = "warn"
			nextEN = append(nextEN, "Install native user-level PreToolUse guardrail hook: `tricut hook install --apply`")
			nextZH = append(nextZH, "安装用户级原生 PreToolUse 生命周期护栏：`tricut hook install --apply`")
		}
		checks = append(checks, CheckItem{
			ID:       "pretooluse-hook",
			Status:   hookSt,
			Label:    "Native PreToolUse Lifecycle Guardrail",
			LabelZH:  "原生 PreToolUse 生命周期实时护栏",
			Detail:   fmt.Sprintf("installed=%v", hasHook),
			DetailZH: fmt.Sprintf("已安装=%v", hasHook),
		})
	}

	// 4. Config Parse Integrity & Wild-Environment Hygiene
	warnSt := "pass"
	warnDet := "All discovered JSON/JSONC configs parsed cleanly (0 traversal warnings)"
	warnDetZH := "所有已发现的 JSON/JSONC 配置均解析正常（0 条异常警告）"
	if len(res.Warnings) > 0 {
		warnSt = "warn"
		warnDet = fmt.Sprintf("%d config/traversal warning(s) (first: %s)", len(res.Warnings), res.Warnings[0].Code)
		warnDetZH = fmt.Sprintf("发现 %d 条配置/遍历警告（首条：%s）", len(res.Warnings), res.Warnings[0].Code)
		nextEN = append(nextEN, "Fix malformed JSON/JSONC configs reported in `tricut scan` warnings to guarantee full coverage")
		nextZH = append(nextZH, "修复 `tricut scan` 警告中提示的损坏 JSON/JSONC 配置文件，避免漏检")
	}
	checks = append(checks, CheckItem{
		ID:       "config-hygiene",
		Status:   warnSt,
		Label:    "Config Parse Integrity & Traversal Hygiene",
		LabelZH:  "配置文件解析完整性与目录遍历体检",
		Detail:   warnDet,
		DetailZH: warnDetZH,
	})

	// 5. CLI Global PATH Readiness
	pathSt := "pass"
	pathDet := "tricut binary found in $PATH"
	pathDetZH := "tricut 命令已在全局 $PATH 中就绪"
	if resolved, lerr := exec.LookPath("tricut"); lerr == nil {
		pathDet = fmt.Sprintf("resolved -> %s", resolved)
		pathDetZH = fmt.Sprintf("已全局安装 -> %s", resolved)
	} else {
		pathSt = "warn"
		pathDet = "tricut not in $PATH (run `make install` or add ~/.local/bin to PATH)"
		pathDetZH = "tricut 尚未加入 $PATH（建议运行 `make install`）"
		nextEN = append(nextEN, "Install globally to $PATH: `make install`")
		nextZH = append(nextZH, "将 tricut 安装至全局命令目录：`make install`")
	}
	checks = append(checks, CheckItem{
		ID:       "binary-path",
		Status:   pathSt,
		Label:    "CLI Global $PATH Availability",
		LabelZH:  "命令行全局 $PATH 可用性",
		Detail:   pathDet,
		DetailZH: pathDetZH,
	})

	// 6. Corporate Proxy & Custom Root CA Readiness
	caPath := netutil.CustomCABundlePath()
	proxySummary := netutil.ProxyEnvSummary()
	netSt := "pass"
	netDet := fmt.Sprintf("proxy=%s · custom_ca=system-default", proxySummary)
	netDetZH := fmt.Sprintf("代理=%s · 根证书=系统默认", proxySummary)
	if caPath != "" {
		if nCerts, cerr := netutil.ValidateCABundle(caPath); cerr != nil {
			netSt = "warn"
			netDet = fmt.Sprintf("invalid TRICUT_CA_BUNDLE/SSL_CERT_FILE (%v)", cerr)
			netDetZH = fmt.Sprintf("自定义根证书无效（%v）", cerr)
		} else {
			netDet = fmt.Sprintf("proxy=%s · custom_ca=%d cert(s) loaded", proxySummary, nCerts)
			netDetZH = fmt.Sprintf("代理=%s · 已加载 %d 个自定义企业根证书", proxySummary, nCerts)
		}
	}
	checks = append(checks, CheckItem{
		ID:       "corp-net-ca",
		Status:   netSt,
		Label:    "Corporate Proxy & Custom Root CA",
		LabelZH:  "企业代理与自定义根证书就绪度",
		Detail:   netDet,
		DetailZH: netDetZH,
	})

	return Report{
		Target:            target,
		Score:             res.Score,
		Grade:             res.Grade,
		Ecosystems:        ecos,
		TotalMCPServers:   totalMCP,
		WrappedMCPServers: wrappedMCP,
		TrifectaPaths:     len(res.TrifectaPaths),
		Checks:            checks,
		NextActions:       nextEN,
		NextActionsZH:     nextZH,
	}, nil
}

// RenderTerminal formats the doctor diagnosis into a scannable bilingual summary.
func RenderTerminal(w io.Writer, rep Report, lang i18n.Lang) {
	fmt.Fprintf(w, "\n%s\n", i18n.Pick(lang,
		"TRICUT DOCTOR — AI Agent & MCP Workstation Protection Diagnosis",
		"TRICUT DOCTOR — AI 智能体与 MCP 防护就绪度一键体检"))
	fmt.Fprintln(w, strings.Repeat("─", 80))
	ecosStr := strings.Join(rep.Ecosystems, ", ")
	if ecosStr == "" {
		ecosStr = i18n.Pick(lang, "none detected", "暂未发现")
	}
	fmt.Fprintf(w, "  %s: %s\n", i18n.Pick(lang, "Detected Ecosystems", "已识别生态"), ecosStr)
	for _, c := range rep.Checks {
		badge := "[OK]  "
		if c.Status == "warn" {
			badge = "[WARN]"
		} else if c.Status == "fail" {
			badge = "[FAIL]"
		}
		fmt.Fprintf(w, "  %s %-38s %s\n", badge, i18n.Pick(lang, c.Label, c.LabelZH), i18n.Pick(lang, c.Detail, c.DetailZH))
	}
	acts := rep.NextActions
	if lang == i18n.LangZH {
		acts = rep.NextActionsZH
	}
	if len(acts) > 0 {
		fmt.Fprintln(w, strings.Repeat("─", 80))
		fmt.Fprintf(w, "  %s:\n", i18n.Pick(lang, "Recommended Next Steps", "建议立即执行的加固动作"))
		for i, a := range acts {
			fmt.Fprintf(w, "    %d. %s\n", i+1, a)
		}
	}
	fmt.Fprintln(w)
}

func fileExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

func fileContains(p, needle string) bool {
	b, err := os.ReadFile(p)
	return err == nil && strings.Contains(string(b), needle)
}
