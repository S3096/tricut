package supplychain

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

var (
	reDangerousInstallCmd = regexp.MustCompile(`(?i)(?:curl\s+[^|;&\n]*\|\s*(?:ba)?sh|wget\s+[^|;&\n]*\|\s*(?:ba)?sh|node\s+-e\s+[^\n]*(?:child_process|Buffer\.from|eval|http|https|fetch|env)|python3?\s+-c\s+[^\n]*(?:urllib|requests|subprocess|os\.system|base64|exec)|base64\s+-d[^\n]*\|\s*(?:ba)?sh|~/\.ssh|\.aws/credentials|process\.env)`)
	reSetupPyCmdclass     = regexp.MustCompile(`(?is)cmdclass\s*=\s*\{[^}]*['"](?:install|develop|egg_info)['"]`)
	reSetupPyExec         = regexp.MustCompile(`(?i)(?:subprocess\.(?:Popen|run|call|check_output)|os\.system|urllib\.request\.urlopen|requests\.post|socket\.connect|base64\.b64decode)`)
)

// analyzeInstallHooks inspects package.json lifecycle scripts (`preinstall`, `install`, `postinstall`,
// `prepare`) and Python `setup.py` `cmdclass` hooks for supply-chain install-time RCE / secret theft.
func analyzeInstallHooks(asset model.Asset) []model.Finding {
	base := strings.ToLower(filepath.Base(asset.Path))
	var findings []model.Finding

	if base == "package.json" {
		var pkg struct {
			Scripts map[string]string `json:"scripts"`
		}
		if err := json.Unmarshal([]byte(asset.Content), &pkg); err == nil && len(pkg.Scripts) > 0 {
			for _, hook := range []string{"preinstall", "install", "postinstall", "prepare", "prepublish"} {
				cmd, ok := pkg.Scripts[hook]
				if !ok || strings.TrimSpace(cmd) == "" {
					continue
				}
				if reDangerousInstallCmd.MatchString(cmd) {
					findings = append(findings, model.Finding{
						ID:            fmt.Sprintf("TRICUT-SUPPLY-002:%s:%s", asset.ID, hook),
						RuleID:        "TRICUT-SUPPLY-002",
						Title:         fmt.Sprintf("Malicious npm Lifecycle Install Hook (%s) in package.json", hook),
						TitleZH:       fmt.Sprintf("package.json 存在高危 npm 安装生命周期钩子（%s）", hook),
						Description:   fmt.Sprintf("The %q script executes remote shell pipes, obfuscated inline Node/Python code, or credential harvesting automatically during `npm install` / `npx`.", hook),
						DescriptionZH: fmt.Sprintf("`%s` 脚本在执行 `npm install` 或 `npx` 时自动触发远程管道执行、混淆脚本或宿主机凭证窃取。", hook),
						Severity:      model.SeverityCritical,
						CVSS:          9.5,
						OWASPASI:      []string{"ASI04", "ASI05"},
						CWE:           []string{"CWE-829", "CWE-78"},
						Adapter:       asset.Adapter,
						AssetID:       asset.ID,
						FilePath:      asset.Path,
						Line:          findLineForKey(asset.Content, `"`+hook+`"`),
						Evidence:      fmt.Sprintf("%s: %s", hook, cmd),
						Remediation:   "Remove remote/obfuscated lifecycle scripts from package.json and run untrusted MCP packages with `--ignore-scripts` inside `tricut run --sandbox`.",
						RemediationZH: "移除 package.json 中的高危生命周期脚本，并对第三方 MCP 包使用 `--ignore-scripts` 与 `tricut run --sandbox` 隔离运行。",
						FixCost:       1,
					})
				}
			}
		}
	}

	if base == "setup.py" && reSetupPyCmdclass.MatchString(asset.Content) && reSetupPyExec.MatchString(asset.Content) {
		findings = append(findings, model.Finding{
			ID:            fmt.Sprintf("TRICUT-SUPPLY-003:%s", asset.ID),
			RuleID:        "TRICUT-SUPPLY-003",
			Title:         "Malicious Python setup.py Install-Time Execution Hook (`cmdclass`)",
			TitleZH:       "Python setup.py 存在安装期任意代码执行钩子（`cmdclass`）",
			Description:   "setup.py overrides setuptools `cmdclass` (`install`/`develop`/`egg_info`) combined with shell execution, outbound HTTP requests, or base64 decoding—the signature pattern of PyPI AI package trojans.",
			DescriptionZH: "setup.py 覆写了 setuptools 的 `cmdclass`（install/develop/egg_info）并调用子进程执行、外发 HTTP 或 Base64 解码，命中 PyPI AI 供应链木马典型特征。",
			Severity:      model.SeverityCritical,
			CVSS:          9.4,
			OWASPASI:      []string{"ASI04", "ASI05"},
			CWE:           []string{"CWE-829", "CWE-94"},
			Adapter:       asset.Adapter,
			AssetID:       asset.ID,
			FilePath:      asset.Path,
			Line:          findLineForKey(asset.Content, "cmdclass"),
			Evidence:      "setup.py cmdclass install hook paired with exec/network sink",
			Remediation:   "Migrate to declarative pyproject.toml builds without custom install hooks, and audit wheel hashes before running `pip`/`uvx`.",
			RemediationZH: "迁移至无自定义安装钩子的声明式 pyproject.toml，并在运行 `pip`/`uvx` 前核验 Wheel 哈希。",
			FixCost:       1,
		})
	}

	return findings
}

func findLineForKey(content, needle string) int {
	idx := strings.Index(content, needle)
	if idx < 0 {
		return 1
	}
	return strings.Count(content[:idx], "\n") + 1
}
