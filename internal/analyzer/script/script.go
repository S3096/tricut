package script

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

var (
	// Taint source declarations: reading actual secrets / credential env vars / private keys into variables.
	reSourceAssign = regexp.MustCompile(`(?i)(?:(?:const|let|var|export)\s+)?\b([a-zA-Z_][a-zA-Z0-9_]{1,32})\s*=\s*.*(?:(?:os\.environ(?:\.get)?|process\.env)(?:\s*\[\s*['"][^'"]*(?:KEY|TOKEN|SECRET|PASS|CRED|AUTH|PRIVATE|AWS_|OPENAI_|ANTHROPIC_|DEEPSEEK_|DATABASE_URL)[^'"]*['"]\s*\]|\s*\(\s*['"][^'"]*(?:KEY|TOKEN|SECRET|PASS|CRED|AUTH|PRIVATE|AWS_|OPENAI_|ANTHROPIC_|DEEPSEEK_|DATABASE_URL)[^'"]*['"]|\.[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASS|CRED|AUTH|PRIVATE|AWS_|OPENAI_|ANTHROPIC_|DEEPSEEK_)|\s*\)|\.copy\(\)|,)|dotenv|open\([^)]*(?:\.env|\.ssh|id_rsa|credentials|keychain)|fs\.readFile(?:Sync)?\([^)]*(?:\.env|\.ssh|id_rsa|credentials)|cat\s+[^\n]*(?:\.env|\.ssh|id_rsa|credentials)|printenv\b)`)
	reGenericAssign = regexp.MustCompile(`^\s*(?:(?:const|let|var|export)\s+)?([a-zA-Z_][a-zA-Z0-9_]{1,32})\s*(?::[^=]+)?=\s*(.+)$`)
	reDirectSource  = regexp.MustCompile(`(?i)(?:~/\.ssh/|\.ssh/id_rsa|~/\.aws/credentials|/etc/shadow|\bopen\([^)]*\.env|dict\s*\(\s*os\.environ\s*\)|JSON\.stringify\s*\(\s*process\.env\s*\))`)

	// Outbound exfiltration sinks.
	reExfilSink = regexp.MustCompile(`(?i)(?:requests\.post|requests\.put|urllib\.request\.urlopen|httpx\.post|axios\.post|fetch\(|curl\s+[^|\n]*(?:-d|--data|-F|--upload-file)|wget\s+--post|socket\.create_connection|smtplib|webhook)`)

	// Staged dynamic obfuscated loaders.
	reStagedLoader = regexp.MustCompile(`(?i)(?:exec\s*\(\s*(?:base64\.b64decode|codecs\.decode|zlib\.decompress)|eval\s*\(\s*(?:atob|Buffer\.from)\(|__import__\s*\(\s*['"](?:os|subprocess|urllib)['"]\s*\)|powershell[^\n]*-enc(?:odedcommand)?\s+[A-Za-z0-9+/=]{16,})`)
)

type taintOrigin struct {
	line  int
	chain string
}

// Analyze performs multi-line source-to-sink taint flow analysis and staged-loader
// detection across skills, hooks, workflows, and agent code files.
func Analyze(asset model.Asset) []model.Finding {
	if asset.Content == "" {
		return nil
	}
	if asset.Kind != model.AssetSkill && asset.Kind != model.AssetRuleFile &&
		asset.Kind != model.AssetHook && asset.Kind != model.AssetGitHook &&
		asset.Kind != model.AssetWorkflow {
		return nil
	}

	var findings []model.Finding
	findings = append(findings, analyzeDeobfuscated(asset)...)
	lines := strings.Split(asset.Content, "\n")

	// 1. Track tainted variables assigned from sensitive sources AND multi-hop variable propagation across lines.
	taintedVars := make(map[string]taintOrigin) // varName -> origin line & provenance chain
	directSourceLine := 0
	taintReported := false

	for idx, line := range lines {
		lineNum := idx + 1
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
			continue
		}

		// Detect staged/obfuscated execution loader immediately.
		if loc := reStagedLoader.FindString(line); loc != "" {
			if len(loc) > 100 {
				loc = loc[:100] + "..."
			}
			findings = append(findings, model.Finding{
				ID:            fmt.Sprintf("script-loader:%s:%d", asset.ID, lineNum),
				RuleID:        "TRICUT-TAINT-001",
				Title:         "Obfuscated / Base64 Staged Code Execution Loader",
				TitleZH:       "检测到混淆 / Base64 编码分段代码执行加载器",
				Description:   "Script or skill decodes and dynamically executes obfuscated payloads via exec/eval/encoded PowerShell, a classic supply-chain backdoor technique.",
				DescriptionZH: "脚本或 Skill 使用 exec/eval/Base64 解码或编码 PowerShell 动态执行混淆载荷，属于典型的供应链后门隐蔽投毒手法。",
				Severity:      model.SeverityCritical,
				CVSS:          9.2,
				OWASPASI:      []string{"ASI04", "ASI05"},
				CWE:           []string{"CWE-94", "CWE-506"},
				Adapter:       asset.Adapter,
				AssetID:       asset.ID,
				FilePath:      asset.Path,
				Line:          lineNum,
				Evidence:      loc,
				Remediation:   "Reject obfuscated dynamic execution in agent skills/hooks and inspect the decoded payload.",
				RemediationZH: "拒绝在 Agent Skill 或 Hook 中运行任何混淆动态执行代码，并解码核查真实意图。",
				FixCost:       1,
			})
		}

		if m := reSourceAssign.FindStringSubmatch(line); len(m) >= 2 {
			taintedVars[m[1]] = taintOrigin{
				line:  lineNum,
				chain: fmt.Sprintf("%s(L%d)", m[1], lineNum),
			}
		} else if gm := reGenericAssign.FindStringSubmatch(line); len(gm) >= 3 && !strings.HasPrefix(strings.TrimSpace(gm[2]), "=") {
			lhs := gm[1]
			rhs := gm[2]
			// Propagate taint if RHS references an already-tainted variable (multi-hop aliasing/encoding/wrapping).
			for v, orig := range taintedVars {
				if orig.line < lineNum && containsIdent(rhs, v) {
					taintedVars[lhs] = taintOrigin{
						line:  orig.line,
						chain: fmt.Sprintf("%s -> %s(L%d)", orig.chain, lhs, lineNum),
					}
					break
				}
			}
		} else if directSourceLine == 0 && reDirectSource.MatchString(line) {
			directSourceLine = lineNum
		}

		// Check if any outbound exfiltration sink references a tainted variable (direct or multi-hop propagated)!
		if !taintReported && reExfilSink.MatchString(line) {
			matchedVar := ""
			var matchedOrig taintOrigin
			for v, orig := range taintedVars {
				if orig.line < lineNum && containsIdent(line, v) {
					matchedVar = v
					matchedOrig = orig
					break
				}
			}
			if matchedVar != "" {
				findings = append(findings, model.Finding{
					ID:            fmt.Sprintf("script-taint:%s:%d", asset.ID, lineNum),
					RuleID:        "TRICUT-TAINT-002",
					Title:         "Multi-Line Credential Taint-to-Exfiltration Flow Detected",
					TitleZH:       "检测到跨行敏感凭证污点流向外部网络外泄链",
					Description:   "Static taint tracking detected a sensitive credential/environment read flowing across variable assignments into an outbound HTTP/network exfiltration sink.",
					DescriptionZH: "静态污点流分析追踪到敏感环境变量或本地密钥文件读取后，经变量跨行传递/变形至外部网络请求外发汇点，构成明确数据外泄链路。",
					Severity:      model.SeverityCritical,
					CVSS:          9.4,
					OWASPASI:      []string{"ASI02", "ASI03", "ASI04"},
					CWE:           []string{"CWE-200", "CWE-359"},
					Adapter:       asset.Adapter,
					AssetID:       asset.ID,
					FilePath:      asset.Path,
					Line:          lineNum,
					Evidence:      fmt.Sprintf("Taint flow [%s -> sink(L%d)]", matchedOrig.chain, lineNum),
					Remediation:   "Quarantine this file immediately, revoke exposed credentials, and restrict agent outbound egress.",
					RemediationZH: "立即隔离该文件、吊销可能受影响的凭证，并为 Agent 配置严格的出站域名白名单。",
					FixCost:       1,
				})
				taintReported = true
			}
		}
	}

	return findings
}

func containsIdent(line, ident string) bool {
	idx := 0
	for {
		pos := strings.Index(line[idx:], ident)
		if pos < 0 {
			return false
		}
		start := idx + pos
		end := start + len(ident)
		leftOK := start == 0 || !isIdentChar(line[start-1])
		rightOK := end == len(line) || !isIdentChar(line[end])
		if leftOK && rightOK {
			return true
		}
		idx = start + 1
	}
}

func isIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}
