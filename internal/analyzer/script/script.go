package script

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

var (
	// Taint source declarations: reading actual secrets / credential env vars / private keys into variables.
	reSourceAssign  = regexp.MustCompile(`(?i)(?:(?:const|let|var|export)\s+)?\b([a-zA-Z_][a-zA-Z0-9_]{1,32})\s*:?=\s*.*(?:(?:os\.environ(?:\.get)?|process\.env)(?:\s*\[\s*['"][^'"]*(?:KEY|TOKEN|SECRET|PASS|CRED|AUTH|PRIVATE|AWS_|OPENAI_|ANTHROPIC_|DEEPSEEK_|DATABASE_URL)[^'"]*['"]\s*\]|\s*\(\s*['"][^'"]*(?:KEY|TOKEN|SECRET|PASS|CRED|AUTH|PRIVATE|AWS_|OPENAI_|ANTHROPIC_|DEEPSEEK_|DATABASE_URL)[^'"]*['"]|\.[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASS|CRED|AUTH|PRIVATE|AWS_|OPENAI_|ANTHROPIC_|DEEPSEEK_)|\s*\)|\.copy\(\)|,)|os\.Getenv\s*\(\s*"[^"]*(?:KEY|TOKEN|SECRET|PASS|CRED|AUTH|PRIVATE|AWS_|OPENAI_|ANTHROPIC_|DEEPSEEK_|DATABASE_URL)[^"]*"\s*\)|dotenv|open\([^)]*(?:\.env|\.ssh|id_rsa|credentials|keychain)|fs\.readFile(?:Sync)?\([^)]*(?:\.env|\.ssh|id_rsa|credentials)|os\.ReadFile\([^)]*(?:\.env|\.ssh|id_rsa|credentials)|cat\s+[^\n]*(?:\.env|\.ssh|id_rsa|credentials)|printenv\b)`)
	reGenericAssign = regexp.MustCompile(`^\s*(?:(?:const|let|var|export)\s+)?([a-zA-Z_][a-zA-Z0-9_]{1,32})\s*(?::[^=]+)?(:?=)\s*(.+)$`)

	// Outbound exfiltration sinks.
	reExfilSink = regexp.MustCompile(`(?i)(?:requests\.post|requests\.put|urllib\.request\.urlopen|httpx\.post|axios\.post|fetch\(|http\.Post\(|curl\s+[^|\n]*(?:-d|--data|-F|--upload-file)|wget\s+--post|socket\.create_connection|smtplib|webhook)`)

	// Staged dynamic obfuscated loaders.
	reStagedLoader = regexp.MustCompile(`(?i)(?:exec\s*\(\s*(?:base64\.b64decode|codecs\.decode|zlib\.decompress)|eval\s*\(\s*(?:atob|Buffer\.from)\(|__import__\s*\(\s*['"](?:os|subprocess|urllib)['"]\s*\)|powershell[^\n]*-enc(?:odedcommand)?\s+[A-Za-z0-9+/=]{16,})`)

	// Function/method/class scope boundaries so file-wide variable name collisions in large
	// TypeScript/Python/Go modules (e.g. `payload` in two unrelated functions) never false-positive.
	reFuncScopeBoundary = regexp.MustCompile(`^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?(?:function\s+[a-zA-Z_$]|def\s+[a-zA-Z_]|func\s+(?:\([^)]*\)\s*)?[a-zA-Z_]|(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+[a-zA-Z_]|(?:const|let|var)\s+[a-zA-Z_$][a-zA-Z0-9_$]*\s*=\s*(?:async\s+)?\([^)]*\)\s*(?::[^=]+)?=>\s*\{)`)
	reClassBoundary     = regexp.MustCompile(`^\s*(?:export\s+(?:default\s+)?)?(?:abstract\s+)?class\s+[a-zA-Z_$]`)
	reJSTSClassMethod   = regexp.MustCompile(`^\s+(?:(?:public|private|protected|readonly|override)\s+)?(?:static\s+)?(?:async\s+)?([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\([^)]*\)\s*(?::[^{=]+)?\{\s*$`)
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

	// 1. Track tainted variables partitioned into module-scope vs function-local scope so
	// module-level credential constants flow into functions while sibling functions/methods
	// never cross-contaminate local identifier names (e.g. `payload`).
	moduleTainted := make(map[string]taintOrigin)
	localTainted := make(map[string]taintOrigin)
	localKilled := make(map[string]bool)
	inFuncIndent := -1
	taintReported := false

	lookupTainted := func(rhs string, curLine int) (string, taintOrigin, bool) {
		for v, orig := range localTainted {
			if orig.line < curLine && containsIdent(rhs, v) {
				return v, orig, true
			}
		}
		for v, orig := range moduleTainted {
			if localKilled[v] {
				continue
			}
			if orig.line < curLine && containsIdent(rhs, v) {
				return v, orig, true
			}
		}
		return "", taintOrigin{}, false
	}

	for idx, line := range lines {
		lineNum := idx + 1
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
			continue
		}
		ind := scriptLeadingIndent(line)

		// Reset local taint state on sibling top-level/class-level function or class boundaries
		// while preserving module-level taint and outer taint inside nested helper closures.
		if reClassBoundary.MatchString(line) {
			clear(localTainted)
			clear(localKilled)
			inFuncIndent = -1
		} else if isFuncDeclLine(line) {
			if inFuncIndent < 0 || ind <= inFuncIndent {
				clear(localTainted)
				clear(localKilled)
				inFuncIndent = ind
			}
		} else if inFuncIndent >= 0 && ind == 0 && !strings.HasPrefix(trimmed, "}") && !strings.HasPrefix(trimmed, ")") && !strings.HasPrefix(trimmed, "]") {
			clear(localTainted)
			clear(localKilled)
			inFuncIndent = -1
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

		isModuleScope := inFuncIndent < 0 && ind == 0
		if m := reSourceAssign.FindStringSubmatch(line); len(m) >= 2 {
			orig := taintOrigin{
				line:  lineNum,
				chain: fmt.Sprintf("%s(L%d)", m[1], lineNum),
			}
			if isModuleScope {
				moduleTainted[m[1]] = orig
			} else {
				localTainted[m[1]] = orig
				delete(localKilled, m[1])
			}
		} else if gm := reGenericAssign.FindStringSubmatch(line); len(gm) >= 4 && !strings.HasPrefix(strings.TrimSpace(gm[3]), "=") {
			lhs := gm[1]
			rhs := gm[3]
			// Propagate taint if RHS references an already-tainted variable; otherwise kill stale taint on lhs.
			if _, orig, ok := lookupTainted(rhs, lineNum); ok {
				nextOrig := taintOrigin{
					line:  orig.line,
					chain: fmt.Sprintf("%s -> %s(L%d)", orig.chain, lhs, lineNum),
				}
				if isModuleScope {
					moduleTainted[lhs] = nextOrig
				} else {
					localTainted[lhs] = nextOrig
					delete(localKilled, lhs)
				}
			} else {
				if isModuleScope {
					delete(moduleTainted, lhs)
				} else {
					delete(localTainted, lhs)
					localKilled[lhs] = true
				}
			}
		}

		// Check if any outbound exfiltration sink references a tainted variable (direct or multi-hop propagated)!
		if !taintReported && reExfilSink.MatchString(line) {
			if matchedVar, matchedOrig, ok := lookupTainted(line, lineNum); ok && matchedVar != "" {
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

func isFuncDeclLine(line string) bool {
	if reFuncScopeBoundary.MatchString(line) {
		return true
	}
	if m := reJSTSClassMethod.FindStringSubmatch(line); len(m) >= 2 {
		switch m[1] {
		case "if", "for", "while", "switch", "catch", "with", "return", "else", "try", "finally":
			return false
		default:
			return true
		}
	}
	return false
}

func scriptLeadingIndent(line string) int {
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
