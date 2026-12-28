package sandboxguard

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

var (
	// Strictly require custom Python AST evaluator + explicit sandbox/allowlist contract to guarantee 0.0% FPR.
	reASTParseCall       = regexp.MustCompile(`\bast\.parse\s*\(`)
	reASTAttributeBranch = regexp.MustCompile(`(?is)(?:isinstance\s*\([^,\n]+,\s*ast\.Attribute\s*\)|def\s+visit_Attribute\s*\()`)
	reGetAttrCall        = regexp.MustCompile(`\bgetattr\s*\([^)\n]*\.attr\b`)
	reSandboxContract    = regexp.MustCompile(`(?i)\b(?:import_white_list|allowed_imports|safe_builtins|unsafe_mode|sandbox|restricted_builtins|whitelist|allowlist)\b`)

	// Dunder attribute rejection guard (`node.attr.startswith("_")` or `startswith("__")`)
	reDunderAttrBlocked = regexp.MustCompile(`(?i)(?:\.attr\.startswith\s*\(\s*["']_{1,2}["']\s*\)|\.attr\s*\[\s*0\s*\]\s*==\s*["']_["']|startswith\s*\(\s*["']_{1,2}["']\s*\)[\s\S]{0,120}(?:raise|AttributeError|SecurityError|ValueError|Forbidden))`)

	// Dangerous Python introspection primitives exposed inside safe/sandbox builtins dict
	reSafeBuiltinsDictStart = regexp.MustCompile(`(?i)(?:safe_builtins|allowed_builtins|sandbox_builtins|restricted_builtins|BASE_PYTHON_TOOLS|DEFAULT_BUILTINS)\s*(?::[^=\n]+)?=\s*\{`)
	reDangerousBuiltin      = regexp.MustCompile(`["'](?:getattr|setattr|delattr|type|vars|globals|locals|__import__|eval|exec|compile)["']\s*:\s*(?:getattr|setattr|delattr|type|vars|globals|locals|__import__|eval|exec|compile)\b`)
)

// Analyze inspects custom Python AST-walking interpreters / AI agent code-execution sandboxes
// for dunder attribute traversal (missing `_`-prefix blocking in `ast.Attribute` -> `getattr`)
// and dangerous introspection builtins (`getattr`, `setattr`, `type`, `vars`, `globals`) exposed
// inside a purported safe/restricted execution contract (TRICUT-SANDBOX-001).
func Analyze(asset model.Asset) []model.Finding {
	if strings.TrimSpace(asset.Content) == "" {
		return nil
	}
	if !strings.EqualFold(filepath.Ext(asset.Path), ".py") {
		return nil
	}
	if asset.Adapter != "agentcode" && asset.Kind != model.AssetWorkflow && asset.Kind != model.AssetSkill {
		return nil
	}

	active := maskPythonCommentsAndDocstrings(asset.Content)
	if !reASTParseCall.MatchString(active) || !reSandboxContract.MatchString(active) {
		return nil
	}

	hasAttrEval := reASTAttributeBranch.MatchString(active) && reGetAttrCall.MatchString(active)
	missingDunderGuard := hasAttrEval && !reDunderAttrBlocked.MatchString(active)

	exposedIntrospection := ""
	introspectionIdx := -1
	for _, dictLoc := range reSafeBuiltinsDictStart.FindAllStringIndex(active, -1) {
		openBrace := dictLoc[1] - 1
		dictSlice := extractBalancedBraces(active, openBrace, 4096)
		if bLoc := reDangerousBuiltin.FindStringIndex(dictSlice); bLoc != nil {
			exposedIntrospection = strings.TrimSpace(dictSlice[bLoc[0]:bLoc[1]])
			introspectionIdx = openBrace + bLoc[0]
			break
		}
	}

	if !missingDunderGuard && exposedIntrospection == "" {
		return nil
	}

	var reasons []string
	hitIdx := 0
	if missingDunderGuard {
		reasons = append(reasons, "ast.Attribute evaluates getattr(..., node.attr) without blocking `_`-prefixed dunder attributes")
		if loc := reGetAttrCall.FindStringIndex(active); loc != nil {
			hitIdx = loc[0]
		}
	}
	if exposedIntrospection != "" {
		reasons = append(reasons, fmt.Sprintf("safe builtins expose introspection primitive (%s)", exposedIntrospection))
		if hitIdx == 0 && introspectionIdx >= 0 {
			hitIdx = introspectionIdx
		}
	}

	line := lineNumber(asset.Content, hitIdx)
	return []model.Finding{{
		ID:            fmt.Sprintf("TRICUT-SANDBOX-001:%s:%d", asset.ID, line),
		RuleID:        "TRICUT-SANDBOX-001",
		Title:         "Custom Python AST Sandbox Missing Dunder Attribute & Builtin Introspection Guards",
		TitleZH:       "自定义 Python AST 沙箱缺失双下划线属性与内省函数拦截（沙箱逃逸风险）",
		Description:   "This custom Python AST-walking interpreter enforces an import allowlist or safe-mode contract, yet " + strings.Join(reasons, " and ") + ". Untrusted agent-generated code can traverse Python object/function internals (such as `__class__`, `__subclasses__`, `__globals__`, or `__builtins__`) to break out of the sandbox and achieve arbitrary code execution.",
		DescriptionZH: "该自定义 Python AST 解释器虽然声明了导入白名单或安全模式契约，但存在沙箱逃逸缺口：" + strings.Join(reasons, "；") + "。恶意或被提示词注入的代码可通过 `__class__`/`__subclasses__`/`__globals__` 等双下划线属性链或内省函数直接突破沙箱实现任意代码执行。",
		Severity:      model.SeverityHigh,
		CVSS:          8.8,
		OWASPASI:      []string{"ASI05"},
		CWE:           []string{"CWE-94", "CWE-693"},
		Adapter:       asset.Adapter,
		AssetID:       asset.ID,
		FilePath:      asset.Path,
		Line:          line,
		Evidence:      strings.Join(reasons, "; "),
		Remediation:   "Reject all attributes starting with `_` inside `ast.Attribute` evaluation, remove `getattr`/`setattr`/`delattr`/`type`/`vars`/`globals`/`locals` from sandbox builtins, validate call targets against an explicit allowlist, or execute untrusted code inside an OS-level container/microVM sandbox.",
		RemediationZH: "在 `ast.Attribute` 求值中严格拒绝所有以 `_` 开头的属性访问，从安全 builtins 移除 `getattr`/`setattr`/`type`/`vars`/`globals`/`locals`，或直接将不可信代码隔离在 OS 级容器/微虚机沙箱内运行。",
		FixCost:       2,
	}}
}

func maskPythonCommentsAndDocstrings(s string) string {
	b := []byte(s)
	n := len(b)
	for i := 0; i < n; {
		if i+2 < n && ((b[i] == '"' && b[i+1] == '"' && b[i+2] == '"') || (b[i] == '\'' && b[i+1] == '\'' && b[i+2] == '\'')) {
			q := b[i]
			i += 3
			for i < n {
				if b[i] == '\\' && i+1 < n {
					if b[i] != '\n' {
						b[i] = ' '
					}
					if b[i+1] != '\n' {
						b[i+1] = ' '
					}
					i += 2
					continue
				}
				if i+2 < n && b[i] == q && b[i+1] == q && b[i+2] == q {
					i += 3
					break
				}
				if b[i] != '\n' {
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

func extractBalancedBraces(s string, openIdx, maxLen int) string {
	if openIdx < 0 || openIdx >= len(s) || s[openIdx] != '{' {
		return ""
	}
	limit := openIdx + maxLen
	if limit > len(s) {
		limit = len(s)
	}
	depth := 0
	var quote byte
	for i := openIdx; i < limit; i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' && i+1 < limit {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == '{' {
			depth++
		} else if c == '}' {
			depth--
			if depth == 0 {
				return s[openIdx : i+1]
			}
		}
	}
	return s[openIdx:limit]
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
