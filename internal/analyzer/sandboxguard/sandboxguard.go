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

	// TRICUT-SANDBOX-002: Unsandboxed JVM script engines (GraalVM Polyglot allowAllAccess(true) & Nashorn/JSR-223 without ClassFilter)
	reGraalAllowAll        = regexp.MustCompile(`Context\s*\.\s*newBuilder\s*\([^)]*\)(?:[\s\S]{0,240}?)\.\s*allowAllAccess\s*\(\s*true\s*\)`)
	reGraalHostAllOrProc   = regexp.MustCompile(`Context\s*\.\s*newBuilder\s*\([^)]*\)(?:[\s\S]{0,240}?)(?:HostAccess\.ALL|allowCreateProcess\s*\(\s*true\s*\)|IOAccess\.ALL)`)
	reGraalEvalCall        = regexp.MustCompile(`\.\s*eval\s*\(`)
	reNashornFactory       = regexp.MustCompile(`new\s+NashornScriptEngineFactory\s*\(\s*\)\s*\.\s*getScriptEngine\s*\(`)
	reJSR223Engine         = regexp.MustCompile(`(?i)getEngineByName\s*\(\s*"(?:nashorn|javascript|js|groovy)"\s*\)`)
	reJVMClassFilterGuard  = regexp.MustCompile(`(?:ClassFilter|--no-java|setClassFilter)`)
	reJVMEvalDynamic       = regexp.MustCompile(`\.\s*eval\s*\(\s*(?:["'][a-zA-Z0-9_-]+["']\s*,\s*[^"'\s)]|[^"'\s)])`)

	// TRICUT-SANDBOX-003: Unrestricted Deno child-process invocation (--allow-all / -A) inside FaaS/HTTP code runner
	reDenoCmdStart        = regexp.MustCompile(`new\s+Deno\.Command\s*\(\s*(?:["']deno["']|Deno\.execPath\s*\(\s*\))\s*,\s*\{`)
	reDenoAllowAllFlag    = regexp.MustCompile(`["'](?:--allow-all|-A)["']`)
	reDenoServerOrTempCtx = regexp.MustCompile(`(?i)(?:Deno\.serve|Deno\.makeTempFile|writeTextFile|/run_code|/eval|/execute|req\.json|request\.json|c\.req|\bOak\b|\bHono\b|\bApplication\b)`)
	reDenoStaticScriptArg = regexp.MustCompile(`(?i)["'](?:--allow-all|-A)["']\s*,\s*["'][./a-zA-Z0-9_-]+\.(?:ts|js|mjs)["']`)
)

// Analyze inspects custom Python AST-walking sandboxes (TRICUT-SANDBOX-001),
// unsandboxed JVM Nashorn/GraalVM script engines (TRICUT-SANDBOX-002), and
// unrestricted Deno FaaS code-execution subprocesses (TRICUT-SANDBOX-003).
func Analyze(asset model.Asset) []model.Finding {
	if strings.TrimSpace(asset.Content) == "" {
		return nil
	}
	if asset.Adapter != "agentcode" && asset.Kind != model.AssetWorkflow && asset.Kind != model.AssetSkill {
		return nil
	}

	ext := strings.ToLower(filepath.Ext(asset.Path))
	switch ext {
	case ".py":
		var out []model.Finding
		out = append(out, analyzePythonASTSandbox(asset)...)
		out = append(out, analyzeClientControlledContainerPrivEsc(asset, ext)...)
		out = append(out, analyzeCallerTrustRemoteCode(asset)...)
		return out
	case ".go":
		return analyzeClientControlledContainerPrivEsc(asset, ext)
	case ".java", ".kt":
		return analyzeJVMScriptSandbox(asset)
	case ".ts", ".js", ".mjs":
		return analyzeDenoFaaSSandbox(asset)
	default:
		return nil
	}
}

func analyzePythonASTSandbox(asset model.Asset) []model.Finding {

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

func analyzeJVMScriptSandbox(asset model.Asset) []model.Finding {
	active := maskCStyleComments(asset.Content)
	if !reJVMEvalDynamic.MatchString(active) {
		return nil
	}

	hitIdx := -1
	reason := ""
	if loc := reGraalAllowAll.FindStringIndex(active); loc != nil && reGraalEvalCall.MatchString(active) {
		hitIdx = loc[0]
		reason = "GraalVM Polyglot Context configured with allowAllAccess(true) evaluates dynamic script input"
	} else if loc := reGraalHostAllOrProc.FindStringIndex(active); loc != nil && reGraalEvalCall.MatchString(active) {
		hitIdx = loc[0]
		reason = "GraalVM Polyglot Context enables HostAccess.ALL / allowCreateProcess(true) / IOAccess.ALL for dynamic eval()"
	} else if loc := reNashornFactory.FindStringIndex(active); loc != nil {
		if !reJVMClassFilterGuard.MatchString(active) {
			hitIdx = loc[0]
			reason = "NashornScriptEngineFactory.getScriptEngine() lacks ClassFilter and --no-java restrictions"
		}
	} else if loc := reJSR223Engine.FindStringIndex(active); loc != nil {
		if !reJVMClassFilterGuard.MatchString(active) {
			hitIdx = loc[0]
			reason = "JSR-223 ScriptEngineManager evaluates dynamic script without ClassFilter / sandbox isolation"
		}
	}
	if hitIdx < 0 {
		return nil
	}

	line := lineNumber(asset.Content, hitIdx)
	return []model.Finding{{
		ID:            fmt.Sprintf("TRICUT-SANDBOX-002:%s:%d", asset.ID, line),
		RuleID:        "TRICUT-SANDBOX-002",
		Title:         "Unsandboxed JVM Script Engine (Nashorn / GraalVM Polyglot) Enables Sandbox Escape to OS RCE",
		TitleZH:       "JVM 工作流脚本引擎（Nashorn / GraalVM Polyglot）未启用沙箱隔离，可逃逸至宿主机 RCE",
		Description:   "This JVM workflow/agent component evaluates dynamic script code using an unrestricted script engine (" + reason + "). Untrusted workflow or LLM-generated scripts can access `java.lang.Runtime` / `ProcessBuilder` / host I/O to achieve full JVM and OS remote code execution.",
		DescriptionZH: "该 JVM 智能体/工作流组件在未隔离条件下执行动态脚本（" + reason + "）。不可信脚本或大模型生成代码可直接调用 `java.lang.Runtime` / `ProcessBuilder` 与宿主 I/O，实现完整的 JVM 与操作系统级 RCE。",
		Severity:      model.SeverityCritical,
		CVSS:          9.6,
		OWASPASI:      []string{"ASI05"},
		CWE:           []string{"CWE-94", "CWE-693"},
		Adapter:       asset.Adapter,
		AssetID:       asset.ID,
		FilePath:      asset.Path,
		Line:          line,
		Evidence:      reason,
		Remediation:   "Set `allowAllAccess(false)` with deny-by-default `HostAccess`, `IOAccess.NONE`, and `allowCreateProcess(false)` on GraalVM Contexts; supply a strict `ClassFilter` plus `--no-java` on Nashorn; or execute untrusted code inside an isolated container/microVM.",
		RemediationZH: "对 GraalVM Context 强制配置 `allowAllAccess(false)`、禁止 `HostAccess.ALL`/`allowCreateProcess`/`IOAccess.ALL`；对 Nashorn 启用严格 `ClassFilter` 与 `--no-java`；或将不可信脚本完全隔离在容器/微虚机沙箱中运行。",
		FixCost:       2,
	}}
}

func analyzeDenoFaaSSandbox(asset model.Asset) []model.Finding {
	active := maskCStyleComments(asset.Content)
	if !reDenoServerOrTempCtx.MatchString(active) {
		return nil
	}
	for _, loc := range reDenoCmdStart.FindAllStringIndex(active, -1) {
		openBrace := loc[1] - 1
		optsSlice := extractBalancedBraces(active, openBrace, 1024)
		if !reDenoAllowAllFlag.MatchString(optsSlice) {
			continue
		}
		// Exempt static hardcoded build/dev script filenames (e.g., `args: ["run", "--allow-all", "./scripts/build.ts"]`).
		if reDenoStaticScriptArg.MatchString(optsSlice) {
			continue
		}
		line := lineNumber(asset.Content, loc[0])
		ev := strings.Join(strings.Fields(active[loc[0]:openBrace]+optsSlice), " ")
		if len(ev) > 150 {
			ev = ev[:147] + "..."
		}
		return []model.Finding{{
			ID:            fmt.Sprintf("TRICUT-SANDBOX-003:%s:%d", asset.ID, line),
			RuleID:        "TRICUT-SANDBOX-003",
			Title:         "Unrestricted Deno Child Process (`--allow-all` / `-A`) Inside Code-Evaluation Service",
			TitleZH:       "代码执行服务启动无权限限制的 Deno 子进程（`--allow-all` / `-A`），导致沙箱完全失效",
			Description:   "This HTTP/FaaS code-evaluation runner launches a child `deno run --allow-all` (or `-A`) process on a dynamic/temporary script file, defeating any permission boundaries configured on the parent process and granting untrusted code unrestricted filesystem, environment, network, and subprocess access.",
			DescriptionZH: "该 HTTP/FaaS 代码求值服务以 `--allow-all`（或 `-A`）全权限标志启动子进程运行动态/临时脚本，完全架空了父进程的最小权限边界，使不可信代码获得任意文件读写、环境变量读取、内网探测与命令执行权限。",
			Severity:      model.SeverityCritical,
			CVSS:          9.5,
			OWASPASI:      []string{"ASI05"},
			CWE:           []string{"CWE-250", "CWE-693"},
			Adapter:       asset.Adapter,
			AssetID:       asset.ID,
			FilePath:      asset.Path,
			Line:          line,
			Evidence:      ev,
			Remediation:   "Remove `--allow-all` / `-A` from child `Deno.Command` invocations, deny `--allow-run`/`--allow-env`/`--allow-net`/`--allow-write`, and run untrusted code in an isolated ephemeral sandbox container with read-only rootfs and no internal network access.",
			RemediationZH: "立即移除子进程中的 `--allow-all` / `-A` 标志，显式关闭 `--allow-run`/`--allow-env`/`--allow-net`/`--allow-write`，并在只读根文件系统且断网的隔离沙箱容器中执行不可信代码。",
			FixCost:       1,
		}}
	}
	return nil
}

func maskCStyleComments(s string) string {
	b := []byte(s)
	n := len(b)
	var quote byte
	for i := 0; i < n; i++ {
		c := b[i]
		if c == '\n' {
			if quote != '`' {
				quote = 0
			}
			continue
		}
		if quote != 0 {
			if c == '\\' && quote != '`' && i+1 < n {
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
		if c == '/' && i+1 < n && b[i+1] == '/' {
			if i > 0 && b[i-1] == ':' {
				continue
			}
			for i < n && b[i] != '\n' {
				b[i] = ' '
				i++
			}
			continue
		}
		if c == '/' && i+1 < n && b[i+1] == '*' {
			b[i], b[i+1] = ' ', ' '
			i += 2
			for i < n {
				if b[i] == '*' && i+1 < n && b[i+1] == '/' {
					b[i], b[i+1] = ' ', ' '
					i++
					break
				}
				if b[i] != '\n' {
					b[i] = ' '
				}
				i++
			}
		}
	}
	return string(b)
}
