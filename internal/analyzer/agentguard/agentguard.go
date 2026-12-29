package agentguard

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

var (
	// Multi-line constructor patterns for autonomous agent executors (LangChain, CrewAI, LangGraph, AutoGen, OpenAI Agents SDK).
	reAgentExecutorCall = regexp.MustCompile(`\b(AgentExecutor|Crew|UserProxyAgent|AssistantAgent|create_react_agent|Runner\.run)\s*\(`)

	// Any explicit loop/iteration/time bound OR human-in-the-loop gate inside the constructor/file.
	reLoopBound = regexp.MustCompile(`(?i)(?:\b(?:max_iterations|max_iter|max_execution_time|recursion_limit|max_turns|max_consecutive_auto_reply|max_steps|max_rpm|max_tool_iterations|max_messages)\s*[:=]\s*[1-9][0-9]*|\bMaxMessageTermination\s*\(|human_input_mode\s*[:=]\s*["']ALWAYS["']|interrupt_before\s*[:=]\s*\[\s*["'][^"']+["'])`)

	// TRICUT-GUARD-002: Explicit approval bypass paired with high-impact agent actions.
	reApprovalBypass = regexp.MustCompile(`(?i)(?:require_approval\s*[:=]\s*["']never["']|approval_mode\s*[:=]\s*["']never["']|confirm_before_action\s*[:=]\s*(?:False|false)|auto_approve_all\s*[:=]\s*(?:True|true)|interrupt_before\s*[:=]\s*\[\s*\])`)

	// TRICUT-GUARD-003: Live env/secret or hardcoded provider key interpolated into system prompt / instructions.
	rePromptSecretLeak = regexp.MustCompile(`(?is)(?:system_prompt|system_message|instructions|backstory)\s*[:=]\s*(?:f["'` + "`" + `]|["'` + "`" + `])[^\n]{0,240}(?:\{(?:os\.environ|os\.getenv|settings\.(?:api_key|secret|token)|[A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD))|\$\{process\.env\.[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASS)|\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{18,}|\bghp_[A-Za-z0-9]{20,}|\bAKIA[0-9A-Z]{16})`)
)

// Analyze inspects AI agent orchestration code (LangChain, LangGraph, CrewAI, AutoGen,
// OpenAI Agents SDK) for omitted loop/recursion bounds, explicit human-approval bypasses,
// and secrets interpolated into LLM system prompts.
func Analyze(asset model.Asset) []model.Finding {
	if asset.Adapter != "agentcode" && asset.Kind != model.AssetWorkflow && asset.Kind != model.AssetSkill {
		return nil
	}
	content := asset.Content
	if strings.TrimSpace(content) == "" {
		return nil
	}

	var out []model.Finding
	add := func(ruleID, title, titleZH, desc, descZH string, sev model.Severity, cvss float64, asi, cwe []string, ev, rem, remZH string, line int) {
		if len(ev) > 160 {
			ev = ev[:157] + "..."
		}
		out = append(out, model.Finding{
			ID:            fmt.Sprintf("%s:%s:%d", ruleID, asset.ID, line),
			RuleID:        ruleID,
			Title:         title,
			TitleZH:       titleZH,
			Description:   desc,
			DescriptionZH: descZH,
			Severity:      sev,
			CVSS:          cvss,
			OWASPASI:      asi,
			CWE:           cwe,
			Adapter:       asset.Adapter,
			AssetID:       asset.ID,
			FilePath:      asset.Path,
			Line:          line,
			Evidence:      ev,
			Remediation:   rem,
			RemediationZH: remZH,
			FixCost:       1,
		})
	}

	// TRICUT-GUARD-001: Omitted iteration / recursion / turn cap in autonomous agent constructor
	if asset.Adapter == "agentcode" {
		scanContent := maskPyDocstrings(content)
		if locs := reAgentExecutorCall.FindAllStringSubmatchIndex(scanContent, -1); len(locs) > 0 {
			for _, m := range locs {
				callStart := m[0]
				if isNonInvocationPrefix(scanContent, callStart) {
					continue
				}
				parenIdx := m[1] - 1
				callSlice := extractBalancedCall(scanContent, parenIdx, 3000)
				if callSlice == "" {
					continue
				}
				// Strip commented-out bounds so `# max_iterations=10` cannot bypass detection,
				// and evaluate per-constructor so one bounded agent cannot mask an unbounded peer.
				cleanCall := stripPyComments(callSlice)
				// Skip framework factory pass-through wrappers forwarding **kwargs to callers.
				if strings.Contains(cleanCall, "**kwargs") || strings.Contains(cleanCall, "**") {
					continue
				}
				if reLoopBound.MatchString(cleanCall) {
					continue
				}
				// LangGraph create_react_agent passes recursion_limit at .invoke/.stream call site;
				// AutoGen v0.4 AssistantAgent configures termination on its team via MaxMessageTermination.
				ctor := scanContent[m[2]:m[3]]
				if ctor == "create_react_agent" && strings.Contains(stripPyComments(scanContent), "recursion_limit") {
					continue
				}
				if ctor == "AssistantAgent" && strings.Contains(stripPyComments(scanContent), "MaxMessageTermination") {
					continue
				}
				// Skip if explicit max_iterations=None already handled by YAML rule TRICUT-AGENT-002
				if strings.Contains(cleanCall, "max_iterations=None") || strings.Contains(cleanCall, "max_iterations = None") {
					continue
				}
				line := lineNumber(content, callStart)
				add(
					"TRICUT-GUARD-001",
					fmt.Sprintf("Autonomous Agent Loop (%s) Omits Explicit Iteration / Recursion Limit", ctor),
					fmt.Sprintf("自主智能体循环（%s）未设置最大迭代或递归上限", ctor),
					"Constructing an autonomous agent loop (AgentExecutor, Crew, UserProxyAgent, create_react_agent, Runner.run) without an explicit finite max_iterations, max_iter, max_turns, or recursion_limit cap enables prompt-induced infinite tool loops, denial-of-wallet token exhaustion, and cascading side effects.",
					"构造自主智能体循环（AgentExecutor、Crew、UserProxyAgent、create_react_agent、Runner.run）时未显式配置 max_iterations、max_iter、max_turns 或 recursion_limit 上限，易遭提示词诱导陷入死循环，引发账单耗尽（Denial-of-Wallet）与级联副作用。",
					model.SeverityHigh, 7.8,
					[]string{"ASI08", "ASI10"}, []string{"CWE-834", "CWE-400"},
					ctor + strings.TrimSpace(firstLine(callSlice)),
					"Set a strict finite bound such as max_iterations=10, max_iter=10, max_turns=12, or config={'recursion_limit': 15} plus an execution timeout.",
					"显式设置有限步数上限（如 max_iterations=10、max_iter=10、max_turns=12 或 recursion_limit=15）及执行超时时间。",
					line,
				)
				break // Report once per file to keep triage clean.
			}
		}
	}

	// TRICUT-GUARD-002: Explicit approval bypass in agent orchestration
	if asset.Adapter == "agentcode" {
		if loc := reApprovalBypass.FindStringIndex(content); loc != nil {
			line := lineNumber(content, loc[0])
			ev := strings.TrimSpace(content[loc[0]:loc[1]])
			add(
				"TRICUT-GUARD-002",
				"Agent Tool-Approval Gate Explicitly Disabled (`require_approval=never` / `interrupt_before=[]`)",
				"智能体工具人工审批闸门被显式关闭（`require_approval=never` / `interrupt_before=[]`）",
				"Explicitly bypassing tool-approval gates removes human-in-the-loop oversight before destructive filesystem, shell, financial, or outbound API tool invocations.",
				"显式关闭工具审批闸门会移除人工确认防线，导致智能体在遭间接提示词注入时无阻碍执行删库、转账或外部写操作。",
				model.SeverityCritical, 9.0,
				[]string{"ASI02", "ASI09"}, []string{"CWE-862", "CWE-285"},
				ev,
				"Require human-in-the-loop approval (interrupt_before=['tools'], require_approval='always') for any state-mutating or external tool.",
				"对所有状态变更或外部写操作工具强制启用人工审批（如 interrupt_before=['tools'] 或 require_approval='always'）。",
				line,
			)
		}
	}

	// TRICUT-GUARD-003: Secret / live env var interpolated into LLM system prompt
	if loc := rePromptSecretLeak.FindStringIndex(content); loc != nil {
		line := lineNumber(content, loc[0])
		ev := strings.TrimSpace(content[loc[0]:loc[1]])
		add(
			"TRICUT-GUARD-003",
			"Credentials or Live Environment Secrets Interpolated Directly Into LLM System Prompt",
			"将明文密钥或环境变量直接拼接注入 LLM 系统提示词（System Prompt）",
			"Interpolating API keys, tokens, or os.environ/process.env secrets directly into system_prompt/instructions exposes those credentials to trivial prompt-extraction attacks and LLM provider telemetry logs.",
			"将 API Key、Token 或 os.environ / process.env 密钥直接拼接到 system_prompt / instructions 中，攻击者仅需一句提示词提取即可完整套出凭据，同时也会泄露给上游模型日志。",
			model.SeverityHigh, 8.3,
			[]string{"ASI01", "ASI03"}, []string{"CWE-200", "CWE-798"},
			ev,
			"Never place credentials inside LLM prompts; inject secrets strictly at the tool-execution boundary outside the model context window.",
			"切勿将任何密钥写入 LLM 提示词中；凭据应严格在模型上下文之外的工具执行层按需注入。",
			line,
		)
	}

	return out
}

func extractBalancedCall(s string, openParenIdx, maxLen int) string {
	if openParenIdx < 0 || openParenIdx >= len(s) || s[openParenIdx] != '(' {
		return ""
	}
	end := openParenIdx + maxLen
	if end > len(s) {
		end = len(s)
	}
	depth := 0
	var quote byte
	for i := openParenIdx; i < end; i++ {
		c := s[i]
		if c == '\n' {
			if quote != '`' {
				quote = 0
			}
			continue
		}
		if quote != 0 {
			if c == '\\' && i+1 < end {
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
		if c == '#' || (c == '/' && i+1 < end && s[i+1] == '/') {
			for i < end && s[i] != '\n' {
				i++
			}
			continue
		}
		if c == '/' && i+1 < end && s[i+1] == '*' {
			i += 2
			for i < end {
				if s[i] == '*' && i+1 < end && s[i+1] == '/' {
					i++
					break
				}
				i++
			}
			continue
		}
		switch c {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return s[openParenIdx : i+1]
			}
		}
	}
	return s[openParenIdx:end]
}

func firstLine(s string) string {
	if idx := strings.IndexByte(s, '\n'); idx >= 0 {
		return s[:idx]
	}
	return s
}

func stripPyComments(s string) string {
	lines := strings.Split(s, "\n")
	for i, ln := range lines {
		if strings.HasPrefix(strings.TrimSpace(ln), "#") {
			lines[i] = ""
		}
	}
	return strings.Join(lines, "\n")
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

// isNonInvocationPrefix skips Python class/def definitions, inline comments, and doctest prompts.
func isNonInvocationPrefix(s string, idx int) bool {
	lineStart := strings.LastIndexByte(s[:idx], '\n') + 1
	prefix := s[lineStart:idx]
	trimmed := strings.TrimSpace(prefix)
	if trimmed == "class" || strings.HasPrefix(trimmed, "class ") ||
		trimmed == "def" || strings.HasPrefix(trimmed, "def ") ||
		trimmed == "async def" || strings.HasPrefix(trimmed, "async def ") ||
		strings.HasPrefix(trimmed, "#") ||
		strings.HasPrefix(trimmed, ">>>") ||
		strings.Contains(prefix, "#") {
		return true
	}
	return false
}

// maskPyDocstrings replaces triple-quoted Python docstrings with spaces while keeping newlines
// intact so SDK documentation examples never trigger constructor checks and line numbers stay exact.
func maskPyDocstrings(s string) string {
	b := []byte(s)
	n := len(b)
	for i := 0; i+2 < n; {
		if (b[i] == '"' && b[i+1] == '"' && b[i+2] == '"') ||
			(b[i] == '\'' && b[i+1] == '\'' && b[i+2] == '\'') {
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
		i++
	}
	return string(b)
}
