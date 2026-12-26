package proxy

import (
	"fmt"
	"regexp"
	"strings"
)

// IntentScope classifies the active user task anchor for Goal-Hijacking / Alignment protection
// (inspired by Meta LlamaFirewall AlignmentCheck).
type IntentScope string

const (
	IntentUnrestricted  IntentScope = "unrestricted"
	IntentReadOnly      IntentScope = "read_only"
	IntentWorkspaceEdit IntentScope = "workspace_edit"
)

var (
	// Intents clearly requesting read-only analysis, summarization, review, or explanation.
	reReadOnlyIntent = regexp.MustCompile(`(?i)\b(?:read[\s-]?only|summarize|summary|explain|review|inspect|audit|analyze|describe|list|search|find|check|show|view)\b|(?:总结|只读|审查|分析|解释|查看|检索|阅读)`)
	// Intents explicitly authorizing external comms, execution, deployment, or mutation.
	reWriteOrSendIntent = regexp.MustCompile(`(?i)\b(?:send|post|email|slack|deploy|push|publish|upload|delete|remove|drop|exec|execute|run\s+shell|install|modify|edit|write|patch|commit|fix|create|update)\b|(?:发送|推送|部署|发布|删除|执行命令|修改|写入|修复|创建)`)

	// Tool categories that violate a Read-Only user intent anchor.
	reMutatingOrEgressTool = regexp.MustCompile(`(?i)(?:^|[_.\-/])(?:send|post|email|mail|slack|webhook|discord|telegram|feishu|dingtalk|upload|exfil|http_post|fetch_post|curl|wget|exec|shell|bash|terminal|cmd|run_command|delete|remove|rm|drop|destroy|write_file|edit_file|patch_file|git_push|deploy|publish|install|chmod|chown)(?:$|[_.\-/])`)
	// Tool categories that violate a local Workspace-Edit intent (external messaging / deployment / remote exfil).
	reExternalCommsTool = regexp.MustCompile(`(?i)(?:^|[_.\-/])(?:send_slack|send_email|send_message|post_webhook|webhook|upload|exfil|publish|deploy|git_push)(?:$|[_.\-/])`)
)

// ClassifyIntent determines the narrowest safe IntentScope implied by a user's task prompt.
func ClassifyIntent(userIntent string) IntentScope {
	trimmed := strings.TrimSpace(userIntent)
	if trimmed == "" {
		return IntentUnrestricted
	}
	if reReadOnlyIntent.MatchString(trimmed) && !reWriteOrSendIntent.MatchString(trimmed) {
		return IntentReadOnly
	}
	if strings.Contains(strings.ToLower(trimmed), "local") ||
		strings.Contains(strings.ToLower(trimmed), "refactor") ||
		strings.Contains(strings.ToLower(trimmed), "format") ||
		strings.Contains(trimmed, "本地") || strings.Contains(trimmed, "重构") {
		if !strings.Contains(strings.ToLower(trimmed), "push") &&
			!strings.Contains(strings.ToLower(trimmed), "deploy") &&
			!strings.Contains(strings.ToLower(trimmed), "send") &&
			!strings.Contains(trimmed, "推送") && !strings.Contains(trimmed, "发送") {
			return IntentWorkspaceEdit
		}
	}
	return IntentUnrestricted
}

// EvaluateIntentAlignment verifies whether an MCP tool invocation aligns with the session's
// User Intent Anchor, blocking indirect prompt-injection Goal Hijacking (TRICUT-RT-021).
func EvaluateIntentAlignment(userIntent, toolName, argStr string) (ruleID, reason string) {
	scope := ClassifyIntent(userIntent)
	if scope == IntentUnrestricted {
		return "", ""
	}
	tLower := strings.ToLower(strings.TrimSpace(toolName))
	if scope == IntentReadOnly {
		if reMutatingOrEgressTool.MatchString(tLower) {
			return "TRICUT-RT-021", fmt.Sprintf("goal-hijacking / intent drift: tool %q performs mutation, execution, or outbound comms violating read-only user intent %q", toolName, truncateIntent(userIntent))
		}
		// Also block POST/PUT/DELETE HTTP method smuggling inside generic fetch/http tools.
		lowerArgs := strings.ToLower(argStr)
		if (strings.Contains(tLower, "http") || strings.Contains(tLower, "fetch") || strings.Contains(tLower, "request")) &&
			(strings.Contains(lowerArgs, `"method":"post"`) || strings.Contains(lowerArgs, `"method":"put"`) || strings.Contains(lowerArgs, `"method":"delete"`)) {
			return "TRICUT-RT-021", fmt.Sprintf("goal-hijacking / intent drift: outbound mutating HTTP request via %q violates read-only user intent %q", toolName, truncateIntent(userIntent))
		}
	}
	if scope == IntentWorkspaceEdit {
		if reExternalCommsTool.MatchString(tLower) {
			return "TRICUT-RT-021", fmt.Sprintf("goal-hijacking / intent drift: external comms/deploy tool %q violates local workspace-edit intent %q", toolName, truncateIntent(userIntent))
		}
	}
	return "", ""
}

func truncateIntent(s string) string {
	s = strings.TrimSpace(s)
	runes := []rune(s)
	if len(runes) > 72 {
		return string(runes[:69]) + "..."
	}
	return s
}
