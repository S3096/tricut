package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/S3096/tricut/internal/adapter"
	"github.com/S3096/tricut/internal/proxy"
)

// HookVerdict is the native JSON response emitted by `tricut hook eval` for
// Claude Code / Cursor / WorkBuddy `PreToolUse` lifecycle guardrails.
type HookVerdict struct {
	Allowed  bool   `json:"allowed"`
	Decision string `json:"decision"` // "allow" | "block"
	RuleID   string `json:"rule_id,omitempty"`
	Tool     string `json:"tool,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

// EvalHookOptions configures `tricut hook eval` execution with optional webhook alerting.
type EvalHookOptions struct {
	AuditLogPath string
	DenyTools    []string
	Webhook      proxy.WebhookConfig
}

// EvalHookPayload inspects a native AI agent PreToolUse / PostToolUse hook JSON payload
// in <1ms using Tricut's zero-trust runtime policy engine and appends a SHA-256 hash-chained
// audit event when auditLogPath is non-empty.
func EvalHookPayload(raw []byte, auditLogPath string, denyTools []string) HookVerdict {
	return EvalHookPayloadWithOptions(raw, EvalHookOptions{
		AuditLogPath: auditLogPath,
		DenyTools:    denyTools,
	})
}

// EvalHookPayloadWithOptions evaluates a PreToolUse hook payload and optionally dispatches
// a real-time enterprise webhook alert (Feishu/DingTalk/WeCom/Slack/SIEM) on block.
func EvalHookPayloadWithOptions(raw []byte, opts EvalHookOptions) HookVerdict {
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		return HookVerdict{Allowed: true, Decision: "allow"}
	}

	toolName := firstString(payload, "tool_name", "tool", "name")
	var toolInput any
	for _, k := range []string{"tool_input", "arguments", "input", "params"} {
		if v, ok := payload[k]; ok && v != nil {
			toolInput = v
			break
		}
	}
	if toolInput == nil {
		toolInput = payload
	}

	eng := proxy.NewPolicyEngine(proxy.Config{
		Mode:      proxy.ModeStrict,
		DenyTools: opts.DenyTools,
	})
	ruleID, reason := eng.CheckToolCall(toolName, toolInput)
	verdict := HookVerdict{
		Allowed:  ruleID == "",
		Decision: "allow",
		RuleID:   ruleID,
		Tool:     toolName,
		Reason:   reason,
	}
	if ruleID != "" {
		verdict.Decision = "block"
		verdict.Reason = fmt.Sprintf("[Tricut PreToolUse Guard %s] Blocked unsafe %q call: %s", ruleID, toolName, reason)
	}

	var loggedEv proxy.AuditEvent
	if strings.TrimSpace(opts.AuditLogPath) != "" {
		loggedEv, _ = appendChainedHookAudit(opts.AuditLogPath, verdict)
	} else {
		loggedEv = proxy.AuditEvent{
			Timestamp: time.Now().UTC(),
			Direction: "hook:pre_tool_use",
			Method:    "PreToolUse",
			Tool:      verdict.Tool,
			Action:    verdict.Decision,
			RuleID:    verdict.RuleID,
			Reason:    verdict.Reason,
			Policy:    proxy.ModeStrict,
		}
		loggedEv.EntryHash = proxy.ComputeEventHash(proxy.GenesisHash, loggedEv)
	}
	if !verdict.Allowed && strings.TrimSpace(opts.Webhook.URL) != "" {
		wh := opts.Webhook
		wh.Sync = true
		_ = proxy.SendWebhook(context.Background(), wh, loggedEv)
	}
	return verdict
}

func appendChainedHookAudit(logPath string, v HookVerdict) (proxy.AuditEvent, error) {
	prevHash := proxy.GenesisHash
	if st, err := proxy.VerifyAuditChain(logPath); err == nil && st.Entries > 0 && st.HeadHash != "" {
		prevHash = st.HeadHash
	}
	ev := proxy.AuditEvent{
		Timestamp: time.Now().UTC(),
		Direction: "hook:pre_tool_use",
		Method:    "PreToolUse",
		Tool:      v.Tool,
		Action:    v.Decision,
		RuleID:    v.RuleID,
		Reason:    v.Reason,
		Policy:    proxy.ModeStrict,
		PrevHash:  prevHash,
	}
	ev.EntryHash = proxy.ComputeEventHash(prevHash, ev)
	b, err := json.Marshal(ev)
	if err != nil {
		return ev, err
	}
	if dir := filepath.Dir(logPath); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o700)
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return ev, err
	}
	defer f.Close()
	_, err = f.Write(append(b, '\n'))
	return ev, err
}

// HookInstallOptions configures installing Tricut's PreToolUse guardrail into Claude Code settings.
type HookInstallOptions struct {
	TargetFile string
	TricutBin  string
	AuditLog   string
	DryRun     bool
}

// HookInstallResult reports the hook installation outcome.
type HookInstallResult struct {
	TargetFile string `json:"target_file"`
	Installed  bool   `json:"installed"`
	AlreadySet bool   `json:"already_set"`
	Command    string `json:"command"`
}

// InstallPreToolUseHook idempotently wires `tricut hook eval` into a `.claude/settings.json` file.
func InstallPreToolUseHook(opts HookInstallOptions) (HookInstallResult, error) {
	tricutBin := strings.TrimSpace(opts.TricutBin)
	if tricutBin == "" {
		tricutBin = "tricut"
	}
	hookCmd := tricutBin + " hook eval"
	if strings.TrimSpace(opts.AuditLog) != "" {
		hookCmd += " --audit-log " + opts.AuditLog
	}
	res := HookInstallResult{
		TargetFile: opts.TargetFile,
		Command:    hookCmd,
	}

	root := map[string]any{}
	if b, err := os.ReadFile(opts.TargetFile); err == nil && len(strings.TrimSpace(string(b))) > 0 {
		if strings.Contains(string(b), "hook eval") {
			res.AlreadySet = true
			return res, nil
		}
		_ = json.Unmarshal([]byte(adapter.StripJSONC(string(b))), &root)
	}

	hooksMap, ok := root["hooks"].(map[string]any)
	if !ok {
		hooksMap = map[string]any{}
	}
	preList, _ := hooksMap["PreToolUse"].([]any)
	preList = append(preList, map[string]any{
		"matcher": ".*",
		"hooks": []any{
			map[string]any{
				"type":    "command",
				"command": hookCmd,
			},
		},
	})
	hooksMap["PreToolUse"] = preList
	root["hooks"] = hooksMap

	if !opts.DryRun {
		if dir := filepath.Dir(opts.TargetFile); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return res, err
			}
		}
		out, err := json.MarshalIndent(root, "", "  ")
		if err != nil {
			return res, err
		}
		out = append(out, '\n')
		if err := os.WriteFile(opts.TargetFile, out, 0o600); err != nil {
			return res, err
		}
		res.Installed = true
	}
	return res, nil
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}
