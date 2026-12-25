package policygen

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/S3096/tricut/internal/model"
	"github.com/S3096/tricut/internal/proxy"
)

// AuditLearnStats summarizes how historical runtime traffic shaped a synthesized LeastPrivilegePolicy.
type AuditLearnStats struct {
	TotalEvents             int `yaml:"total_events" json:"total_events"`
	CleanAllowCalls         int `yaml:"clean_allow_calls" json:"clean_allow_calls"`
	ViolationEvents         int `yaml:"violation_events" json:"violation_events"`
	ExcludedToolsCount      int `yaml:"excluded_tools_count" json:"excluded_tools_count"`
	ObservedDomainsCount    int `yaml:"observed_domains_count" json:"observed_domains_count"`
	ObservedRecipientsCount int `yaml:"observed_recipients_count" json:"observed_recipients_count"`
}

// LeastPrivilegePolicy is an automatically synthesized Zero-Trust runtime & sandbox policy
// derived from static capability analysis + optional observed MCP/LLM proxy audit traffic.
type LeastPrivilegePolicy struct {
	Version             string           `yaml:"version" json:"version"`
	GeneratedFor        string           `yaml:"generated_for" json:"generated_for"`
	EnforcementMode     string           `yaml:"enforcement_mode" json:"enforcement_mode"`
	CrossCallTaintGuard bool             `yaml:"cross_call_taint_guard" json:"cross_call_taint_guard"`
	SandboxTarget       string           `yaml:"sandbox_target" json:"sandbox_target"`
	AllowNetwork        bool             `yaml:"allow_network" json:"allow_network"`
	AllowedWorkspaces   []string         `yaml:"allowed_workspaces" json:"allowed_workspaces"`
	AllowedTools        []string         `yaml:"allowed_tools" json:"allowed_tools"`
	DeniedTools         []string         `yaml:"denied_tools" json:"denied_tools"`
	ExcludedTools       []string         `yaml:"excluded_tools,omitempty" json:"excluded_tools,omitempty"`
	AllowedDomains      []string         `yaml:"allowed_domains,omitempty" json:"allowed_domains,omitempty"`
	AllowedRecipients   []string         `yaml:"allowed_recipients,omitempty" json:"allowed_recipients,omitempty"`
	PinnedMCPServers    []string         `yaml:"pinned_mcp_servers,omitempty" json:"pinned_mcp_servers,omitempty"`
	AuditStats          *AuditLearnStats `yaml:"audit_stats,omitempty" json:"audit_stats,omitempty"`
	Rationale           []string         `yaml:"rationale" json:"rationale"`
	RationaleZH         []string         `yaml:"rationale_zh" json:"rationale_zh"`
	RecommendedRunCmd   string           `yaml:"recommended_run_cmd" json:"recommended_run_cmd"`
	RecommendedProxyCmd string           `yaml:"recommended_proxy_cmd" json:"recommended_proxy_cmd"`
}

// Synthesize analyzes res and an optional JSONL proxy audit log to produce a minimal-privilege
// runtime allowlist & OS sandbox policy.
func Synthesize(res model.ScanResult, repoDir string, auditLogPath string) (LeastPrivilegePolicy, error) {
	var events []proxy.AuditEvent
	if strings.TrimSpace(auditLogPath) != "" {
		f, err := os.Open(auditLogPath)
		if err != nil {
			return LeastPrivilegePolicy{}, fmt.Errorf("open audit log %s: %w", auditLogPath, err)
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			var ev proxy.AuditEvent
			if err := json.Unmarshal([]byte(line), &ev); err != nil {
				continue
			}
			events = append(events, ev)
		}
		_ = f.Close()
	}
	return SynthesizeFromEvents(res, repoDir, events)
}

// SynthesizeFromEvents synthesizes a poison-resistant LeastPrivilegePolicy directly from
// scan results and in-memory observed proxy AuditEvents (used by CLI & `tricut up` workbench).
func SynthesizeFromEvents(res model.ScanResult, repoDir string, events []proxy.AuditEvent) (LeastPrivilegePolicy, error) {
	ws := strings.TrimSpace(repoDir)
	if ws == "" && len(res.Targets) > 0 {
		ws = res.Targets[0]
	}
	if ws == "" {
		ws = "."
	}
	if abs, err := filepath.Abs(ws); err == nil {
		ws = abs
	}

	allowedSet := map[string]bool{}
	deniedByLower := map[string]string{
		"run_shell": "run_shell",
		"exec":      "exec",
		"bash":      "bash",
	}
	pinnedMCPs := map[string]bool{}
	var rationale, rationaleZH []string

	// 1. Inspect static assets & Lethal Trifecta risk
	hasDangerousExec := false
	for _, a := range res.Assets {
		if a.Kind == model.AssetMCPServer && a.Name != "" {
			pinnedMCPs[a.Name] = true
		}
		for _, c := range a.Capabilities {
			if c == model.CapCodeExec {
				hasDangerousExec = true
			}
		}
	}
	if len(res.TrifectaPaths) > 0 {
		rationale = append(rationale, fmt.Sprintf("Disabled sandbox outbound network to physically sever %d Lethal Trifecta exfiltration chain(s).", len(res.TrifectaPaths)))
		rationaleZH = append(rationaleZH, fmt.Sprintf("默认关闭沙箱出网权限，从操作系统内核层物理阻断 %d 条致命三要素外泄链。", len(res.TrifectaPaths)))
	}
	if hasDangerousExec {
		rationale = append(rationale, "Explicitly denied unrestricted shell/exec tools and enabled HITL `approve` policy.")
		rationaleZH = append(rationaleZH, "显式拉黑高危任意命令执行工具（run_shell/exec/bash）并推荐启用 HITL 人工审批策略。")
	}

	// 2. Inspect observed traffic with poison-proof learning:
	//    - Any tool that triggered a violation (block / sanitize / redact / audit / non-empty rule_id)
	//      is excluded from AllowedTools and never leaks domains/recipients into allowlists, preventing
	//      attackers active during `--policy audit` learning mode from poisoning the generated policy.
	cleanToolByLower := map[string]string{}
	taintedByLower := map[string]string{}
	observedDomains := map[string]bool{}
	observedRecipients := map[string]bool{}
	var auditStats *AuditLearnStats

	if len(events) > 0 {
		stats := &AuditLearnStats{TotalEvents: len(events)}
		// Pass 2a: Identify every tool that triggered a violation in strict, approve, or audit mode.
		for _, ev := range events {
			tool := strings.TrimSpace(ev.Tool)
			if tool == "" {
				continue
			}
			lower := strings.ToLower(tool)
			action := strings.ToLower(strings.TrimSpace(ev.Action))
			switch action {
			case "block", "sanitize", "redact", "audit":
				taintedByLower[lower] = tool
				if _, exists := deniedByLower[lower]; !exists {
					deniedByLower[lower] = tool
				}
				stats.ViolationEvents++
			default:
				if strings.TrimSpace(ev.RuleID) != "" {
					// One-time HITL override or rule-triggered event: never auto-promote into permanent allowlist.
					taintedByLower[lower] = tool
					stats.ViolationEvents++
				}
			}
		}
		// Pass 2b: Promote only clean, non-tainted tools and their observed safe domains/recipients.
		for _, ev := range events {
			tool := strings.TrimSpace(ev.Tool)
			if tool == "" {
				continue
			}
			lower := strings.ToLower(tool)
			action := strings.ToLower(strings.TrimSpace(ev.Action))
			if action != "allow" && action != "allow_session" {
				continue
			}
			if strings.TrimSpace(ev.RuleID) != "" || taintedByLower[lower] != "" || deniedByLower[lower] != "" {
				continue
			}
			if _, ok := cleanToolByLower[lower]; !ok {
				cleanToolByLower[lower] = tool
			}
			stats.CleanAllowCalls++
			for _, d := range ev.ObservedDomains {
				if nd := strings.ToLower(strings.TrimSpace(d)); nd != "" {
					observedDomains[nd] = true
				}
			}
			for _, r := range ev.ObservedRecipients {
				if nr := strings.ToLower(strings.TrimSpace(r)); nr != "" {
					observedRecipients[nr] = true
				}
			}
		}
		for _, origName := range cleanToolByLower {
			allowedSet[origName] = true
		}
		stats.ExcludedToolsCount = len(taintedByLower)
		stats.ObservedDomainsCount = len(observedDomains)
		stats.ObservedRecipientsCount = len(observedRecipients)
		auditStats = stats
	}

	deniedSet := map[string]bool{}
	for _, orig := range deniedByLower {
		deniedSet[orig] = true
	}
	excludedSet := map[string]bool{}
	for _, orig := range taintedByLower {
		excludedSet[orig] = true
	}

	if auditStats != nil && (auditStats.CleanAllowCalls > 0 || auditStats.ViolationEvents > 0) {
		rationale = append(rationale, fmt.Sprintf("Learned from %d observed runtime event(s): promoted %d clean tool(s), excluded %d violating/audit-flagged tool(s), and scoped %d domain(s) / %d recipient(s).",
			auditStats.TotalEvents, len(allowedSet), auditStats.ExcludedToolsCount, auditStats.ObservedDomainsCount, auditStats.ObservedRecipientsCount))
		rationaleZH = append(rationaleZH, fmt.Sprintf("基于 %d 条真实运行时审计流量自动学习：收录 %d 个干净工具进入白名单，防投毒剔除 %d 个违规/告警工具，并收口 %d 个域名与 %d 个收件人。",
			auditStats.TotalEvents, len(allowedSet), auditStats.ExcludedToolsCount, auditStats.ObservedDomainsCount, auditStats.ObservedRecipientsCount))
	}
	if len(allowedSet) == 0 {
		allowedSet["list_directory"] = true
		allowedSet["read_file"] = true
		rationale = append(rationale, "No clean observed tools in audit log; seeded read-only workspace baseline tools (`list_directory`, `read_file`).")
		rationaleZH = append(rationaleZH, "审计日志中无干净工具记录，已生成最小只读工作区基线白名单（list_directory、read_file）。")
	}

	sbTarget := "docker"
	switch runtime.GOOS {
	case "darwin":
		sbTarget = "seatbelt"
	case "linux":
		sbTarget = "bwrap"
	case "windows":
		sbTarget = "winjob"
	}

	mode := "strict"
	if len(res.TrifectaPaths) > 0 || hasDangerousExec {
		mode = "approve"
	}

	allowed := sortedKeys(allowedSet)
	denied := sortedKeys(deniedSet)
	excluded := sortedKeys(excludedSet)
	domains := sortedKeys(observedDomains)
	recipients := sortedKeys(observedRecipients)
	mcps := sortedKeys(pinnedMCPs)

	runCmd := fmt.Sprintf("tricut run --sandbox %s --repo %q --policy-file .tricut/policy.yaml --audit-log .tricut/proxy-audit.jsonl -- <mcp-cmd>", sbTarget, ws)
	proxyCmd := "tricut proxy --policy-file .tricut/policy.yaml --audit-log .tricut/proxy-audit.jsonl -- <mcp-cmd>"

	return LeastPrivilegePolicy{
		Version:             "1.1",
		GeneratedFor:        ws,
		EnforcementMode:     mode,
		CrossCallTaintGuard: true,
		SandboxTarget:       sbTarget,
		AllowNetwork:        false,
		AllowedWorkspaces:   []string{ws},
		AllowedTools:        allowed,
		DeniedTools:         denied,
		ExcludedTools:       excluded,
		AllowedDomains:      domains,
		AllowedRecipients:   recipients,
		PinnedMCPServers:    mcps,
		AuditStats:          auditStats,
		Rationale:           rationale,
		RationaleZH:         rationaleZH,
		RecommendedRunCmd:   runCmd,
		RecommendedProxyCmd: proxyCmd,
	}, nil
}

// RenderYAML encodes the synthesized LeastPrivilegePolicy as clean YAML.
func RenderYAML(p LeastPrivilegePolicy) ([]byte, error) {
	hdr := "# Synthesized automatically by `tricut policy-gen` — Least-Privilege AI Agent & MCP Policy\n"
	b, err := yaml.Marshal(p)
	if err != nil {
		return nil, err
	}
	return append([]byte(hdr), b...), nil
}

// LoadPolicyFile parses a saved YAML or JSON LeastPrivilegePolicy from disk.
func LoadPolicyFile(path string) (LeastPrivilegePolicy, error) {
	raw, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil {
		return LeastPrivilegePolicy{}, fmt.Errorf("read policy file %s: %w", path, err)
	}
	var p LeastPrivilegePolicy
	if err := yaml.Unmarshal(raw, &p); err != nil {
		return LeastPrivilegePolicy{}, fmt.Errorf("parse policy file %s: %w", path, err)
	}
	return p, nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
