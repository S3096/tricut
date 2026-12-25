package policygen

import (
	"fmt"
	"strings"

	"github.com/S3096/tricut/internal/proxy"
)

// SimulatedCall represents one candidate MCP tool invocation tested against a LeastPrivilegePolicy.
type SimulatedCall struct {
	Tool      string         `json:"tool"`
	Arguments map[string]any `json:"arguments,omitempty"`
}

// SimulatedVerdict reports the exact runtime firewall decision for one SimulatedCall.
type SimulatedVerdict struct {
	Tool    string `json:"tool"`
	Action  string `json:"action"` // "ALLOW" | "BLOCK" | "APPROVE"
	RuleID  string `json:"rule_id,omitempty"`
	Reason  string `json:"reason"`
	Matches string `json:"matches,omitempty"`
}

// SimulationReport summarizes a dry-run policy simulation batch before production rollout.
type SimulationReport struct {
	PolicyMode   string             `json:"policy_mode"`
	TotalCalls   int                `json:"total_calls"`
	AllowedCount int                `json:"allowed_count"`
	BlockedCount int                `json:"blocked_count"`
	ApproveCount int                `json:"approve_count"`
	Verdicts     []SimulatedVerdict `json:"verdicts"`
}

// Simulate dry-runs candidate tool calls against a synthesized LeastPrivilegePolicy plus Tricut's
// zero-trust runtime argument firewall (paths, RCE, SSRF, GTFOBins arg-injection, entropy DLP).
func Simulate(pol LeastPrivilegePolicy, calls []SimulatedCall) SimulationReport {
	allowSet := map[string]bool{}
	for _, t := range pol.AllowedTools {
		allowSet[strings.ToLower(strings.TrimSpace(t))] = true
	}
	eng := proxy.NewPolicyEngine(proxy.Config{
		Mode:         proxy.ModeStrict,
		DenyTools:    pol.DeniedTools,
		DisableTaint: true,
	})

	rep := SimulationReport{
		PolicyMode: pol.EnforcementMode,
		TotalCalls: len(calls),
		Verdicts:   make([]SimulatedVerdict, 0, len(calls)),
	}

	for _, c := range calls {
		toolLower := strings.ToLower(strings.TrimSpace(c.Tool))
		ruleID, reason := eng.CheckToolCall(c.Tool, c.Arguments)
		if ruleID != "" {
			act := "BLOCK"
			if strings.EqualFold(pol.EnforcementMode, "approve") && ruleID != "TRICUT-RT-003" {
				act = "APPROVE"
				rep.ApproveCount++
			} else {
				rep.BlockedCount++
			}
			rep.Verdicts = append(rep.Verdicts, SimulatedVerdict{
				Tool:    c.Tool,
				Action:  act,
				RuleID:  ruleID,
				Reason:  reason,
				Matches: "runtime_policy_engine",
			})
			continue
		}
		if len(allowSet) > 0 && !allowSet[toolLower] {
			if strings.EqualFold(pol.EnforcementMode, "approve") {
				rep.ApproveCount++
				rep.Verdicts = append(rep.Verdicts, SimulatedVerdict{
					Tool:    c.Tool,
					Action:  "APPROVE",
					RuleID:  "POLICY-NOT-ALLOWLISTED",
					Reason:  fmt.Sprintf("tool %q is not in least-privilege allowlist; requires HITL approval", c.Tool),
					Matches: "allowlist_gate",
				})
				continue
			}
			rep.BlockedCount++
			rep.Verdicts = append(rep.Verdicts, SimulatedVerdict{
				Tool:    c.Tool,
				Action:  "BLOCK",
				RuleID:  "POLICY-NOT-ALLOWLISTED",
				Reason:  fmt.Sprintf("tool %q is not in least-privilege allowlist", c.Tool),
				Matches: "allowlist_gate",
			})
			continue
		}
		rep.AllowedCount++
		rep.Verdicts = append(rep.Verdicts, SimulatedVerdict{
			Tool:    c.Tool,
			Action:  "ALLOW",
			Reason:  "Tool is allowlisted and arguments passed all zero-trust runtime checks",
			Matches: "allowlist_clean",
		})
	}
	return rep
}
