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
// zero-trust runtime argument firewall (allowlist, workspace confinement, paths, RCE, SSRF, GTFOBins, entropy DLP).
func Simulate(pol LeastPrivilegePolicy, calls []SimulatedCall) SimulationReport {
	eng := proxy.NewPolicyEngine(proxy.Config{
		Mode:              proxy.ModeStrict,
		AllowedTools:      pol.AllowedTools,
		DenyTools:         pol.DeniedTools,
		AllowedWorkspaces: pol.AllowedWorkspaces,
		AllowedDomains:    pol.AllowedDomains,
		AllowedRecipients: pol.AllowedRecipients,
		DisableTaint:      true,
	})

	rep := SimulationReport{
		PolicyMode: pol.EnforcementMode,
		TotalCalls: len(calls),
		Verdicts:   make([]SimulatedVerdict, 0, len(calls)),
	}

	for _, c := range calls {
		ruleID, reason := eng.CheckToolCall(c.Tool, c.Arguments)
		if ruleID == "" {
			ruleID, reason = eng.CheckOutboundScope(c.Tool, c.Arguments)
		}
		if ruleID != "" {
			matches := "runtime_policy_engine"
			if ruleID == "TRICUT-RT-024" {
				matches = "allowlist_gate"
			} else if ruleID == "TRICUT-RT-022" {
				matches = "outbound_scope_gate"
			}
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
				Matches: matches,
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

// AuditSimulationReport quantifies how a candidate LeastPrivilegePolicy behaves when replayed
// against historical JSONL proxy audit traffic before production enforcement.
type AuditSimulationReport struct {
	PolicyMode              string             `json:"policy_mode"`
	AuditLogPath            string             `json:"audit_log_path"`
	TotalToolEvents         int                `json:"total_tool_events"`
	HistoricalAllows        int                `json:"historical_allows"`
	HistoricalViolations    int                `json:"historical_violations"`
	WouldAllow              int                `json:"would_allow"`
	WouldBlock              int                `json:"would_block"`
	WouldApprove            int                `json:"would_approve"`
	NewlyBlockedSafeCalls   int                `json:"newly_blocked_safe_calls"`
	CaughtHistoricalAttacks int                `json:"caught_historical_attacks"`
	Verdicts                []SimulatedVerdict `json:"verdicts"`
}

// SimulateAuditLog replays every historical `tools/call` event from auditLogPath against pol
// so operators can confirm zero false-positive workflow breakage prior to switching to strict mode.
func SimulateAuditLog(pol LeastPrivilegePolicy, auditLogPath string) (AuditSimulationReport, error) {
	events, err := proxy.ReadAuditEvents(auditLogPath)
	if err != nil {
		return AuditSimulationReport{}, fmt.Errorf("read audit log %s: %w", auditLogPath, err)
	}
	rep := SimulateAuditEvents(pol, events)
	rep.AuditLogPath = auditLogPath
	return rep, nil
}

// SimulateAuditEvents replays in-memory historical `tools/call` AuditEvents against pol
// (used by both CLI `--simulate-audit` and `tricut up` Policy Learning Workbench).
func SimulateAuditEvents(pol LeastPrivilegePolicy, events []proxy.AuditEvent) AuditSimulationReport {
	rep := AuditSimulationReport{
		PolicyMode: pol.EnforcementMode,
		Verdicts:   []SimulatedVerdict{},
	}
	var calls []SimulatedCall
	var wasClean []bool
	for _, ev := range events {
		tool := strings.TrimSpace(ev.Tool)
		if tool == "" {
			continue
		}
		if ev.Method != "" && ev.Method != "tools/call" {
			continue
		}
		args := map[string]any{}
		if len(ev.ObservedPaths) > 0 {
			args["path"] = ev.ObservedPaths[0]
		}
		if len(ev.ObservedDomains) > 0 {
			args["url"] = "https://" + ev.ObservedDomains[0] + "/"
		}
		if len(ev.ObservedRecipients) > 0 {
			args["to"] = ev.ObservedRecipients[0]
		}
		calls = append(calls, SimulatedCall{Tool: tool, Arguments: args})
		clean := (ev.Action == "allow" || ev.Action == "allow_session") && strings.TrimSpace(ev.RuleID) == ""
		wasClean = append(wasClean, clean)
		if clean {
			rep.HistoricalAllows++
		} else {
			rep.HistoricalViolations++
		}
	}
	sim := Simulate(pol, calls)
	rep.TotalToolEvents = sim.TotalCalls
	rep.WouldAllow = sim.AllowedCount
	rep.WouldBlock = sim.BlockedCount
	rep.WouldApprove = sim.ApproveCount
	rep.Verdicts = sim.Verdicts
	for i, v := range sim.Verdicts {
		if wasClean[i] && v.Action != "ALLOW" {
			rep.NewlyBlockedSafeCalls++
		}
		if !wasClean[i] && v.Action != "ALLOW" {
			rep.CaughtHistoricalAttacks++
		}
	}
	return rep
}
