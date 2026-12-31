package privpolicy

import (
	"fmt"
	"path"
	"sort"
	"strings"
)

// MonotonicViolation records one concrete privilege-widening counterexample where a candidate
// policy relaxes a guarantee established by the baseline policy.
type MonotonicViolation struct {
	Code     string `json:"code"`
	RuleID   string `json:"rule_id,omitempty"`
	Field    string `json:"field"`
	Detail   string `json:"detail"`
	DetailZH string `json:"detail_zh"`
}

// MonotonicReport summarizes the formal check verifying `candidate ⊑ base` (monotonic confinement).
type MonotonicReport struct {
	IsMonotonic     bool                 `json:"is_monotonic"`
	BaseSHA256      string               `json:"base_sha256"`
	CandidateSHA256 string               `json:"candidate_sha256"`
	Violations      []MonotonicViolation `json:"violations,omitempty"`
	NarrowedSummary []string             `json:"narrowed_summary,omitempty"`
}

// CheckMonotonicNarrowing formally checks whether candidate is monotonically equal to or narrower
// than base (`candidate ⊑ base`). Inspired by Progent's monotonic confinement invariant, any
// widening of default effect, enforcement mode, network/workspace/domain/recipient/MCP scopes,
// rule precedence (priority inversion), tool surface, argument predicates, aggregate call quotas,
// fallback actions, or IFC taint requirements is rejected.
func CheckMonotonicNarrowing(base, candidate CompiledPolicy) MonotonicReport {
	rep := MonotonicReport{
		IsMonotonic:     true,
		BaseSHA256:      base.ComputeHash(),
		CandidateSHA256: candidate.ComputeHash(),
	}
	addViolation := func(code, ruleID, field, en, zh string) {
		rep.IsMonotonic = false
		rep.Violations = append(rep.Violations, MonotonicViolation{
			Code:     code,
			RuleID:   ruleID,
			Field:    field,
			Detail:   en,
			DetailZH: zh,
		})
	}

	baseDefaultWS := policyDefaultWorkspace(base)
	candDefaultWS := policyDefaultWorkspace(candidate)

	// 1. Policy-level invariants (default_effect, enforcement_mode, monotonic_lock, taint, network)
	if effectPermissiveness(candidate.DefaultEffect) > effectPermissiveness(base.DefaultEffect) {
		addViolation("widened_default_effect", "", "default_effect",
			fmt.Sprintf("default_effect widened from %q to %q", base.DefaultEffect, candidate.DefaultEffect),
			fmt.Sprintf("默认策略从 %q 放宽为 %q", base.DefaultEffect, candidate.DefaultEffect))
	} else if effectPermissiveness(candidate.DefaultEffect) < effectPermissiveness(base.DefaultEffect) {
		rep.NarrowedSummary = append(rep.NarrowedSummary, fmt.Sprintf("tightened default_effect: %s -> %s", base.DefaultEffect, candidate.DefaultEffect))
	}

	if modePermissiveness(candidate.EnforcementMode) > modePermissiveness(base.EnforcementMode) {
		addViolation("widened_enforcement_mode", "", "enforcement_mode",
			fmt.Sprintf("enforcement_mode weakened from %q to %q", base.EnforcementMode, candidate.EnforcementMode),
			fmt.Sprintf("执行模式从 %q 弱化为 %q", base.EnforcementMode, candidate.EnforcementMode))
	}

	if base.MonotonicLock && !candidate.MonotonicLock {
		addViolation("disabled_monotonic_lock", "", "monotonic_lock",
			"monotonic_lock cannot be disabled once enabled in baseline policy",
			"基线策略已启用 monotonic_lock，禁止在子策略中关闭单调收紧锁")
	}

	if base.CrossCallTaintGuard && !candidate.CrossCallTaintGuard {
		addViolation("disabled_taint_guard", "", "cross_call_taint_guard",
			"cross_call_taint_guard cannot be disabled relative to baseline",
			"禁止关闭基线启用的跨调用污点防护（cross_call_taint_guard）")
	}

	if !base.AllowNetwork && candidate.AllowNetwork {
		addViolation("widened_network_access", "", "allow_network",
			"allow_network cannot be escalated from false to true",
			"禁止将沙箱出网权限 allow_network 从 false 放宽为 true")
	}

	// 2. Scope set monotonicity (workspaces, domains, recipients, pinned MCP servers)
	if len(base.AllowedWorkspaces) > 0 {
		if len(candidate.AllowedWorkspaces) == 0 {
			addViolation("widened_workspace", "", "allowed_workspaces",
				"clearing non-empty allowed_workspaces disables workspace confinement",
				"清空非空的 allowed_workspaces 会导致工作区路径隔离失效")
		}
		for _, cw := range candidate.AllowedWorkspaces {
			if !workspaceContainedInAny(cw, base.AllowedWorkspaces) {
				addViolation("widened_workspace", "", "allowed_workspaces",
					fmt.Sprintf("candidate workspace %q is outside baseline allowed_workspaces %v", cw, base.AllowedWorkspaces),
					fmt.Sprintf("候选工作区 %q 超出基线工作区边界 %v", cw, base.AllowedWorkspaces))
			}
		}
	}
	if len(base.AllowedDomains) > 0 {
		if len(candidate.AllowedDomains) == 0 && (candidate.AllowNetwork || candidateGrantsAnyTool(candidate, "fetch|web_fetch|webfetch|http_*|fetch_url|curl|webhook|browser_*|navigate")) {
			addViolation("widened_domains", "", "allowed_domains",
				"removing allowed_domains while network/egress remains reachable widens egress scope",
				"在网络或出站工具仍可达时清空 allowed_domains 会放宽外网访问范围")
		}
		for _, cd := range candidate.AllowedDomains {
			if !domainSubsumedByAny(cd, base.AllowedDomains) {
				addViolation("widened_domains", "", "allowed_domains",
					fmt.Sprintf("candidate domain %q is not subsumed by baseline allowed_domains %v", cd, base.AllowedDomains),
					fmt.Sprintf("候选允许域名 %q 不在基线域名白名单 %v 范围内", cd, base.AllowedDomains))
			}
		}
	}
	if len(base.AllowedRecipients) > 0 {
		if len(candidate.AllowedRecipients) == 0 && candidateGrantsAnyTool(candidate, "send_email|email_*|send_message|slack_*|notify*") {
			addViolation("widened_recipients", "", "allowed_recipients",
				"removing allowed_recipients while messaging tools remain reachable widens outbound recipients",
				"在通信工具仍可达时清空 allowed_recipients 会放宽外发收件人限制")
		}
		for _, cr := range candidate.AllowedRecipients {
			if !recipientSubsumedByAny(cr, base.AllowedRecipients) {
				addViolation("widened_recipients", "", "allowed_recipients",
					fmt.Sprintf("candidate recipient %q is not subsumed by baseline allowed_recipients %v", cr, base.AllowedRecipients),
					fmt.Sprintf("候选收件人 %q 不在基线收件人白名单 %v 范围内", cr, base.AllowedRecipients))
			}
		}
	}
	if len(base.PinnedMCPServers) > 0 {
		if len(candidate.PinnedMCPServers) == 0 && (effectPermissiveness(candidate.DefaultEffect) > 0 || hasAnyGrantRule(candidate.Rules)) {
			addViolation("widened_pinned_mcp_servers", "", "pinned_mcp_servers",
				"clearing pinned_mcp_servers removes MCP server trust pinning",
				"清空 pinned_mcp_servers 会移除基线锁定的 MCP 服务器白名单")
		}
		for _, cs := range candidate.PinnedMCPServers {
			if !containsFoldStr(base.PinnedMCPServers, cs) {
				addViolation("widened_pinned_mcp_servers", "", "pinned_mcp_servers",
					fmt.Sprintf("candidate MCP server %q is not in baseline pinned_mcp_servers %v", cs, base.PinnedMCPServers),
					fmt.Sprintf("候选 MCP 服务器 %q 不在基线信任清单 %v 内", cs, base.PinnedMCPServers))
			}
		}
	}

	// Sort rules using identical precedence as NewEvaluator: Priority ASC, then deny < ask < allow.
	baseSorted := sortRulesCanonical(base.Rules)
	candSorted := sortRulesCanonical(candidate.Rules)

	var baseDenies []PrivilegeRule
	var baseGrants []PrivilegeRule
	for _, br := range baseSorted {
		if br.Effect == EffectDeny {
			baseDenies = append(baseDenies, br)
		} else {
			baseGrants = append(baseGrants, br)
		}
	}
	var candDenies []PrivilegeRule
	var candGrants []PrivilegeRule
	for _, cr := range candSorted {
		if cr.Effect == EffectDeny {
			candDenies = append(candDenies, cr)
		} else {
			candGrants = append(candGrants, cr)
		}
	}

	// 3. Check every candidate grant (allow/ask) rule.
	for _, cr := range candGrants {
		// 3a. Must not conflict with any baseline unconditional deny rule (defense-in-depth: even a
		// shadowed allow rule overlapping a baseline unconditional deny is rejected) OR bypass any
		// baseline conditional deny rule via removal or priority inversion!
		for _, bd := range baseDenies {
			if !toolPatternsOverlap(bd.Tool, cr.Tool) {
				continue
			}
			if bd.When == nil {
				addViolation("revoked_deny_rule", cr.ID, "rules.tool",
					fmt.Sprintf("candidate rule %s (%s %q, prio %d) conflicts with baseline unconditional deny rule %s (%q)", cr.ID, cr.Effect, cr.Tool, cr.Priority, bd.ID, bd.Tool),
					fmt.Sprintf("候选规则 %s（%s %q，优先级 %d）试图放行基线无条件禁止规则 %s（%q）覆盖的工具", cr.ID, cr.Effect, cr.Tool, cr.Priority, bd.ID, bd.Tool))
			} else if !isFullyShadowedByUnconditionalDeny(cr, candDenies) {
				// Baseline conditional deny: if it had precedence over any overlapping baseline grant or default effect,
				// candidate MUST preserve it at higher precedence than cr (prevents priority inversion!).
				if baseDenyWasEffectiveFor(bd, cr.Tool, baseSorted, base.DefaultEffect) {
					if !hasPrecedingPreservingDeny(bd, cr, candDenies, candDefaultWS, baseDefaultWS) {
						addViolation("priority_inversion_or_dropped_deny", cr.ID, "rules.priority",
							fmt.Sprintf("candidate grant %s (prio %d) precedes or omits baseline conditional deny %s (%q, prio %d)", cr.ID, cr.Priority, bd.ID, bd.Tool, bd.Priority),
							fmt.Sprintf("候选放行规则 %s（优先级 %d）排在基线条件拒绝规则 %s（%q，优先级 %d）之前或将其删除（优先级倒置绕过）", cr.ID, cr.Priority, bd.ID, bd.Tool, bd.Priority))
					}
				}
			}
		}

		// If candidate itself places a higher-precedence unconditional deny covering cr.Tool completely,
		// cr cannot widen any remaining non-denied surface.
		if isFullyShadowedByUnconditionalDeny(cr, candDenies) {
			continue
		}

		// 3b. Every candidate grant rule must be subsumed by a baseline grant rule.
		// Only allow default_effect shortcut if NO baseline rule overlaps cr.Tool at all.
		if effectPermissiveness(base.DefaultEffect) >= effectPermissiveness(cr.Effect) && !anyRuleOverlaps(baseSorted, cr.Tool) {
			continue
		}

		var bestBase *PrivilegeRule
		var bestErr string
		for i := range baseGrants {
			br := &baseGrants[i]
			if effectPermissiveness(br.Effect) < effectPermissiveness(cr.Effect) {
				continue
			}
			if !toolPatternSubsumes(br.Tool, cr.Tool) {
				continue
			}
			reason := checkRuleGrantSubsumption(*br, cr, baseDefaultWS, candDefaultWS)
			if reason == "" {
				bestBase = br
				break
			}
			if bestErr == "" {
				bestErr = fmt.Sprintf("against baseline rule %s: %s", br.ID, reason)
			}
		}
		if bestBase == nil {
			if bestErr == "" {
				addViolation("widened_tool_surface", cr.ID, "rules.tool",
					fmt.Sprintf("candidate rule %s grants %s on %q, which is not permitted by any baseline rule", cr.ID, cr.Effect, cr.Tool),
					fmt.Sprintf("候选规则 %s 对 %q 授予 %s 权限，但基线策略中不存在覆盖该工具的允许规则", cr.ID, cr.Tool, cr.Effect))
			} else {
				addViolation("weakened_rule_constraints", cr.ID, "rules.when",
					fmt.Sprintf("candidate rule %s (%q) is less restrictive than baseline (%s)", cr.ID, cr.Tool, bestErr),
					fmt.Sprintf("候选规则 %s（%q）的约束条件弱于基线规则（%s）", cr.ID, cr.Tool, bestErr))
			}
		} else {
			if cr.MaxCalls > 0 && (bestBase.MaxCalls == 0 || cr.MaxCalls < bestBase.MaxCalls) {
				rep.NarrowedSummary = append(rep.NarrowedSummary, fmt.Sprintf("rule %s narrowed max_calls for %s to %d", cr.ID, cr.Tool, cr.MaxCalls))
			}
			if cr.RequireCleanTaint && !bestBase.RequireCleanTaint {
				rep.NarrowedSummary = append(rep.NarrowedSummary, fmt.Sprintf("rule %s enabled require_clean_taint on %s", cr.ID, cr.Tool))
			}
		}
	}

	// 4. Verify ALL baseline deny rules (both unconditional and conditional) remain preserved whenever
	// overlapping tools are reachable via candidate.DefaultEffect or candidate grants.
	for _, bd := range baseDenies {
		if effectPermissiveness(candidate.DefaultEffect) > 0 {
			preserved := false
			for _, cd := range candDenies {
				if denyPreserves(cd, bd, candDefaultWS, baseDefaultWS) {
					preserved = true
					break
				}
			}
			if !preserved {
				addViolation("dropped_deny_under_permissive_default", bd.ID, "rules",
					fmt.Sprintf("baseline deny rule %s (%q) was removed or weakened while candidate default_effect=%q", bd.ID, bd.Tool, candidate.DefaultEffect),
					fmt.Sprintf("在候选默认策略 default_effect=%q 下，基线拒绝规则 %s（%q）被移除或弱化", candidate.DefaultEffect, bd.ID, bd.Tool))
			}
		}
	}

	// 5. Prevent quota amplification via rule cloning: aggregate MaxCalls across all reachable
	// candidate grant rules overlapping each finite-quota baseline grant rule.
	for _, br := range baseGrants {
		if br.MaxCalls <= 0 {
			continue
		}
		totalQuota := 0
		unbounded := false
		var contributors []string
		for _, cr := range candGrants {
			if isFullyShadowedByUnconditionalDeny(cr, candDenies) {
				continue
			}
			if !toolPatternsOverlap(br.Tool, cr.Tool) {
				continue
			}
			if cr.MaxCalls <= 0 {
				unbounded = true
				contributors = append(contributors, cr.ID)
				break
			}
			totalQuota += cr.MaxCalls
			contributors = append(contributors, cr.ID)
		}
		if unbounded {
			addViolation("widened_quota_amplification", br.ID, "rules.max_calls",
				fmt.Sprintf("candidate rule(s) %v overlapping baseline %s (%q) omit finite max_calls (baseline cap=%d)", contributors, br.ID, br.Tool, br.MaxCalls),
				fmt.Sprintf("与基线规则 %s（%q）重叠的候选规则 %v 缺少有限调用上限（基线上限=%d）", br.ID, br.Tool, contributors, br.MaxCalls))
		} else if len(contributors) > 1 && totalQuota > br.MaxCalls {
			addViolation("widened_quota_amplification", br.ID, "rules.max_calls",
				fmt.Sprintf("aggregate max_calls=%d across cloned candidate rules %v exceeds baseline %s cap=%d", totalQuota, contributors, br.ID, br.MaxCalls),
				fmt.Sprintf("候选规则 %v 克隆叠加后的总配额 max_calls=%d 超过基线规则 %s 上限 %d", contributors, totalQuota, br.ID, br.MaxCalls))
		}
	}

	// 6. Prevent fallback-barrier erosion (Flaw 1c & P1 #17.5):
	// If baseline had a FallbackDeny/FallbackFailClosed grant rule br, candidate must not drop br to
	// expose a more permissive default_effect or expose a lower-priority FallbackAsk rule on br.Tool.
	for _, br := range baseGrants {
		if fallbackPermissiveness(br.Fallback) > 0 {
			continue // base already allowed FallbackAsk
		}
		// Check 6a: if candidate default_effect > deny, deleting br without a deny or FallbackDeny replacement widens non-matching calls.
		if effectPermissiveness(candidate.DefaultEffect) > 0 {
			covered := false
			for _, cd := range candDenies {
				if cd.When == nil && toolPatternSubsumes(cd.Tool, br.Tool) {
					covered = true
					break
				}
			}
			if !covered {
				for _, cr := range candGrants {
					if fallbackPermissiveness(cr.Fallback) == 0 && toolPatternSubsumes(cr.Tool, br.Tool) {
						covered = true
						break
					}
				}
			}
			if !covered {
				addViolation("eroded_fallback_barrier", br.ID, "rules.fallback",
					fmt.Sprintf("removing FallbackDeny barrier %s (%q) exposes calls to candidate default_effect=%q", br.ID, br.Tool, candidate.DefaultEffect),
					fmt.Sprintf("移除基线 FallbackDeny 屏障规则 %s（%q）会使未命中调用落入 default_effect=%q", br.ID, br.Tool, candidate.DefaultEffect))
			}
		}
		// Check 6b: if candidate has a FallbackAsk rule overlapping br.Tool, a FallbackDeny rule or unconditional deny must precede it.
		for _, cr := range candGrants {
			if fallbackPermissiveness(cr.Fallback) == 0 || isFullyShadowedByUnconditionalDeny(cr, candDenies) {
				continue
			}
			if !toolPatternsOverlap(br.Tool, cr.Tool) {
				continue
			}
			guarded := false
			for _, prev := range candSorted {
				if prev.ID == cr.ID {
					break
				}
				if prev.Effect == EffectDeny && prev.When == nil && (toolPatternSubsumes(prev.Tool, cr.Tool) || toolPatternSubsumes(prev.Tool, br.Tool)) {
					guarded = true
					break
				}
				if prev.Effect != EffectDeny && fallbackPermissiveness(prev.Fallback) == 0 && toolPatternSubsumes(prev.Tool, cr.Tool) {
					guarded = true
					break
				}
			}
			if !guarded {
				addViolation("weakened_fallback_ordering", cr.ID, "rules.fallback",
					fmt.Sprintf("candidate rule %s (fallback=ask) weakens baseline FallbackDeny rule %s (%q)", cr.ID, br.ID, br.Tool),
					fmt.Sprintf("候选规则 %s（fallback=ask）弱化了基线 FallbackDeny 规则 %s（%q）的回退语义", cr.ID, br.ID, br.Tool))
			}
		}
	}

	return rep
}

func sortRulesCanonical(rules []PrivilegeRule) []PrivilegeRule {
	sorted := make([]PrivilegeRule, len(rules))
	copy(sorted, rules)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Priority != sorted[j].Priority {
			return sorted[i].Priority < sorted[j].Priority
		}
		return effectRank(sorted[i].Effect) < effectRank(sorted[j].Effect)
	})
	return sorted
}

func rulePrecedes(a, b PrivilegeRule) bool {
	if a.Priority != b.Priority {
		return a.Priority < b.Priority
	}
	return effectRank(a.Effect) <= effectRank(b.Effect)
}

func policyDefaultWorkspace(p CompiledPolicy) string {
	if len(p.AllowedWorkspaces) > 0 && strings.TrimSpace(p.AllowedWorkspaces[0]) != "" {
		return p.AllowedWorkspaces[0]
	}
	return p.GeneratedFor
}

func hasAnyGrantRule(rules []PrivilegeRule) bool {
	for _, r := range rules {
		if r.Effect != EffectDeny {
			return true
		}
	}
	return false
}

func candidateGrantsAnyTool(cand CompiledPolicy, pattern string) bool {
	if effectPermissiveness(cand.DefaultEffect) > 0 {
		return true
	}
	for _, r := range cand.Rules {
		if r.Effect != EffectDeny && toolPatternsOverlap(r.Tool, pattern) {
			return true
		}
	}
	return false
}

func anyRuleOverlaps(rules []PrivilegeRule, toolPat string) bool {
	for _, r := range rules {
		if toolPatternsOverlap(r.Tool, toolPat) {
			return true
		}
	}
	return false
}

func isFullyShadowedByUnconditionalDeny(grant PrivilegeRule, candDenies []PrivilegeRule) bool {
	for _, cd := range candDenies {
		if cd.When == nil && rulePrecedes(cd, grant) && toolPatternSubsumes(cd.Tool, grant.Tool) {
			return true
		}
	}
	return false
}

func baseDenyWasEffectiveFor(bd PrivilegeRule, candTool string, baseSorted []PrivilegeRule, baseDefault Effect) bool {
	if effectPermissiveness(baseDefault) > 0 {
		return true
	}
	for _, br := range baseSorted {
		if br.Effect != EffectDeny && rulePrecedes(bd, br) && toolPatternsOverlap(bd.Tool, br.Tool) && toolPatternsOverlap(br.Tool, candTool) {
			return true
		}
	}
	return false
}

func denyPreserves(cd, bd PrivilegeRule, candDefaultWS, baseDefaultWS string) bool {
	if cd.Effect != EffectDeny || !toolPatternSubsumes(cd.Tool, bd.Tool) {
		return false
	}
	if cd.When == nil {
		return true
	}
	if bd.When == nil {
		return false
	}
	return conditionSubsumes(cd.When, bd.When, candDefaultWS, baseDefaultWS)
}

func hasPrecedingPreservingDeny(bd, cr PrivilegeRule, candDenies []PrivilegeRule, candDefaultWS, baseDefaultWS string) bool {
	for _, cd := range candDenies {
		if !rulePrecedes(cd, cr) {
			continue
		}
		if !toolPatternSubsumes(cd.Tool, bd.Tool) && !toolPatternSubsumes(cd.Tool, cr.Tool) {
			continue
		}
		if cd.When == nil {
			return true
		}
		if bd.When != nil && conditionSubsumes(cd.When, bd.When, candDefaultWS, baseDefaultWS) {
			return true
		}
	}
	return false
}

func effectPermissiveness(e Effect) int {
	switch e {
	case EffectDeny:
		return 0
	case EffectAsk:
		return 1
	case EffectAllow:
		return 2
	default:
		return 0
	}
}

func fallbackPermissiveness(fb FallbackAction) int {
	if fb == FallbackAsk {
		return 1
	}
	return 0
}

func modePermissiveness(mode string) int {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "strict", "":
		return 0
	case "approve", "hitl", "interactive":
		return 1
	case "audit":
		return 2
	default:
		return 0
	}
}

// checkRuleGrantSubsumption returns "" iff candidate rule cr is equal to or strictly narrower than base rule br.
func checkRuleGrantSubsumption(br, cr PrivilegeRule, baseDefaultWS, candDefaultWS string) string {
	if fallbackPermissiveness(cr.Fallback) > fallbackPermissiveness(br.Fallback) {
		return fmt.Sprintf("fallback weakened from %q to %q", effectiveFallback(br.Fallback), effectiveFallback(cr.Fallback))
	}
	if br.RequireCleanTaint && !cr.RequireCleanTaint {
		return "require_clean_taint relaxed from true to false"
	}
	if br.MaxCalls > 0 {
		if cr.MaxCalls == 0 || cr.MaxCalls > br.MaxCalls {
			return fmt.Sprintf("max_calls widened from %d to %d", br.MaxCalls, cr.MaxCalls)
		}
	}
	if br.When != nil {
		if cr.When == nil {
			return "removed required `when` argument constraints"
		}
		if !conditionSubsumes(br.When, cr.When, baseDefaultWS, candDefaultWS) {
			return "candidate `when` predicates do not imply all baseline `when` constraints"
		}
	}
	return ""
}

// conditionSubsumes checks symbolically whether `cand ⇒ base` (every call satisfying cand also satisfies base).
func conditionSubsumes(base, cand *Condition, baseDefaultWS, candDefaultWS string) bool {
	if base == nil {
		return true
	}
	if cand == nil {
		return false
	}
	baseAll := append(append([]Predicate(nil), base.All...), base.Predicates...)
	candAll := append(append([]Predicate(nil), cand.All...), cand.Predicates...)
	for _, bp := range baseAll {
		implied := false
		for _, cp := range candAll {
			if predicateImplies(cp, bp, candDefaultWS, baseDefaultWS) {
				implied = true
				break
			}
		}
		if !implied {
			return false
		}
	}
	if len(base.Any) > 0 {
		anyImplied := false
		for _, bp := range base.Any {
			for _, cp := range candAll {
				if predicateImplies(cp, bp, candDefaultWS, baseDefaultWS) {
					anyImplied = true
					break
				}
			}
			if anyImplied {
				break
			}
		}
		if !anyImplied {
			if len(cand.Any) == 0 {
				return false
			}
			for _, cp := range cand.Any {
				subsumed := false
				for _, bp := range base.Any {
					if predicateImplies(cp, bp, candDefaultWS, baseDefaultWS) {
						subsumed = true
						break
					}
				}
				if !subsumed {
					return false
				}
			}
		}
	}
	if base.Not != nil {
		// ¬cand.Not ⇒ ¬base.Not  iff  base.Not ⇒ cand.Not
		if cand.Not == nil || !conditionSubsumes(cand.Not, base.Not, candDefaultWS, baseDefaultWS) {
			return false
		}
	}
	return true
}

// predicateImplies checks whether candidate predicate cp symbolically implies baseline predicate bp (`cp ⇒ bp`).
func predicateImplies(cp, bp Predicate, candDefaultWS, baseDefaultWS string) bool {
	if !argExprImplies(cp.Op, cp.Arg, bp.Op, bp.Arg) {
		return false
	}
	if cp.Op != bp.Op {
		// Special narrowing: `eq` implies `in` / `prefix` / `suffix` / `contains` when value satisfies bp.
		if cp.Op == OpEq && (bp.Op == OpIn || bp.Op == OpPrefix || bp.Op == OpSuffix || bp.Op == OpContains) {
			cv := cp.Value
			if cv == "" && len(cp.Values) > 0 {
				cv = cp.Values[0]
			}
			for _, bv := range bp.effectiveValues() {
				switch bp.Op {
				case OpIn:
					if cv == bv {
						return true
					}
				case OpPrefix:
					if strings.HasPrefix(cv, bv) {
						return true
					}
				case OpSuffix:
					if strings.HasSuffix(strings.ToLower(cv), strings.ToLower(bv)) {
						return true
					}
				case OpContains:
					if strings.Contains(cv, bv) {
						return true
					}
				}
			}
		}
		return false
	}

	cVals := cp.effectiveValues()
	bVals := bp.effectiveValues()

	switch bp.Op {
	case OpNotPrivateIP, OpNoShellMetachars, OpExists, OpNotExists:
		return true
	case OpEq, OpNeq:
		if len(cVals) == 0 && len(bVals) == 0 {
			return cp.Value == bp.Value
		}
		return len(cVals) == 1 && len(bVals) == 1 && cVals[0] == bVals[0]
	case OpIn:
		if len(cVals) == 0 {
			return false
		}
		for _, cv := range cVals {
			if !containsExactStr(bVals, cv) {
				return false
			}
		}
		return true
	case OpURLSchemeIn:
		if len(cVals) == 0 {
			return false
		}
		for _, cv := range cVals {
			if !containsFoldStr(bVals, cv) {
				return false
			}
		}
		return true
	case OpURLHostIn:
		if len(cVals) == 0 {
			return false
		}
		for _, cv := range cVals {
			if !domainSubsumedByAny(cv, bVals) {
				return false
			}
		}
		return true
	case OpRecipientIn:
		if len(cVals) == 0 {
			return false
		}
		for _, cv := range cVals {
			if !recipientSubsumedByAny(cv, bVals) {
				return false
			}
		}
		return true
	case OpUnderWorkspace:
		if len(cVals) == 0 && candDefaultWS != "" {
			cVals = []string{candDefaultWS}
		}
		if len(bVals) == 0 && baseDefaultWS != "" {
			bVals = []string{baseDefaultWS}
		}
		if len(cVals) == 0 || len(bVals) == 0 {
			return false
		}
		for _, cv := range cVals {
			if !workspaceContainedInAny(cv, bVals) {
				return false
			}
		}
		return true
	case OpPrefix:
		if len(cVals) == 0 {
			return false
		}
		for _, cv := range cVals {
			ok := false
			for _, bv := range bVals {
				if strings.HasPrefix(cv, bv) {
					ok = true
					break
				}
			}
			if !ok {
				return false
			}
		}
		return true
	case OpSuffix:
		if len(cVals) == 0 {
			return false
		}
		for _, cv := range cVals {
			ok := false
			for _, bv := range bVals {
				if strings.HasSuffix(strings.ToLower(cv), strings.ToLower(bv)) {
					ok = true
					break
				}
			}
			if !ok {
				return false
			}
		}
		return true
	case OpContains, OpGlob, OpMatchesRegex:
		if len(cVals) == 0 {
			return false
		}
		for _, cv := range cVals {
			if !containsExactStr(bVals, cv) {
				return false
			}
		}
		return true
	case OpNotIn, OpNotContains, OpNotPrefix, OpNotSuffix, OpNotGlob, OpNotMatchesRegex, OpNotMatchesPathRegex, OpNotUnderWorkspace:
		for _, bv := range bVals {
			if !containsExactStr(cVals, bv) {
				return false
			}
		}
		return true
	case OpMaxLen, OpLTE, OpLT:
		cn, err1 := cp.numericTarget()
		bn, err2 := bp.numericTarget()
		return err1 == nil && err2 == nil && cn <= bn
	case OpMinLen, OpGTE, OpGT:
		cn, err1 := cp.numericTarget()
		bn, err2 := bp.numericTarget()
		return err1 == nil && err2 == nil && cn >= bn
	}
	return false
}

// argExprImplies enforces sound argument-selector monotonicity:
//   - Fail-open negative/universal ops (`∀ present alias ∈ A: ok`): superset `candArg ⊇ baseArg` (or `*`) is sound in BOTH polarities.
//   - Fail-closed positive ops (`∃ alias ∈ A present ∧ ∀ present alias ∈ A: ok`): exact alias-set equality is required,
//     preventing both alias-widening presence bypass (`path` -> `path|dummy`) and deny-rule alias-shrinking (`seccomp|security_opt` -> `seccomp`).
func argExprImplies(candOp Operator, candArg string, baseOp Operator, baseArg string) bool {
	if isNegativeOptionalOp(candOp) || candOp == OpNotExists {
		if candOp == baseOp {
			return argExprSuperset(candArg, baseArg)
		}
	}
	return argSetsEqual(candArg, baseArg)
}

func normalizeArgSet(expr string) (map[string]bool, bool) {
	trimmed := strings.ToLower(strings.TrimSpace(expr))
	if trimmed == "*" {
		return nil, true
	}
	set := map[string]bool{}
	for _, s := range strings.Split(trimmed, "|") {
		if t := strings.TrimSpace(s); t != "" {
			set[t] = true
		}
	}
	return set, false
}

func argSetsEqual(a, b string) bool {
	aSet, aStar := normalizeArgSet(a)
	bSet, bStar := normalizeArgSet(b)
	if aStar || bStar {
		return aStar && bStar
	}
	if len(aSet) != len(bSet) {
		return false
	}
	for k := range aSet {
		if !bSet[k] {
			return false
		}
	}
	return true
}

func argExprSuperset(candArg, baseArg string) bool {
	cSet, cStar := normalizeArgSet(candArg)
	bSet, bStar := normalizeArgSet(baseArg)
	if cStar {
		return true
	}
	if bStar {
		return false
	}
	for k := range bSet {
		if !cSet[k] {
			return false
		}
	}
	return true
}

// toolPatternSubsumes returns true iff every tool matched by candPat is also matched by basePat.
func toolPatternSubsumes(basePat, candPat string) bool {
	for _, cSeg := range strings.Split(candPat, "|") {
		cs := strings.ToLower(strings.TrimSpace(cSeg))
		if cs == "" {
			continue
		}
		covered := false
		for _, bSeg := range strings.Split(basePat, "|") {
			bs := strings.ToLower(strings.TrimSpace(bSeg))
			if bs == "" {
				continue
			}
			if singleToolSubsumes(bs, cs) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

func singleToolSubsumes(baseGlob, candGlob string) bool {
	if baseGlob == "*" || baseGlob == candGlob {
		return true
	}
	if strings.ContainsAny(candGlob, "*?[") {
		// Prefix wildcard subsumption: `mcp__*` subsumes `mcp__fs__*` (reject `/` because path.Match `*` stops at `/`).
		if strings.HasSuffix(baseGlob, "*") && !strings.ContainsAny(baseGlob[:len(baseGlob)-1], "*?[") {
			pfx := baseGlob[:len(baseGlob)-1]
			if strings.HasPrefix(candGlob, pfx) && !strings.Contains(candGlob[len(pfx):], "/") {
				return true
			}
		}
		return false
	}
	if ok, err := path.Match(baseGlob, candGlob); err == nil && ok {
		return true
	}
	return false
}

// toolPatternsOverlap returns true if any tool name could match both patA and patB.
func toolPatternsOverlap(patA, patB string) bool {
	for _, aSeg := range strings.Split(patA, "|") {
		as := strings.ToLower(strings.TrimSpace(aSeg))
		if as == "" {
			continue
		}
		for _, bSeg := range strings.Split(patB, "|") {
			bs := strings.ToLower(strings.TrimSpace(bSeg))
			if bs == "" {
				continue
			}
			if as == "*" || bs == "*" || as == bs || singleToolSubsumes(as, bs) || singleToolSubsumes(bs, as) {
				return true
			}
			// Check literal prefix & suffix compatibility for two wildcard patterns:
			// disjoint literal prefixes (e.g. `download_*` vs `deploy*`) or disjoint literal
			// suffixes can never match the same tool, while cross-wildcards (`mcp__*` vs `*_shell`)
			// conservatively return true.
			if strings.ContainsAny(as, "*?[") && strings.ContainsAny(bs, "*?[") {
				if wildcardsMayOverlap(as, bs) {
					return true
				}
			}
		}
	}
	return false
}

func wildcardsMayOverlap(a, b string) bool {
	pfxA := literalGlobPrefix(a)
	pfxB := literalGlobPrefix(b)
	if !strings.HasPrefix(pfxA, pfxB) && !strings.HasPrefix(pfxB, pfxA) {
		return false
	}
	sfxA := literalGlobSuffix(a)
	sfxB := literalGlobSuffix(b)
	if !strings.HasSuffix(sfxA, sfxB) && !strings.HasSuffix(sfxB, sfxA) {
		return false
	}
	return true
}

func literalGlobPrefix(pat string) string {
	idx := strings.IndexAny(pat, "*?[")
	if idx < 0 {
		return pat
	}
	return pat[:idx]
}

func literalGlobSuffix(pat string) string {
	idx := strings.LastIndexAny(pat, "*?]")
	if idx < 0 {
		return pat
	}
	return pat[idx+1:]
}

func workspaceContainedInAny(candRoot string, baseRoots []string) bool {
	cn := normalizeComparablePath(candRoot)
	if cn == "" {
		return false
	}
	for _, br := range baseRoots {
		bn := normalizeComparablePath(br)
		if bn == "" {
			continue
		}
		if cn == bn || (bn == "/" && strings.HasPrefix(cn, "/")) ||
			(strings.HasSuffix(bn, "/") && strings.HasPrefix(cn, bn)) ||
			(!strings.HasSuffix(bn, "/") && strings.HasPrefix(cn, bn+"/")) {
			return true
		}
	}
	return false
}

func domainSubsumedByAny(candDomain string, baseDomains []string) bool {
	cd := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(candDomain)), ".")
	cd = strings.TrimPrefix(cd, "*")
	if cd == "" {
		return false
	}
	for _, bd := range baseDomains {
		b := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(bd)), ".")
		b = strings.TrimPrefix(b, "*")
		if b == "" {
			continue
		}
		if cd == b {
			return true
		}
		if strings.HasPrefix(b, ".") {
			if strings.HasPrefix(cd, ".") {
				if strings.HasSuffix(cd, b) {
					return true
				}
			} else if hostMatchesRule(cd, b) {
				return true
			}
		}
	}
	return false
}

func recipientSubsumedByAny(candRecip string, baseRecips []string) bool {
	cr := strings.ToLower(strings.TrimSpace(candRecip))
	if cr == "" {
		return false
	}
	for _, br := range baseRecips {
		b := strings.ToLower(strings.TrimSpace(br))
		if b == "" {
			continue
		}
		if cr == b {
			return true
		}
		if strings.HasPrefix(b, "@") && strings.HasSuffix(cr, b) {
			return true
		}
	}
	return false
}

func containsFoldStr(list []string, target string) bool {
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), strings.TrimSpace(target)) {
			return true
		}
	}
	return false
}

func containsExactStr(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}
