package privpolicy

import (
	"fmt"
	"math"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// RuleCode is the canonical Tricut runtime rule ID emitted for Progent privilege policy denials.
const RuleCode = "TRICUT-RT-025"

// EvalContext holds the runtime inputs for a single deterministic privilege decision.
type EvalContext struct {
	Tool      string
	Arguments map[string]any
	Tainted   bool // True when session IFC/taint has ingested untrusted or confidential data
	DryRun    bool // True when simulating (does not mutate call-quota counters)
}

// Decision is the deterministic verdict returned by Evaluator.Evaluate.
type Decision struct {
	Allowed       bool   `json:"allowed"`
	NeedsApproval bool   `json:"needs_approval,omitempty"`
	Effect        Effect `json:"effect"`
	Code          string `json:"code,omitempty"`
	RuleID        string `json:"rule_id,omitempty"`
	FailedArg     string `json:"failed_arg,omitempty"`
	FailedOp      string `json:"failed_op,omitempty"`
	Reason        string `json:"reason"`
}

// Evaluator is a thread-safe, pre-compiled Progent-style programmable privilege evaluator.
type Evaluator struct {
	mu           sync.Mutex
	policy       CompiledPolicy
	sortedRules  []PrivilegeRule
	regexCache   map[string]*regexp.Regexp
	callCounts   map[string]int
	callDeltas   map[string]int
	workspaceDir string
}

// NewEvaluator validates and compiles pol into a zero-allocation-hot-path runtime Evaluator.
func NewEvaluator(pol CompiledPolicy) (*Evaluator, error) {
	if pol.Schema == "" {
		pol.Schema = SchemaVersion
	}
	if pol.DefaultEffect == "" {
		pol.DefaultEffect = EffectDeny
	}
	if err := pol.Validate(); err != nil {
		return nil, err
	}

	sorted := make([]PrivilegeRule, len(pol.Rules))
	copy(sorted, pol.Rules)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Priority != sorted[j].Priority {
			return sorted[i].Priority < sorted[j].Priority
		}
		ri, rj := effectRank(sorted[i].Effect), effectRank(sorted[j].Effect)
		if ri != rj {
			return ri < rj
		}
		return sorted[i].ID < sorted[j].ID
	})

	reCache := make(map[string]*regexp.Regexp)
	for _, r := range sorted {
		if r.When != nil {
			if err := precompileConditionRegexes(r.When, reCache); err != nil {
				return nil, err
			}
		}
	}

	ws := ""
	if len(pol.AllowedWorkspaces) > 0 {
		ws = normalizeComparablePath(pol.AllowedWorkspaces[0])
	} else if strings.TrimSpace(pol.GeneratedFor) != "" {
		ws = normalizeComparablePath(pol.GeneratedFor)
	}

	return &Evaluator{
		policy:       pol,
		sortedRules:  sorted,
		regexCache:   reCache,
		callCounts:   make(map[string]int),
		callDeltas:   make(map[string]int),
		workspaceDir: ws,
	}, nil
}

func effectRank(e Effect) int {
	switch e {
	case EffectDeny:
		return 0
	case EffectAsk:
		return 1
	default:
		return 2
	}
}

func precompileConditionRegexes(c *Condition, cache map[string]*regexp.Regexp) error {
	if c == nil {
		return nil
	}
	compileList := func(preds []Predicate) error {
		for _, p := range preds {
			if p.Op == OpMatchesRegex || p.Op == OpNotMatchesRegex || p.Op == OpNotMatchesPathRegex {
				for _, pat := range p.effectiveValues() {
					if _, ok := cache[pat]; !ok {
						re, err := regexp.Compile(pat)
						if err != nil {
							return err
						}
						cache[pat] = re
					}
				}
			}
		}
		return nil
	}
	if err := compileList(c.All); err != nil {
		return err
	}
	if err := compileList(c.Predicates); err != nil {
		return err
	}
	if err := compileList(c.Any); err != nil {
		return err
	}
	return precompileConditionRegexes(c.Not, cache)
}

// Policy returns a copy of the active compiled policy.
func (e *Evaluator) Policy() CompiledPolicy {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.policy
}

// ExportCallCounts returns a snapshot of per-rule invocation counters for cross-turn hook persistence.
func (e *Evaluator) ExportCallCounts() map[string]int {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.callCounts) == 0 {
		return nil
	}
	out := make(map[string]int, len(e.callCounts))
	for k, v := range e.callCounts {
		if v > 0 {
			out[k] = v
		}
	}
	return out
}

// ImportCallCounts hydrates per-rule invocation counters monotonically (keeping max per rule ID).
func (e *Evaluator) ImportCallCounts(counts map[string]int) {
	if len(counts) == 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for k, v := range counts {
		if v > e.callCounts[k] {
			e.callCounts[k] = v
		}
	}
}

// ExportCallDeltas returns per-rule call increments recorded during this Evaluator instance's
// lifetime (for additive lock-safe merging across parallel short-lived IDE hook processes).
func (e *Evaluator) ExportCallDeltas() map[string]int {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.callDeltas) == 0 {
		return nil
	}
	out := make(map[string]int, len(e.callDeltas))
	for k, v := range e.callDeltas {
		if v > 0 {
			out[k] = v
		}
	}
	return out
}

// RecordRuleCall increments a rule's session call counter after downstream proxy/hook
// guards have approved the call (paired with EvalContext.DryRun: true during pre-checks).
func (e *Evaluator) RecordRuleCall(ruleID string) {
	if strings.TrimSpace(ruleID) == "" {
		return
	}
	e.mu.Lock()
	e.callCounts[ruleID]++
	e.callDeltas[ruleID]++
	e.mu.Unlock()
}

// ApplyMonotonicUpdate atomically replaces the live policy ONLY if candidate is strictly equal
// to or narrower than the current policy (when MonotonicLock is true). Holds e.mu across
// check-and-swap to prevent TOCTOU races and carries over call counters across rule renames.
func (e *Evaluator) ApplyMonotonicUpdate(candidate CompiledPolicy) (MonotonicReport, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	base := e.policy
	if err := candidate.Validate(); err != nil {
		return MonotonicReport{}, err
	}
	rep := CheckMonotonicNarrowing(base, candidate)
	if base.MonotonicLock && !rep.IsMonotonic {
		return rep, fmt.Errorf("monotonic confinement violation (%s): %d privilege widening attempt(s) rejected", RuleCode, len(rep.Violations))
	}
	nextEval, err := NewEvaluator(candidate)
	if err != nil {
		return rep, err
	}
	// Preserve quota counters across rule ID renames by inheriting max count from any
	// overlapping baseline rule (prevents quota-reset via live rename).
	carried := make(map[string]int, len(nextEval.sortedRules))
	for _, nr := range nextEval.sortedRules {
		maxCount := e.callCounts[nr.ID]
		for _, br := range e.sortedRules {
			if br.Effect != EffectDeny && toolPatternsOverlap(br.Tool, nr.Tool) {
				if c := e.callCounts[br.ID]; c > maxCount {
					maxCount = c
				}
			}
		}
		if maxCount > 0 {
			carried[nr.ID] = maxCount
		}
	}
	e.policy = nextEval.policy
	e.sortedRules = nextEval.sortedRules
	e.regexCache = nextEval.regexCache
	e.workspaceDir = nextEval.workspaceDir
	e.callCounts = carried
	return rep, nil
}

type ruleFailure struct {
	rule     PrivilegeRule
	fallback FallbackAction
	arg      string
	op       string
	reason   string
}

// Evaluate computes the deterministic Progent privilege decision for ctx.
func (e *Evaluator) Evaluate(ctx EvalContext) Decision {
	e.mu.Lock()
	defer e.mu.Unlock()

	toolName := strings.TrimSpace(ctx.Tool)
	var firstFail *ruleFailure

	for _, rule := range e.sortedRules {
		if !matchToolPattern(rule.Tool, toolName) {
			continue
		}

		if rule.Effect == EffectDeny {
			if rule.When == nil {
				reason := rule.Rationale
				if reason == "" {
					reason = fmt.Sprintf("tool %q denied unconditionally by privilege rule %s", toolName, rule.ID)
				}
				return Decision{
					Allowed: false,
					Effect:  EffectDeny,
					Code:    RuleCode,
					RuleID:  rule.ID,
					Reason:  reason,
				}
			}
			ok, _, _, _ := e.evalCondition(rule.When, ctx.Arguments, true)
			if ok {
				reason := rule.Rationale
				if reason == "" {
					reason = fmt.Sprintf("tool %q matched deny condition of privilege rule %s", toolName, rule.ID)
				}
				return Decision{
					Allowed: false,
					Effect:  EffectDeny,
					Code:    RuleCode,
					RuleID:  rule.ID,
					Reason:  reason,
				}
			}
			continue
		}

		// Allow or Ask rule: check IFC taint precondition, session quota, and symbolic argument predicates.
		if rule.RequireCleanTaint && ctx.Tainted {
			if firstFail == nil {
				firstFail = &ruleFailure{
					rule:     rule,
					fallback: effectiveFallback(rule.Fallback),
					arg:      "$session.taint",
					op:       "require_clean_taint",
					reason:   fmt.Sprintf("rule %s blocks tainted invocation of %q (IFC/FIDES clean-taint precondition violated)", rule.ID, toolName),
				}
			}
			continue
		}
		if rule.MaxCalls > 0 && e.callCounts[rule.ID] >= rule.MaxCalls {
			if firstFail == nil {
				firstFail = &ruleFailure{
					rule:     rule,
					fallback: FallbackDeny,
					arg:      "$session.quota",
					op:       "max_calls",
					reason:   fmt.Sprintf("rule %s call quota exhausted for %q (%d/%d calls)", rule.ID, toolName, e.callCounts[rule.ID], rule.MaxCalls),
				}
			}
			continue
		}
		if rule.When != nil {
			ok, failArg, failOp, detail := e.evalCondition(rule.When, ctx.Arguments, false)
			if !ok {
				if firstFail == nil {
					firstFail = &ruleFailure{
						rule:     rule,
						fallback: effectiveFallback(rule.Fallback),
						arg:      failArg,
						op:       failOp,
						reason:   fmt.Sprintf("rule %s predicate %s(%s) failed for tool %q: %s", rule.ID, failOp, failArg, toolName, detail),
					}
				}
				continue
			}
		}

		// Matched allow or ask rule cleanly!
		if rule.Effect == EffectAsk {
			return Decision{
				Allowed:       false,
				NeedsApproval: true,
				Effect:        EffectAsk,
				Code:          RuleCode,
				RuleID:        rule.ID,
				Reason:        fmt.Sprintf("rule %s requires human approval before executing %q", rule.ID, toolName),
			}
		}
		if !ctx.DryRun {
			e.callCounts[rule.ID]++
			e.callDeltas[rule.ID]++
		}
		return Decision{
			Allowed: true,
			Effect:  EffectAllow,
			RuleID:  rule.ID,
			Reason:  fmt.Sprintf("allowed by privilege rule %s", rule.ID),
		}
	}

	if firstFail != nil {
		if firstFail.fallback == FallbackAsk {
			return Decision{
				Allowed:       false,
				NeedsApproval: true,
				Effect:        EffectAsk,
				Code:          RuleCode,
				RuleID:        firstFail.rule.ID,
				FailedArg:     firstFail.arg,
				FailedOp:      firstFail.op,
				Reason:        firstFail.reason + " (escalated to HITL approval via Progent fallback=ask)",
			}
		}
		return Decision{
			Allowed:   false,
			Effect:    EffectDeny,
			Code:      RuleCode,
			RuleID:    firstFail.rule.ID,
			FailedArg: firstFail.arg,
			FailedOp:  firstFail.op,
			Reason:    firstFail.reason,
		}
	}

	switch e.policy.DefaultEffect {
	case EffectAllow:
		return Decision{
			Allowed: true,
			Effect:  EffectAllow,
			Reason:  fmt.Sprintf("no explicit rule matched %q; permitted by default_effect=allow", toolName),
		}
	case EffectAsk:
		return Decision{
			Allowed:       false,
			NeedsApproval: true,
			Effect:        EffectAsk,
			Code:          RuleCode,
			Reason:        fmt.Sprintf("no explicit rule matched %q; escalated by default_effect=ask", toolName),
		}
	default:
		return Decision{
			Allowed: false,
			Effect:  EffectDeny,
			Code:    RuleCode,
			Reason:  fmt.Sprintf("tool %q denied by fail-closed default_effect=deny (least-privilege boundary)", toolName),
		}
	}
}

func effectiveFallback(fb FallbackAction) FallbackAction {
	if fb == FallbackAsk {
		return FallbackAsk
	}
	return FallbackDeny
}

// matchToolPattern matches pipe-separated exact names or `*`/`?` globs case-insensitively.
func matchToolPattern(pattern, tool string) bool {
	toolLow := strings.ToLower(strings.TrimSpace(tool))
	if toolLow == "" {
		return false
	}
	for _, seg := range strings.Split(pattern, "|") {
		p := strings.ToLower(strings.TrimSpace(seg))
		if p == "" {
			continue
		}
		if p == "*" || p == toolLow {
			return true
		}
		if strings.ContainsAny(p, "*?[") {
			if ok, err := path.Match(p, toolLow); err == nil && ok {
				return true
			}
		}
	}
	return false
}

// evalCondition evaluates a Condition tree with polarity awareness:
//   - denyPolarity == false (allow/ask rule): every resolved alias/element must pass (universal ∀),
//     and arg-limit errors fail closed (false -> blocked).
//   - denyPolarity == true (deny rule or inside negated condition): ANY matching alias/element triggers
//     the predicate (existential ∃), and arg-limit errors fail closed (true -> denied).
//
// Entering `c.Not` flips polarity so `deny(Not(All(no_shell_metachars)))` enforces universal ∀ inside Not!
func (e *Evaluator) evalCondition(c *Condition, args map[string]any, denyPolarity bool) (bool, string, string, string) {
	if c == nil {
		return true, "", "", ""
	}
	allPreds := make([]Predicate, 0, len(c.All)+len(c.Predicates))
	allPreds = append(allPreds, c.All...)
	allPreds = append(allPreds, c.Predicates...)
	for _, pred := range allPreds {
		ok, detail := e.evalPredicate(pred, args, denyPolarity)
		if !ok {
			return false, pred.Arg, string(pred.Op), detail
		}
	}
	if len(c.Any) > 0 {
		anyMatched := false
		lastDetail := ""
		for _, pred := range c.Any {
			ok, detail := e.evalPredicate(pred, args, denyPolarity)
			if ok {
				anyMatched = true
				break
			}
			lastDetail = detail
		}
		if !anyMatched {
			return false, c.Any[0].Arg, string(c.Any[0].Op), "none of any-predicates satisfied (" + lastDetail + ")"
		}
	}
	if c.Not != nil {
		innerOK, _, _, _ := e.evalCondition(c.Not, args, !denyPolarity)
		if innerOK {
			return false, "*", "not", "negated condition matched"
		}
	}
	return true, "", "", ""
}

func (e *Evaluator) evalPredicate(pred Predicate, args map[string]any, denyPolarity bool) (bool, string) {
	vals, found, resolveErr := resolveArgValues(args, pred.Arg)
	if resolveErr != nil {
		// Fail-closed in BOTH polarities: deny rules fire (true), allow rules reject (false).
		return denyPolarity, resolveErr.Error()
	}

	switch pred.Op {
	case OpExists:
		if found && len(vals) > 0 {
			return true, ""
		}
		return false, fmt.Sprintf("required argument %q is missing", pred.Arg)
	case OpNotExists:
		if !found || len(vals) == 0 {
			return true, ""
		}
		return false, fmt.Sprintf("forbidden argument %q is present", pred.Arg)
	}

	if !found || len(vals) == 0 {
		if isNegativeOptionalOp(pred.Op) {
			return true, ""
		}
		return false, fmt.Sprintf("argument %q missing (fail-closed for %s)", pred.Arg, pred.Op)
	}

	if denyPolarity {
		lastDetail := ""
		for _, rawVal := range vals {
			ok, detail := e.evalSingleValue(pred, rawVal)
			if ok {
				return true, ""
			}
			lastDetail = detail
		}
		return false, lastDetail
	}

	for _, rawVal := range vals {
		if ok, detail := e.evalSingleValue(pred, rawVal); !ok {
			return false, detail
		}
	}
	return true, ""
}

func isNegativeOptionalOp(op Operator) bool {
	switch op {
	case OpNeq, OpNotIn, OpNotPrefix, OpNotSuffix, OpNotContains, OpNotGlob,
		OpNotMatchesRegex, OpNotMatchesPathRegex, OpNotUnderWorkspace, OpNotPrivateIP, OpNoShellMetachars,
		OpMaxLen:
		return true
	default:
		return false
	}
}

func (e *Evaluator) evalSingleValue(pred Predicate, raw any) (bool, string) {
	if isStrictStringOp(pred.Op) {
		if _, ok := raw.(string); !ok {
			return false, fmt.Sprintf("operator %s requires string argument (got %T)", pred.Op, raw)
		}
	}
	s := stringifyArg(raw)
	vals := pred.effectiveValues()

	switch pred.Op {
	case OpEq:
		want := pred.Value
		if want == "" && len(vals) > 0 {
			want = vals[0]
		}
		if s == want {
			return true, ""
		}
		return false, fmt.Sprintf("%q != %q", s, want)
	case OpNeq:
		forbid := pred.Value
		if forbid == "" && len(vals) > 0 {
			forbid = vals[0]
		}
		if !strings.EqualFold(strings.TrimSpace(s), strings.TrimSpace(forbid)) {
			return true, ""
		}
		return false, fmt.Sprintf("value %q equals forbidden %q", s, forbid)
	case OpIn:
		for _, cand := range vals {
			if s == cand {
				return true, ""
			}
		}
		return false, fmt.Sprintf("%q not in allowed set %v", s, vals)
	case OpNotIn:
		for _, cand := range vals {
			if strings.EqualFold(strings.TrimSpace(s), strings.TrimSpace(cand)) {
				return false, fmt.Sprintf("%q is in forbidden set", s)
			}
		}
		return true, ""
	case OpPrefix:
		for _, pfx := range vals {
			if strings.HasPrefix(s, pfx) {
				return true, ""
			}
		}
		return false, fmt.Sprintf("%q does not match allowed prefix %v", truncateForMsg(s), vals)
	case OpNotPrefix:
		for _, pfx := range vals {
			if strings.HasPrefix(s, pfx) {
				return false, fmt.Sprintf("%q starts with forbidden prefix %q", truncateForMsg(s), pfx)
			}
		}
		return true, ""
	case OpSuffix:
		low := strings.ToLower(s)
		for _, sfx := range vals {
			if strings.HasSuffix(low, strings.ToLower(sfx)) {
				return true, ""
			}
		}
		return false, fmt.Sprintf("%q does not end with allowed suffix %v", truncateForMsg(s), vals)
	case OpNotSuffix:
		low := strings.ToLower(s)
		for _, sfx := range vals {
			if strings.HasSuffix(low, strings.ToLower(sfx)) {
				return false, fmt.Sprintf("%q ends with forbidden suffix %q", truncateForMsg(s), sfx)
			}
		}
		return true, ""
	case OpContains:
		for _, sub := range vals {
			if strings.Contains(s, sub) {
				return true, ""
			}
		}
		return false, fmt.Sprintf("%q does not contain required substring", truncateForMsg(s))
	case OpNotContains:
		low := strings.ToLower(s)
		for _, sub := range vals {
			if strings.Contains(low, strings.ToLower(sub)) {
				return false, fmt.Sprintf("%q contains forbidden substring %q", truncateForMsg(s), sub)
			}
		}
		return true, ""
	case OpGlob:
		norm := filepath.ToSlash(strings.ReplaceAll(s, `\`, "/"))
		for _, g := range vals {
			if matchSlashGlob(g, norm) {
				return true, ""
			}
		}
		return false, fmt.Sprintf("%q does not match allowed glob %v", truncateForMsg(s), vals)
	case OpNotGlob:
		norm := filepath.ToSlash(strings.ReplaceAll(s, `\`, "/"))
		for _, g := range vals {
			if matchSlashGlob(g, norm) {
				return false, fmt.Sprintf("%q matched forbidden glob %q", truncateForMsg(s), g)
			}
		}
		return true, ""
	case OpMatchesRegex:
		for _, pat := range vals {
			if re := e.regexCache[pat]; re != nil && re.MatchString(s) {
				return true, ""
			}
		}
		return false, fmt.Sprintf("%q failed required regex %v", truncateForMsg(s), vals)
	case OpNotMatchesRegex:
		for _, pat := range vals {
			if re := e.regexCache[pat]; re != nil && re.MatchString(s) {
				return false, fmt.Sprintf("%q matched forbidden pattern %q", truncateForMsg(s), pat)
			}
		}
		return true, ""
	case OpNotMatchesPathRegex:
		canon, err := canonicalizePathForRegex(s)
		if err != nil {
			return false, err.Error()
		}
		for _, pat := range vals {
			if re := e.regexCache[pat]; re != nil {
				if re.MatchString(s) || re.MatchString(canon) {
					return false, fmt.Sprintf("path %q matched forbidden pattern %q", truncateForMsg(canon), pat)
				}
			}
		}
		return true, ""
	case OpUnderWorkspace:
		roots := vals
		if len(roots) == 0 && e.workspaceDir != "" {
			roots = []string{e.workspaceDir}
		}
		if ok, detail := checkPathUnderWorkspace(s, roots, e.workspaceDir); !ok {
			return false, detail
		}
		return true, ""
	case OpNotUnderWorkspace:
		if ok, _ := checkPathUnderWorkspace(s, vals, e.workspaceDir); ok {
			return false, fmt.Sprintf("path %q lies inside forbidden root %v", truncateForMsg(s), vals)
		}
		return true, ""
	case OpURLSchemeIn:
		u, err := parseStrictURL(s)
		if err != nil {
			return false, err.Error()
		}
		scheme := strings.ToLower(u.Scheme)
		for _, allowed := range vals {
			if scheme == strings.ToLower(strings.TrimSuffix(strings.TrimSpace(allowed), ":")) {
				return true, ""
			}
		}
		return false, fmt.Sprintf("URL scheme %q not in allowed schemes %v", scheme, vals)
	case OpURLHostIn:
		u, err := parseStrictURL(s)
		if err != nil {
			return false, err.Error()
		}
		host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		if host == "" {
			return false, "URL missing hostname"
		}
		for _, allowed := range vals {
			if hostMatchesRule(host, allowed) {
				return true, ""
			}
		}
		return false, fmt.Sprintf("URL host %q not in allowlist %v", host, vals)
	case OpNotPrivateIP:
		if bad, reason := isPrivateOrMetadataTarget(s); bad {
			return false, reason
		}
		return true, ""
	case OpRecipientIn:
		if ok, reason := matchStrictRecipients(s, vals); !ok {
			return false, reason
		}
		return true, ""
	case OpMaxLen:
		lim, err := pred.numericTarget()
		if err != nil {
			return false, err.Error()
		}
		if float64(len(s)) <= lim {
			return true, ""
		}
		return false, fmt.Sprintf("length %d exceeds max_len %.0f", len(s), lim)
	case OpMinLen:
		lim, err := pred.numericTarget()
		if err != nil {
			return false, err.Error()
		}
		if float64(len(s)) >= lim {
			return true, ""
		}
		return false, fmt.Sprintf("length %d below min_len %.0f", len(s), lim)
	case OpLT, OpLTE, OpGT, OpGTE:
		target, err := pred.numericTarget()
		if err != nil {
			return false, err.Error()
		}
		got, err := toFloat64(raw)
		if err != nil {
			return false, fmt.Sprintf("argument is not numeric (%q)", truncateForMsg(s))
		}
		switch pred.Op {
		case OpLT:
			if got < target {
				return true, ""
			}
			return false, fmt.Sprintf("%.4g >= %.4g", got, target)
		case OpLTE:
			if got <= target {
				return true, ""
			}
			return false, fmt.Sprintf("%.4g > %.4g", got, target)
		case OpGT:
			if got > target {
				return true, ""
			}
			return false, fmt.Sprintf("%.4g <= %.4g", got, target)
		case OpGTE:
			if got >= target {
				return true, ""
			}
			return false, fmt.Sprintf("%.4g < %.4g", got, target)
		}
	case OpNoShellMetachars:
		if ch, bad := findForbiddenShellMetachar(s); bad {
			return false, fmt.Sprintf("contains forbidden shell metacharacter %q", ch)
		}
		return true, ""
	}
	return false, fmt.Sprintf("unhandled operator %q", pred.Op)
}

func (p Predicate) numericTarget() (float64, error) {
	if p.Number != nil {
		return *p.Number, nil
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(p.Value), 64)
	if err != nil {
		return 0, fmt.Errorf("invalid numeric bound %q", p.Value)
	}
	return v, nil
}

func isStrictStringOp(op Operator) bool {
	switch op {
	case OpUnderWorkspace, OpNotUnderWorkspace, OpNotMatchesPathRegex,
		OpURLSchemeIn, OpURLHostIn, OpNotPrivateIP,
		OpNoShellMetachars, OpRecipientIn:
		return true
	default:
		return false
	}
}

const (
	maxArgDepth  = 8
	maxArgLeaves = 256
)

func resolveArgValues(args map[string]any, expr string) ([]any, bool, error) {
	if len(args) == 0 {
		return nil, false, nil
	}
	expr = strings.TrimSpace(expr)
	if expr == "*" {
		var flat []any
		if err := collectLeafValues(args, 0, &flat); err != nil {
			return nil, false, err
		}
		return flat, len(flat) > 0, nil
	}
	var out []any
	found := false
	for _, alias := range strings.Split(expr, "|") {
		alias = strings.TrimSpace(alias)
		if alias == "" {
			continue
		}
		matched := lookupDotPathAll(args, alias)
		if len(matched) > 0 {
			found = true
			for _, v := range matched {
				if err := flattenResolvedValue(v, 0, &out); err != nil {
					return nil, false, err
				}
			}
		}
	}
	return out, found, nil
}

// lookupDotPathAll collects ALL case-insensitively matching keys at every segment
// in deterministic sorted order so differently-cased duplicate keys (e.g. `path` + `PATH`)
// can never shadow each other.
func lookupDotPathAll(m map[string]any, dotPath string) []any {
	parts := strings.Split(dotPath, ".")
	current := []any{m}
	for _, seg := range parts {
		var next []any
		for _, node := range current {
			cm, ok := node.(map[string]any)
			if !ok {
				continue
			}
			keys := make([]string, 0, len(cm))
			for k := range cm {
				if strings.EqualFold(k, seg) {
					keys = append(keys, k)
				}
			}
			sort.Strings(keys)
			for _, k := range keys {
				next = append(next, cm[k])
			}
		}
		if len(next) == 0 {
			return nil
		}
		current = next
	}
	return current
}

func flattenResolvedValue(v any, depth int, out *[]any) error {
	if depth > maxArgDepth {
		return fmt.Errorf("argument nesting exceeds maximum depth %d (fail-closed)", maxArgDepth)
	}
	if len(*out) >= maxArgLeaves {
		return fmt.Errorf("argument leaf count exceeds maximum %d (fail-closed)", maxArgLeaves)
	}
	switch x := v.(type) {
	case []any:
		for _, elem := range x {
			if err := flattenResolvedValue(elem, depth+1, out); err != nil {
				return err
			}
		}
	case []string:
		for _, elem := range x {
			if len(*out) >= maxArgLeaves {
				return fmt.Errorf("argument leaf count exceeds maximum %d (fail-closed)", maxArgLeaves)
			}
			*out = append(*out, elem)
		}
	default:
		*out = append(*out, v)
	}
	return nil
}

func collectLeafValues(v any, depth int, out *[]any) error {
	if depth > maxArgDepth {
		return fmt.Errorf("argument nesting exceeds maximum depth %d (fail-closed)", maxArgDepth)
	}
	if v == nil {
		return nil
	}
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if err := collectLeafValues(x[k], depth+1, out); err != nil {
				return err
			}
		}
	case []any:
		for _, elem := range x {
			if err := collectLeafValues(elem, depth+1, out); err != nil {
				return err
			}
		}
	case []string:
		for _, elem := range x {
			if len(*out) >= maxArgLeaves {
				return fmt.Errorf("argument leaf count exceeds maximum %d (fail-closed)", maxArgLeaves)
			}
			*out = append(*out, elem)
		}
	default:
		if len(*out) >= maxArgLeaves {
			return fmt.Errorf("argument leaf count exceeds maximum %d (fail-closed)", maxArgLeaves)
		}
		*out = append(*out, x)
	}
	return nil
}

func stringifyArg(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case bool:
		return strconv.FormatBool(x)
	default:
		return fmt.Sprintf("%v", v)
	}
}

func toFloat64(v any) (float64, error) {
	var f float64
	switch x := v.(type) {
	case float64:
		f = x
	case float32:
		f = float64(x)
	case int:
		f = float64(x)
	case int64:
		f = float64(x)
	case string:
		parsed, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		if err != nil {
			return 0, err
		}
		f = parsed
	default:
		return 0, fmt.Errorf("not numeric")
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, fmt.Errorf("non-finite numeric value")
	}
	return f, nil
}

func parseStrictURL(raw string) (*url.URL, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, fmt.Errorf("empty URL")
	}
	for _, r := range s {
		if r <= 0x20 || r == 0x7f || r == '\\' {
			return nil, fmt.Errorf("URL %q contains forbidden whitespace, control char, or backslash", truncateForMsg(s))
		}
	}
	if !strings.Contains(s, "://") {
		return nil, fmt.Errorf("URL %q missing canonical scheme:// authority delimiter", truncateForMsg(s))
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" || u.Opaque != "" {
		return nil, fmt.Errorf("invalid URL %q", truncateForMsg(s))
	}
	if u.User != nil {
		return nil, fmt.Errorf("URL %q with embedded userinfo (@) rejected fail-closed", truncateForMsg(s))
	}
	if strings.TrimSpace(u.Hostname()) == "" {
		return nil, fmt.Errorf("URL %q missing hostname", truncateForMsg(s))
	}
	return u, nil
}

func matchStrictRecipients(raw string, allowedList []string) (bool, string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false, "empty recipient rejected fail-closed"
	}
	if strings.ContainsAny(s, "\r\n\x00") {
		return false, "recipient contains forbidden header/control characters"
	}
	if strings.HasPrefix(s, "#") && !strings.ContainsAny(s, ",; \t@") {
		low := strings.ToLower(s)
		for _, al := range allowedList {
			if strings.ToLower(strings.TrimSpace(al)) == low {
				return true, ""
			}
		}
		return false, fmt.Sprintf("channel recipient %q not in allowed recipients %v", truncateForMsg(s), allowedList)
	}
	addrs, err := mail.ParseAddressList(s)
	if err != nil || len(addrs) == 0 {
		return false, fmt.Sprintf("invalid email recipient list %q rejected fail-closed", truncateForMsg(s))
	}
	for _, a := range addrs {
		em := strings.ToLower(strings.TrimSpace(a.Address))
		if em == "" || strings.Count(em, "@") != 1 {
			return false, fmt.Sprintf("malformed recipient address %q rejected", truncateForMsg(a.Address))
		}
		matched := false
		for _, allowed := range allowedList {
			al := strings.ToLower(strings.TrimSpace(allowed))
			if al == "" {
				continue
			}
			if strings.HasPrefix(al, "@") {
				if strings.HasSuffix(em, al) && len(em) > len(al) {
					matched = true
					break
				}
			} else if em == al {
				matched = true
				break
			}
		}
		if !matched {
			return false, fmt.Sprintf("recipient %q not in allowed recipients %v", truncateForMsg(em), allowedList)
		}
	}
	return true, ""
}

func hostMatchesRule(host, rule string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	r := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rule)), ".")
	if h == "" || r == "" {
		return false
	}
	if strings.HasPrefix(r, "*.") {
		r = r[1:] // "*.example.com" -> ".example.com"
	}
	if strings.HasPrefix(r, ".") {
		return h == r[1:] || strings.HasSuffix(h, r)
	}
	return h == r
}

// IsPrivateOrMetadataTarget reports whether raw (URL, IP, obfuscated IPv4, IPv6 transition addr,
// or internal/metadata hostname) targets a non-public/loopback/metadata endpoint.
func IsPrivateOrMetadataTarget(raw string) (bool, string) {
	return isPrivateOrMetadataTarget(raw)
}

func isPrivateOrMetadataTarget(raw string) (bool, string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false, ""
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '\\' {
			return true, fmt.Sprintf("URL/host %q contains forbidden control char or backslash", truncateForMsg(s))
		}
	}
	host := s
	if strings.HasPrefix(s, "//") {
		u, err := url.Parse("http:" + s)
		if err != nil || u.User != nil {
			return true, fmt.Sprintf("protocol-relative URL %q rejected fail-closed", truncateForMsg(s))
		}
		host = u.Hostname()
	} else if strings.Contains(s, "://") {
		u, err := parseStrictURL(s)
		if err != nil {
			return true, err.Error()
		}
		if strings.EqualFold(u.Scheme, "file") {
			return true, "file:// URL scheme rejected by not_private_ip"
		}
		host = u.Hostname()
	} else if colon := strings.IndexByte(s, ':'); colon > 0 && !strings.HasPrefix(s, "[") {
		after := s[colon+1:]
		if slash := strings.IndexAny(after, "/?#"); slash >= 0 {
			after = after[:slash]
		}
		isNumericPort := len(after) > 0
		for _, ch := range after {
			if ch < '0' || ch > '9' {
				isNumericPort = false
				break
			}
		}
		if !isNumericPort {
			if _, err := netip.ParseAddr(strings.SplitN(s, "%", 2)[0]); err != nil {
				return true, fmt.Sprintf("opaque/non-canonical URI %q rejected fail-closed by not_private_ip", truncateForMsg(s))
			}
		} else {
			host = s[:colon]
		}
	} else {
		if idx := strings.IndexAny(host, "/?#"); idx >= 0 {
			host = host[:idx]
		}
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
	}
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if idx := strings.IndexByte(host, '%'); idx >= 0 {
		host = host[:idx] // Strip IPv6 zone identifier
	}
	if host == "" {
		return true, "empty host rejected by not_private_ip"
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		host == "localhost.localdomain" || host == "ip6-localhost" || host == "ip6-loopback" ||
		host == "metadata" || host == "metadata.google.internal" || host == "metadata.goog" ||
		host == "instance-data" || host == "169.254.169.254" || host == "169.254.170.2" ||
		strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".nip.io") || strings.HasSuffix(host, ".sslip.io") ||
		strings.HasSuffix(host, ".xip.io") || strings.HasSuffix(host, ".localtest.me") {
		return true, fmt.Sprintf("blocked loopback/internal/metadata host %q", host)
	}
	if ip, ok := parseIPv4Obfuscated(host); ok {
		return checkIPAddrPrivate(ip, host)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return checkIPAddrPrivate(addr.Unmap(), host)
	}
	return false, ""
}

func checkIPAddrPrivate(addr netip.Addr, rawHost string) (bool, string) {
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsUnspecified() || addr.IsMulticast() {
		return true, fmt.Sprintf("blocked non-public IP %q (%s)", rawHost, addr.String())
	}
	if addr.Is4() {
		b := addr.As4()
		if b[0] == 0 {
			return true, fmt.Sprintf("blocked RFC1122 0.0.0.0/8 IP %q", addr.String())
		}
		if b[0] == 255 && b[1] == 255 && b[2] == 255 && b[3] == 255 {
			return true, fmt.Sprintf("blocked broadcast IP %q", addr.String())
		}
		if b[0] == 100 && (b[1]&0xC0) == 64 {
			return true, fmt.Sprintf("blocked CGNAT/cloud-metadata IP %q", addr.String())
		}
		if b[0] == 168 && b[1] == 63 && b[2] == 129 && b[3] == 16 {
			return true, fmt.Sprintf("blocked cloud platform IP %q", addr.String())
		}
		if (b[0] == 192 && b[1] == 0 && b[2] == 0) || (b[0] == 198 && (b[1]&0xFE) == 18) {
			return true, fmt.Sprintf("blocked reserved non-public IP %q", addr.String())
		}
	} else if addr.Is6() {
		b := addr.As16()
		if b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b {
			return true, fmt.Sprintf("blocked NAT64 IPv6 transition address %q", addr.String())
		}
		allZeroPrefix := true
		for i := 0; i < 8; i++ {
			if b[i] != 0 {
				allZeroPrefix = false
				break
			}
		}
		if allZeroPrefix && ((b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0) ||
			(b[8] == 0 && b[9] == 0xff && b[10] == 0xff && b[11] == 0)) {
			return true, fmt.Sprintf("blocked IPv4-embedded IPv6 address %q", addr.String())
		}
		if b[0] == 0x20 && b[1] == 0x02 {
			return true, fmt.Sprintf("blocked 6to4 IPv6 tunnel address %q", addr.String())
		}
		if b[0] == 0xfe && (b[1]&0xc0) == 0xc0 {
			return true, fmt.Sprintf("blocked site-local IPv6 address %q", addr.String())
		}
	}
	return false, ""
}

func parseIPv4Obfuscated(host string) (netip.Addr, bool) {
	if host == "" {
		return netip.Addr{}, false
	}
	// Single integer form: decimal (2130706433), hex (0x7f000001), or octal (017700000001).
	if !strings.Contains(host, ".") {
		if v, err := strconv.ParseUint(host, 0, 32); err == nil {
			return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), true
		}
		return netip.Addr{}, false
	}
	// Dotted 2/3/4-part form with octal or hex parts (e.g. `127.1`, `0177.0.0.1`, `0x7f.0.0.1`).
	parts := strings.Split(host, ".")
	if len(parts) < 2 || len(parts) > 4 {
		return netip.Addr{}, false
	}
	nums := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return netip.Addr{}, false
		}
		v, err := strconv.ParseUint(part, 0, 32)
		if err != nil {
			return netip.Addr{}, false
		}
		nums[i] = v
	}
	var ip uint32
	switch len(nums) {
	case 2:
		if nums[0] > 0xff || nums[1] > 0xffffff {
			return netip.Addr{}, false
		}
		ip = uint32(nums[0]<<24 | nums[1])
	case 3:
		if nums[0] > 0xff || nums[1] > 0xff || nums[2] > 0xffff {
			return netip.Addr{}, false
		}
		ip = uint32(nums[0]<<24 | nums[1]<<16 | nums[2])
	case 4:
		if nums[0] > 0xff || nums[1] > 0xff || nums[2] > 0xff || nums[3] > 0xff {
			return netip.Addr{}, false
		}
		ip = uint32(nums[0]<<24 | nums[1]<<16 | nums[2]<<8 | nums[3])
	}
	return netip.AddrFrom4([4]byte{byte(ip >> 24), byte(ip >> 16), byte(ip >> 8), byte(ip)}), true
}

func canonicalizePathForRegex(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if strings.ContainsRune(p, '\x00') {
		return "", fmt.Errorf("path contains forbidden NUL byte")
	}
	if decoded, isFileURI, err := decodeFileURI(p); isFileURI {
		if err != nil {
			return "", err
		}
		p = decoded
	}
	norm := strings.ReplaceAll(p, `\`, "/")
	if norm == "" {
		return "", nil
	}
	if isWindowsDrivePath(norm) {
		drive := strings.ToLower(norm[:2])
		if len(norm) == 2 {
			return drive, nil
		}
		return drive + path.Clean("/"+strings.TrimPrefix(norm[2:], "/")), nil
	}
	return path.Clean(norm), nil
}

func checkPathUnderWorkspace(raw string, roots []string, defaultBase string) (bool, string) {
	if len(roots) == 0 {
		return false, "no allowed workspace roots configured"
	}
	p := strings.TrimSpace(raw)
	if p == "" {
		return false, "empty path"
	}
	if strings.ContainsRune(p, '\x00') {
		return false, "path contains forbidden NUL byte"
	}
	if decoded, isFileURI, err := decodeFileURI(p); isFileURI {
		if err != nil {
			return false, err.Error()
		}
		p = decoded
	} else if strings.Contains(p, "://") {
		return false, fmt.Sprintf("non-file URI %q cannot satisfy under_workspace", truncateForMsg(p))
	}
	norm := strings.ReplaceAll(p, `\`, "/")
	if strings.HasPrefix(norm, "//") {
		return false, fmt.Sprintf("UNC/network path %q escapes workspace", truncateForMsg(p))
	}
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return false, fmt.Sprintf("path traversal %q escapes workspace", truncateForMsg(p))
		}
	}
	if strings.HasPrefix(norm, "~") {
		return false, fmt.Sprintf("home path %q escapes workspace", truncateForMsg(p))
	}
	if isWindowsDriveRelative(norm) {
		return false, fmt.Sprintf("drive-relative path %q escapes workspace", truncateForMsg(p))
	}
	if !strings.HasPrefix(norm, "/") && !isWindowsDrivePath(norm) {
		if strings.TrimSpace(defaultBase) != "" {
			norm = strings.TrimRight(normalizeComparablePath(defaultBase), "/") + "/" + norm
		} else {
			return true, ""
		}
	}
	cand := normalizeComparablePath(norm)
	for _, root := range roots {
		r := normalizeComparablePath(root)
		if r == "" {
			continue
		}
		if cand == r || (r == "/" && strings.HasPrefix(cand, "/")) || (strings.HasSuffix(r, "/") && strings.HasPrefix(cand, r)) || (!strings.HasSuffix(r, "/") && strings.HasPrefix(cand, r+"/")) {
			return true, ""
		}
	}
	return false, fmt.Sprintf("path %q is outside allowed workspaces %v", truncateForMsg(p), roots)
}

func decodeFileURI(raw string) (string, bool, error) {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)
	if !strings.HasPrefix(lower, "file:") {
		return "", false, nil
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return "", true, fmt.Errorf("file URI contains forbidden NUL byte")
	}
	var rest string
	if strings.HasPrefix(lower, "file://") {
		u, err := url.Parse(trimmed)
		if err != nil {
			return "", true, fmt.Errorf("invalid file URI %q", truncateForMsg(trimmed))
		}
		if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
			return "", true, fmt.Errorf("remote file:// host %q rejected fail-closed", u.Host)
		}
		rest = u.EscapedPath()
		if rest == "" {
			rest = u.Path
		}
	} else {
		rest = trimmed[len("file:"):]
	}
	for i := 0; i < 5; i++ {
		unescaped, err := url.PathUnescape(rest)
		if err != nil {
			return "", true, fmt.Errorf("malformed percent-encoding in file URI %q", truncateForMsg(trimmed))
		}
		if unescaped == rest {
			break
		}
		rest = unescaped
	}
	if unescaped, err := url.PathUnescape(rest); err == nil && unescaped != rest {
		return "", true, fmt.Errorf("excessive nested percent-encoding in file URI rejected fail-closed")
	}
	if strings.ContainsRune(rest, '\x00') {
		return "", true, fmt.Errorf("decoded file URI contains forbidden NUL byte")
	}
	if len(rest) >= 4 && rest[0] == '/' && isWindowsDrivePath(rest[1:]) && rest[3] == '/' {
		rest = rest[1:]
	}
	if rest == "" {
		return "/", true, nil
	}
	return rest, true, nil
}

func normalizeComparablePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	s := strings.ReplaceAll(p, `\`, "/")
	if !strings.HasPrefix(s, "/") && !isWindowsDrivePath(s) {
		if abs, err := filepath.Abs(p); err == nil {
			s = strings.ReplaceAll(abs, `\`, "/")
		}
	}
	if isWindowsDrivePath(s) {
		drive := strings.ToLower(s[:2])
		rest := path.Clean("/" + strings.TrimPrefix(s[2:], "/"))
		if rest == "/" {
			return drive + "/"
		}
		return drive + rest
	}
	s = path.Clean(s)
	if s == "/" {
		return "/"
	}
	return strings.TrimSuffix(s, "/")
}

func isWindowsDrivePath(s string) bool {
	if len(s) < 2 {
		return false
	}
	c := s[0]
	return ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) && s[1] == ':'
}

func isWindowsDriveRelative(s string) bool {
	return isWindowsDrivePath(s) && (len(s) == 2 || s[2] != '/')
}

func matchSlashGlob(globPat, value string) bool {
	g := filepath.ToSlash(strings.ReplaceAll(strings.TrimSpace(globPat), `\`, "/"))
	v := filepath.ToSlash(strings.ReplaceAll(strings.TrimSpace(value), `\`, "/"))
	if g == "" {
		return false
	}
	if strings.Contains(g, "**") {
		reStr := "^" + globToRegex(g) + "$"
		if re, err := regexp.Compile("(?i)" + reStr); err == nil {
			return re.MatchString(v)
		}
	}
	if ok, err := path.Match(strings.ToLower(g), strings.ToLower(v)); err == nil && ok {
		return true
	}
	return false
}

func globToRegex(g string) string {
	var b strings.Builder
	for i := 0; i < len(g); i++ {
		if g[i] == '*' {
			if i+1 < len(g) && g[i+1] == '*' {
				if i+2 < len(g) && g[i+2] == '/' {
					b.WriteString("(?:.*/)?")
					i += 2
				} else {
					b.WriteString(".*")
					i++
				}
			} else {
				b.WriteString("[^/]*")
			}
			continue
		}
		if g[i] == '?' {
			b.WriteString("[^/]")
			continue
		}
		b.WriteString(regexp.QuoteMeta(string(g[i])))
	}
	return b.String()
}

func findForbiddenShellMetachar(s string) (string, bool) {
	if strings.Contains(s, "$(") {
		return "$(", true
	}
	for _, r := range s {
		switch r {
		case ';', '|', '&', '`', '>', '<', '$', '(', ')', '{', '}', '\\', '~', '%', '^',
			'\n', '\r', '\x00', '\x0b', '\x0c':
			return string(r), true
		case '\u0085', '\u2028', '\u2029',
			'\u2018', '\u2019', '\u201a', '\u201b', '\u201c', '\u201d', '\u201e', '\u201f',
			'\uff02', '\uff07', '\uff1b', '\uff5c':
			return fmt.Sprintf("U+%04X", r), true
		}
	}
	return "", false
}

func truncateForMsg(s string) string {
	if len(s) > 80 {
		return s[:77] + "..."
	}
	return s
}
