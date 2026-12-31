package privpolicy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// SchemaVersion identifies Tricut's v2.0.0 Progent-style programmable privilege policy schema.
const SchemaVersion = "tricut.privilege/v2"

// Effect controls what happens when a PrivilegeRule matches a tool call.
type Effect string

const (
	EffectAllow Effect = "allow"
	EffectDeny  Effect = "deny"
	EffectAsk   Effect = "ask"
)

// FallbackAction controls the Progent fallback behavior when a tool matches an allow/ask rule
// but one or more argument predicates, IFC taint preconditions, or call quotas fail.
type FallbackAction string

const (
	FallbackDeny       FallbackAction = "deny"
	FallbackAsk        FallbackAction = "ask"
	FallbackFailClosed FallbackAction = "fail_closed"
)

// Operator names a deterministic symbolic argument predicate evaluated in O(n) linear time.
type Operator string

const (
	OpEq                Operator = "eq"
	OpNeq               Operator = "neq"
	OpIn                Operator = "in"
	OpNotIn             Operator = "not_in"
	OpPrefix            Operator = "prefix"
	OpNotPrefix         Operator = "not_prefix"
	OpSuffix            Operator = "suffix"
	OpNotSuffix         Operator = "not_suffix"
	OpContains          Operator = "contains"
	OpNotContains       Operator = "not_contains"
	OpGlob              Operator = "glob"
	OpNotGlob           Operator = "not_glob"
	OpMatchesRegex        Operator = "matches_regex"
	OpNotMatchesRegex     Operator = "not_matches_regex"
	OpNotMatchesPathRegex Operator = "not_matches_path_regex"
	OpUnderWorkspace      Operator = "under_workspace"
	OpNotUnderWorkspace Operator = "not_under_workspace"
	OpURLSchemeIn       Operator = "url_scheme_in"
	OpURLHostIn         Operator = "url_host_in"
	OpNotPrivateIP      Operator = "not_private_ip"
	OpRecipientIn       Operator = "recipient_in"
	OpMaxLen            Operator = "max_len"
	OpMinLen            Operator = "min_len"
	OpLT                Operator = "lt"
	OpLTE               Operator = "lte"
	OpGT                Operator = "gt"
	OpGTE               Operator = "gte"
	OpExists            Operator = "exists"
	OpNotExists         Operator = "not_exists"
	OpNoShellMetachars  Operator = "no_shell_metachars"
)

// Predicate constrains one tool argument (or pipe-separated argument aliases, dot-paths, or "*").
type Predicate struct {
	Arg    string   `yaml:"arg" json:"arg"`
	Op     Operator `yaml:"op" json:"op"`
	Value  string   `yaml:"value,omitempty" json:"value,omitempty"`
	Values []string `yaml:"values,omitempty" json:"values,omitempty"`
	Number *float64 `yaml:"number,omitempty" json:"number,omitempty"`
}

// Condition composes symbolic argument predicates with boolean combinators (all/any/not).
type Condition struct {
	All        []Predicate `yaml:"all,omitempty" json:"all,omitempty"`
	Any        []Predicate `yaml:"any,omitempty" json:"any,omitempty"`
	Not        *Condition  `yaml:"not,omitempty" json:"not,omitempty"`
	Predicates []Predicate `yaml:"predicates,omitempty" json:"predicates,omitempty"`
}

// PrivilegeRule defines one priority-ordered programmable privilege rule over a tool pattern
// and its argument constraints, call quota, and IFC taint precondition.
type PrivilegeRule struct {
	ID                string         `yaml:"id" json:"id"`
	Priority          int            `yaml:"priority" json:"priority"`
	Tool              string         `yaml:"tool" json:"tool"`
	Effect            Effect         `yaml:"effect" json:"effect"`
	Fallback          FallbackAction `yaml:"fallback,omitempty" json:"fallback,omitempty"`
	When              *Condition     `yaml:"when,omitempty" json:"when,omitempty"`
	MaxCalls          int            `yaml:"max_calls,omitempty" json:"max_calls,omitempty"`
	RequireCleanTaint bool           `yaml:"require_clean_taint,omitempty" json:"require_clean_taint,omitempty"`
	SourceAction      string         `yaml:"source_action,omitempty" json:"source_action,omitempty"`
	Rationale         string         `yaml:"rationale,omitempty" json:"rationale,omitempty"`
	RationaleZH       string         `yaml:"rationale_zh,omitempty" json:"rationale_zh,omitempty"`
}

// MinCutProof records the static Attack Graph & Exact Min-Cut provenance from which
// a CompiledPolicy was synthesized.
type MinCutProof struct {
	TrifectaPathsTotal  int      `yaml:"trifecta_paths_total" json:"trifecta_paths_total"`
	TrifectaPathsCut    int      `yaml:"trifecta_paths_cut" json:"trifecta_paths_cut"`
	CutActionsCount     int      `yaml:"cut_actions_count" json:"cut_actions_count"`
	CutActionIDs        []string `yaml:"cut_action_ids,omitempty" json:"cut_action_ids,omitempty"`
	FindingsNeutralized int      `yaml:"findings_neutralized" json:"findings_neutralized"`
	ScoreBefore         int      `yaml:"score_before" json:"score_before"`
	ScoreAfter          int      `yaml:"score_after" json:"score_after"`
}

// CompiledPolicy is Tricut's v2.0.0 Progent-style programmable privilege policy artifact.
// It unifies static Min-Cut capability analysis, argument-level symbolic constraints,
// FIDES/IFC taint preconditions, and monotonic confinement verification.
type CompiledPolicy struct {
	Schema              string          `yaml:"schema" json:"schema"`
	Version             string          `yaml:"version" json:"version"`
	GeneratedFor        string          `yaml:"generated_for" json:"generated_for"`
	Profile             string          `yaml:"profile,omitempty" json:"profile,omitempty"`
	DefaultEffect       Effect          `yaml:"default_effect" json:"default_effect"`
	EnforcementMode     string          `yaml:"enforcement_mode" json:"enforcement_mode"`
	MonotonicLock       bool            `yaml:"monotonic_lock" json:"monotonic_lock"`
	CrossCallTaintGuard bool            `yaml:"cross_call_taint_guard" json:"cross_call_taint_guard"`
	SandboxTarget       string          `yaml:"sandbox_target,omitempty" json:"sandbox_target,omitempty"`
	AllowNetwork        bool            `yaml:"allow_network" json:"allow_network"`
	AllowedWorkspaces   []string        `yaml:"allowed_workspaces,omitempty" json:"allowed_workspaces,omitempty"`
	AllowedDomains      []string        `yaml:"allowed_domains,omitempty" json:"allowed_domains,omitempty"`
	AllowedRecipients   []string        `yaml:"allowed_recipients,omitempty" json:"allowed_recipients,omitempty"`
	PinnedMCPServers    []string        `yaml:"pinned_mcp_servers,omitempty" json:"pinned_mcp_servers,omitempty"`
	SourceMinCut        *MinCutProof    `yaml:"source_mincut,omitempty" json:"source_mincut,omitempty"`
	BaselineSHA256      string          `yaml:"baseline_sha256,omitempty" json:"baseline_sha256,omitempty"`
	Rules               []PrivilegeRule `yaml:"rules" json:"rules"`
	Rationale           []string        `yaml:"rationale,omitempty" json:"rationale,omitempty"`
	RationaleZH         []string        `yaml:"rationale_zh,omitempty" json:"rationale_zh,omitempty"`
}

// IsPrivilegePolicyBytes reports whether raw YAML/JSON bytes declare `schema: tricut.privilege/v2`.
func IsPrivilegePolicyBytes(raw []byte) bool {
	var probe struct {
		Schema string `yaml:"schema" json:"schema"`
	}
	if err := yaml.Unmarshal(raw, &probe); err != nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(probe.Schema), SchemaVersion)
}

// ParsePolicy parses and validates a YAML or JSON `tricut.privilege/v2` policy document.
func ParsePolicy(raw []byte) (CompiledPolicy, error) {
	var pol CompiledPolicy
	if err := yaml.Unmarshal(raw, &pol); err != nil {
		return CompiledPolicy{}, fmt.Errorf("parse privilege policy: %w", err)
	}
	if pol.Schema == "" {
		pol.Schema = SchemaVersion
	}
	if pol.DefaultEffect == "" {
		pol.DefaultEffect = EffectDeny
	}
	if pol.EnforcementMode == "" {
		pol.EnforcementMode = "strict"
	}
	if err := pol.Validate(); err != nil {
		return CompiledPolicy{}, err
	}
	if pol.BaselineSHA256 == "" {
		pol.BaselineSHA256 = pol.ComputeHash()
	}
	return pol, nil
}

// LoadFile reads, parses, and validates a `tricut.privilege/v2` YAML/JSON policy file from disk.
func LoadFile(path string) (CompiledPolicy, error) {
	clean := strings.TrimSpace(path)
	if clean == "" {
		return CompiledPolicy{}, fmt.Errorf("empty privilege policy path")
	}
	raw, err := os.ReadFile(clean)
	if err != nil {
		return CompiledPolicy{}, fmt.Errorf("read privilege policy %s: %w", clean, err)
	}
	return ParsePolicy(raw)
}

// RenderYAML serializes pol to deterministic, human-readable YAML with header comments.
func RenderYAML(pol CompiledPolicy) ([]byte, error) {
	if pol.Schema == "" {
		pol.Schema = SchemaVersion
	}
	if pol.BaselineSHA256 == "" {
		pol.BaselineSHA256 = pol.ComputeHash()
	}
	hdr := "# Compiled by `tricut policy compile` (v2.0.0 Progent-Style Programmable Privilege DSL)\n" +
		"# Enforced deterministically by `tricut proxy`, `tricut run`, and `tricut hook eval`.\n"
	b, err := yaml.Marshal(pol)
	if err != nil {
		return nil, err
	}
	return append([]byte(hdr), b...), nil
}

// ComputeHash returns a deterministic SHA-256 digest of the canonical policy semantics
// (excluding the self-referential BaselineSHA256 field).
func (p CompiledPolicy) ComputeHash() string {
	clone := p
	clone.BaselineSHA256 = ""
	b, _ := json.Marshal(clone)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Validate checks schema integrity, rule IDs, effects, operators, and linear-time Go RE2 regexes.
func (p CompiledPolicy) Validate() error {
	if !strings.EqualFold(strings.TrimSpace(p.Schema), SchemaVersion) {
		return fmt.Errorf("unsupported privilege policy schema %q (expected %q)", p.Schema, SchemaVersion)
	}
	switch p.DefaultEffect {
	case EffectAllow, EffectDeny, EffectAsk:
	default:
		return fmt.Errorf("invalid default_effect %q (choose allow|deny|ask)", p.DefaultEffect)
	}
	switch strings.ToLower(strings.TrimSpace(p.EnforcementMode)) {
	case "", "strict", "approve", "audit", "hitl", "interactive":
	default:
		return fmt.Errorf("invalid enforcement_mode %q (choose strict|approve|audit)", p.EnforcementMode)
	}
	seenIDs := make(map[string]bool, len(p.Rules))
	for idx, r := range p.Rules {
		if strings.TrimSpace(r.ID) == "" {
			return fmt.Errorf("rule[%d] missing required id", idx)
		}
		if seenIDs[r.ID] {
			return fmt.Errorf("duplicate rule id %q", r.ID)
		}
		seenIDs[r.ID] = true
		if strings.TrimSpace(r.Tool) == "" {
			return fmt.Errorf("rule %q missing required tool pattern", r.ID)
		}
		switch r.Effect {
		case EffectAllow, EffectDeny, EffectAsk:
		default:
			return fmt.Errorf("rule %q has invalid effect %q (choose allow|deny|ask)", r.ID, r.Effect)
		}
		switch r.Fallback {
		case "", FallbackDeny, FallbackAsk, FallbackFailClosed:
		default:
			return fmt.Errorf("rule %q has invalid fallback %q (choose deny|ask|fail_closed)", r.ID, r.Fallback)
		}
		if r.MaxCalls < 0 {
			return fmt.Errorf("rule %q has negative max_calls %d", r.ID, r.MaxCalls)
		}
		if r.When != nil {
			if err := validateCondition(r.ID, r.When, 0); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateCondition(ruleID string, c *Condition, depth int) error {
	if c == nil {
		return nil
	}
	if depth > 8 {
		return fmt.Errorf("rule %q condition nesting exceeds maximum depth 8", ruleID)
	}
	for _, pred := range c.All {
		if err := validatePredicate(ruleID, pred); err != nil {
			return err
		}
	}
	for _, pred := range c.Predicates {
		if err := validatePredicate(ruleID, pred); err != nil {
			return err
		}
	}
	for _, pred := range c.Any {
		if err := validatePredicate(ruleID, pred); err != nil {
			return err
		}
	}
	if c.Not != nil {
		if err := validateCondition(ruleID, c.Not, depth+1); err != nil {
			return err
		}
	}
	return nil
}

func validatePredicate(ruleID string, pred Predicate) error {
	if strings.TrimSpace(pred.Arg) == "" {
		return fmt.Errorf("rule %q predicate missing required arg", ruleID)
	}
	switch pred.Op {
	case OpEq, OpNeq, OpIn, OpNotIn,
		OpPrefix, OpNotPrefix, OpSuffix, OpNotSuffix,
		OpContains, OpNotContains, OpGlob, OpNotGlob,
		OpUnderWorkspace, OpNotUnderWorkspace,
		OpURLSchemeIn, OpURLHostIn, OpNotPrivateIP,
		OpRecipientIn,
		OpExists, OpNotExists, OpNoShellMetachars:
		return nil
	case OpMatchesRegex, OpNotMatchesRegex, OpNotMatchesPathRegex:
		pats := pred.effectiveValues()
		if len(pats) == 0 {
			return fmt.Errorf("rule %q operator %q requires value or values", ruleID, pred.Op)
		}
		for _, pat := range pats {
			if _, err := regexp.Compile(pat); err != nil {
				return fmt.Errorf("rule %q invalid regex %q: %w", ruleID, pat, err)
			}
		}
		return nil
	case OpMaxLen, OpMinLen, OpLT, OpLTE, OpGT, OpGTE:
		if pred.Number != nil {
			if math.IsNaN(*pred.Number) || math.IsInf(*pred.Number, 0) {
				return fmt.Errorf("rule %q numeric operator %q requires finite number", ruleID, pred.Op)
			}
			return nil
		}
		rawNum := strings.TrimSpace(pred.Value)
		if rawNum == "" {
			return fmt.Errorf("rule %q numeric operator %q requires number or numeric value", ruleID, pred.Op)
		}
		parsed, err := strconv.ParseFloat(rawNum, 64)
		if err != nil || math.IsNaN(parsed) || math.IsInf(parsed, 0) {
			return fmt.Errorf("rule %q numeric operator %q has invalid value %q", ruleID, pred.Op, pred.Value)
		}
		return nil
	default:
		return fmt.Errorf("rule %q has unsupported predicate operator %q", ruleID, pred.Op)
	}
}

func (p Predicate) effectiveValues() []string {
	if len(p.Values) > 0 {
		return p.Values
	}
	if p.Value != "" {
		return []string{p.Value}
	}
	return nil
}
