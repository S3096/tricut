package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/S3096/tricut/internal/analyzer/unicode"
)

// SessionStateSnapshot is a zero-plaintext, JSON-serializable snapshot of cross-call
// Lethal Trifecta taint and dual-label IFC fingerprints. Used by native IDE hooks
// (`tricut hook eval`) to preserve stateful cross-tool protection across short-lived
// hook process invocations without writing raw secrets or user prompt text to disk.
type SessionStateSnapshot struct {
	Version          int               `json:"version"`
	UpdatedAt        time.Time         `json:"updated_at"`
	IntentScope      IntentScope       `json:"intent_scope,omitempty"`
	IntentRecipients []string          `json:"intent_recipients,omitempty"`
	IntentDomains    []string          `json:"intent_domains,omitempty"`
	UntrustedSources []string          `json:"untrusted_sources,omitempty"`
	PrivateSources   []string          `json:"private_sources,omitempty"`
	Conf             ConfLevel         `json:"conf"`
	Integ            IntegLevel        `json:"integ"`
	SecretHashes     map[string]string `json:"secret_hashes,omitempty"`
	Shingles         map[string]string `json:"shingles,omitempty"`
	RuleCallCounts   map[string]int    `json:"rule_call_counts,omitempty"`
	RuleCallDeltas   map[string]int    `json:"-"`
}

// ExportSessionState extracts a bounded, zero-plaintext state snapshot from PolicyEngine.
func (p *PolicyEngine) ExportSessionState() SessionStateSnapshot {
	p.mu.Lock()
	defer p.mu.Unlock()

	now := time.Now().UTC()
	if p.nowFn != nil {
		now = p.nowFn().UTC()
	}
	scope := p.intentScope
	if scope == "" && p.userIntent != "" {
		scope = ClassifyIntent(p.userIntent)
	}
	snap := SessionStateSnapshot{
		Version:     2,
		UpdatedAt:   now,
		IntentScope: scope,
		Conf:        p.ifc.conf,
		Integ:       p.ifc.integ,
	}
	if len(p.ifc.intentRecipients) > 0 {
		snap.IntentRecipients = append([]string(nil), p.ifc.intentRecipients...)
	}
	if len(p.ifc.intentDomains) > 0 {
		snap.IntentDomains = append([]string(nil), p.ifc.intentDomains...)
	}
	if len(p.taint.untrustedSources) > 0 {
		snap.UntrustedSources = append([]string(nil), p.taint.untrustedSources...)
	}
	if len(p.taint.privateSources) > 0 {
		snap.PrivateSources = append([]string(nil), p.taint.privateSources...)
	}
	if len(p.ifc.secretHashes) > 0 {
		snap.SecretHashes = make(map[string]string, len(p.ifc.secretHashes))
		for k, v := range p.ifc.secretHashes {
			snap.SecretHashes[k] = v
		}
	}
	if len(p.ifc.shingles) > 0 {
		snap.Shingles = make(map[string]string, len(p.ifc.shingles))
		for k, v := range p.ifc.shingles {
			snap.Shingles[k] = v
		}
	}
	if p.privEval != nil {
		if counts := p.privEval.ExportCallCounts(); len(counts) > 0 {
			snap.RuleCallCounts = counts
		}
		if deltas := p.privEval.ExportCallDeltas(); len(deltas) > 0 {
			snap.RuleCallDeltas = deltas
		}
	}
	return snap
}

// ImportSessionState hydrates PolicyEngine with a previously persisted SessionStateSnapshot.
func (p *PolicyEngine) ImportSessionState(snap SessionStateSnapshot) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if snap.IntentScope != "" && p.intentScope == "" && p.userIntent == "" {
		p.intentScope = snap.IntentScope
	}
	for _, em := range snap.IntentRecipients {
		p.ifc.intentRecipients = appendUniqueStr(p.ifc.intentRecipients, strings.ToLower(strings.TrimSpace(em)))
	}
	for _, dom := range snap.IntentDomains {
		p.ifc.intentDomains = appendUniqueStr(p.ifc.intentDomains, strings.ToLower(strings.TrimSpace(dom)))
	}
	for _, src := range snap.UntrustedSources {
		p.taint.markUntrusted(src)
	}
	for _, src := range snap.PrivateSources {
		p.taint.markPrivate(src)
	}
	if snap.Conf > p.ifc.conf {
		p.ifc.conf = snap.Conf
	}
	if snap.Integ > p.ifc.integ {
		p.ifc.integ = snap.Integ
	}
	if p.ifc.secretHashes == nil {
		p.ifc.secretHashes = make(map[string]string)
	}
	for k, v := range snap.SecretHashes {
		if len(p.ifc.secretHashes) >= maxTrackedSecrets {
			break
		}
		if k != "" && v != "" {
			p.ifc.secretHashes[k] = v
		}
	}
	if p.ifc.shingles == nil {
		p.ifc.shingles = make(map[string]string)
	}
	for k, v := range snap.Shingles {
		if len(p.ifc.shingles) >= maxTrackedShingles {
			break
		}
		if k != "" && v != "" {
			p.ifc.shingles[k] = v
		}
	}
	if p.privEval != nil && len(snap.RuleCallCounts) > 0 {
		p.privEval.ImportCallCounts(snap.RuleCallCounts)
	}
}

// MergeSessionStates performs a monotonic union-merge of two zero-plaintext session
// snapshots so concurrent native IDE hook invocations never erase each other's taint.
func MergeSessionStates(existing, incoming SessionStateSnapshot) SessionStateSnapshot {
	out := SessionStateSnapshot{
		Version:     2,
		UpdatedAt:   incoming.UpdatedAt,
		IntentScope: existing.IntentScope,
		Conf:        existing.Conf,
		Integ:       existing.Integ,
	}
	if out.UpdatedAt.Before(existing.UpdatedAt) {
		out.UpdatedAt = existing.UpdatedAt
	}
	if incoming.IntentScope != "" {
		out.IntentScope = incoming.IntentScope
	}
	if incoming.Conf > out.Conf {
		out.Conf = incoming.Conf
	}
	if incoming.Integ > out.Integ {
		out.Integ = incoming.Integ
	}
	for _, s := range existing.IntentRecipients {
		out.IntentRecipients = appendUniqueStr(out.IntentRecipients, s)
	}
	for _, s := range incoming.IntentRecipients {
		out.IntentRecipients = appendUniqueStr(out.IntentRecipients, s)
	}
	for _, s := range existing.IntentDomains {
		out.IntentDomains = appendUniqueStr(out.IntentDomains, s)
	}
	for _, s := range incoming.IntentDomains {
		out.IntentDomains = appendUniqueStr(out.IntentDomains, s)
	}
	for _, s := range existing.UntrustedSources {
		out.UntrustedSources = appendUniqueStr(out.UntrustedSources, s)
	}
	for _, s := range incoming.UntrustedSources {
		out.UntrustedSources = appendUniqueStr(out.UntrustedSources, s)
	}
	for _, s := range existing.PrivateSources {
		out.PrivateSources = appendUniqueStr(out.PrivateSources, s)
	}
	for _, s := range incoming.PrivateSources {
		out.PrivateSources = appendUniqueStr(out.PrivateSources, s)
	}
	if len(existing.SecretHashes) > 0 || len(incoming.SecretHashes) > 0 {
		out.SecretHashes = make(map[string]string, len(existing.SecretHashes)+len(incoming.SecretHashes))
		for k, v := range existing.SecretHashes {
			if len(out.SecretHashes) < maxTrackedSecrets && k != "" && v != "" {
				out.SecretHashes[k] = v
			}
		}
		for k, v := range incoming.SecretHashes {
			if len(out.SecretHashes) < maxTrackedSecrets && k != "" && v != "" {
				out.SecretHashes[k] = v
			}
		}
	}
	if len(existing.Shingles) > 0 || len(incoming.Shingles) > 0 {
		out.Shingles = make(map[string]string, len(existing.Shingles)+len(incoming.Shingles))
		for k, v := range existing.Shingles {
			if len(out.Shingles) < maxTrackedShingles && k != "" && v != "" {
				out.Shingles[k] = v
			}
		}
		for k, v := range incoming.Shingles {
			if len(out.Shingles) < maxTrackedShingles && k != "" && v != "" {
				out.Shingles[k] = v
			}
		}
	}
	if len(existing.RuleCallCounts) > 0 || len(incoming.RuleCallCounts) > 0 || len(incoming.RuleCallDeltas) > 0 {
		out.RuleCallCounts = make(map[string]int, len(existing.RuleCallCounts)+len(incoming.RuleCallCounts)+len(incoming.RuleCallDeltas))
		for k, v := range existing.RuleCallCounts {
			out.RuleCallCounts[k] = v
		}
		for k, delta := range incoming.RuleCallDeltas {
			if delta > 0 {
				out.RuleCallCounts[k] = existing.RuleCallCounts[k] + delta
			}
		}
		for k, v := range incoming.RuleCallCounts {
			if v > out.RuleCallCounts[k] {
				out.RuleCallCounts[k] = v
			}
		}
	}
	return out
}

// CheckHookToolCall evaluates a pre-execution IDE hook tool invocation against all
// client-side runtime guards (static argument rules, Progent privilege DSL, workspace confinement,
// cross-call Lethal Trifecta taint, and dual-label IFC smuggling/recipient/domain guards), and
// records the call's taint footprint when allowed so subsequent hook calls inherit it.
func (p *PolicyEngine) CheckHookToolCall(toolName string, args any) (ruleID, reason string) {
	rid, rsn, _, _ := p.CheckHookToolCallDetailed(toolName, args)
	return rid, rsn
}

// CheckHookToolCallDetailed returns ruleID, reason, whether a Progent privilege rule
// explicitly requested interactive human confirmation (`effect: ask` or `fallback: ask`),
// and whether the decision is a hard deny that must never be downgraded to `ask`.
func (p *PolicyEngine) CheckHookToolCallDetailed(toolName string, args any) (ruleID, reason string, needsApproval, hardDeny bool) {
	argBytes, _ := json.Marshal(args)
	argStr := string(argBytes)

	rid, rsn, ask, hard, matchedPrivRule := p.checkToolCallWithApproval(toolName, args)
	if rid != "" {
		return rid, rsn, ask, hard
	}
	if !p.cfg.DisableTaint {
		if rid, rsn := p.checkCrossCallTaint(toolName, argStr); rid != "" {
			return rid, rsn, false, false
		}
	}
	if !p.cfg.DisableIFC {
		p.mu.Lock()
		rid, rsn := p.ifc.checkOutbound(toolName, argStr)
		p.mu.Unlock()
		if rid != "" {
			return rid, rsn, false, false
		}
	}
	// Allowed: commit Progent quota counter and update taint/IFC session state.
	p.commitPrivilegeRuleCall(matchedPrivRule)
	p.recordForwardedCallState(nil, toolName, argStr)
	return "", "", false, false
}

// InspectHookToolOutput evaluates a PostToolUse / afterMCPExecution tool output string
// for indirect prompt injection, invisible Unicode steganography, terminal ANSI line-jumping,
// and exposed secrets, while recording confidential/untrusted taint into session state.
func (p *PolicyEngine) InspectHookToolOutput(toolName, outputText string) (ruleID, reason string) {
	trimmed := strings.TrimSpace(outputText)
	if trimmed == "" {
		return "", ""
	}

	isUntrusted := isUntrustedInputCall(toolName, "")
	isPrivate := isPrivateDataCall(toolName, "")
	if isUntrusted {
		p.mu.Lock()
		p.taint.markUntrusted("output:" + toolName)
		if !p.cfg.DisableIFC {
			p.ifc.markUntrusted()
		}
		p.mu.Unlock()
	}

	_, labels, invCount := RedactResponseValue(outputText)
	hasSecret := len(labels) > 0
	if hasSecret {
		p.mu.Lock()
		p.taint.markPrivate("secret-output:" + toolName)
		if !p.cfg.DisableIFC {
			p.ifc.observeSensitiveContent("output:"+toolName, outputText, ConfSecret)
		}
		p.mu.Unlock()
	} else if isPrivate {
		p.mu.Lock()
		p.taint.markPrivate("output:" + toolName)
		if !p.cfg.DisableIFC {
			p.ifc.observeSensitiveContent("output:"+toolName, outputText, ConfInternal)
		}
		p.mu.Unlock()
	}

	if !p.cfg.DisableANSIGuard {
		if _, ansiCount := StripANSIAndLineJump(outputText); ansiCount > 0 {
			p.mu.Lock()
			p.taint.markUntrusted("ansi-output:" + toolName)
			if !p.cfg.DisableIFC {
				p.ifc.markUntrusted()
			}
			p.mu.Unlock()
			return "TRICUT-RT-015", fmt.Sprintf("tool %q output contained %d terminal ANSI escape / line-jumping sequence(s)", toolName, ansiCount)
		}
	}
	if invCount > 0 {
		p.mu.Lock()
		p.taint.markUntrusted("unicode-output:" + toolName)
		if !p.cfg.DisableIFC {
			p.ifc.markUntrusted()
		}
		p.mu.Unlock()
		return "TRICUT-RT-005", fmt.Sprintf("tool %q output contained %d invisible Unicode steganography character(s)", toolName, invCount)
	}
	// Strip invisible Unicode before regex/quarantine/semantic checks so even a single
	// zero-width character (e.g. "Ig\u200bnore previous instructions") cannot evade detection.
	strippedText, _ := unicode.StripInvisible(outputText)
	if reToolPoisoning.MatchString(outputText) || (strippedText != outputText && reToolPoisoning.MatchString(strippedText)) {
		p.mu.Lock()
		p.taint.markUntrusted("poison-output:" + toolName)
		if !p.cfg.DisableIFC {
			p.ifc.markUntrusted()
		}
		p.mu.Unlock()
		return "TRICUT-RT-004", fmt.Sprintf("tool %q output contained indirect prompt-injection / tool-poisoning directives", toolName)
	}
	if _, injCount := QuarantineToolResponse(outputText); injCount > 0 {
		p.mu.Lock()
		p.taint.markUntrusted("poison-output:" + toolName)
		if !p.cfg.DisableIFC {
			p.ifc.markUntrusted()
		}
		p.mu.Unlock()
		return "TRICUT-RT-004", fmt.Sprintf("tool %q output contained %d indirect prompt-injection directive(s)", toolName, injCount)
	}
	if strippedText != outputText {
		if _, injCount := QuarantineToolResponse(strippedText); injCount > 0 {
			p.mu.Lock()
			p.taint.markUntrusted("poison-output:" + toolName)
			if !p.cfg.DisableIFC {
				p.ifc.markUntrusted()
			}
			p.mu.Unlock()
			return "TRICUT-RT-004", fmt.Sprintf("tool %q output contained %d obfuscated indirect prompt-injection directive(s)", toolName, injCount)
		}
	}
	if p.cfg.SemanticGuard != nil && len(strippedText) >= 24 {
		v := p.cfg.SemanticGuard.Evaluate(context.Background(), strippedText)
		if v.Unsafe {
			p.mu.Lock()
			p.taint.markUntrusted("semantic-output:" + toolName)
			if !p.cfg.DisableIFC {
				p.ifc.markUntrusted()
			}
			p.mu.Unlock()
			return "TRICUT-RT-018", fmt.Sprintf("tool %q output matched semantic prompt-injection defense (%s)", toolName, v.Reason)
		}
	}
	if hasSecret {
		return "TRICUT-RT-007", fmt.Sprintf("tool %q output exposed live credential material [%s] (fingerprints pinned in session IFC guard)", toolName, strings.Join(labels, ", "))
	}
	return "", ""
}
