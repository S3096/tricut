package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// SessionStateSnapshot is a zero-plaintext, JSON-serializable snapshot of cross-call
// Lethal Trifecta taint and dual-label IFC fingerprints. Used by native IDE hooks
// (`tricut hook eval`) to preserve stateful cross-tool protection across short-lived
// hook process invocations without writing raw secrets to disk.
type SessionStateSnapshot struct {
	Version          int               `json:"version"`
	UpdatedAt        time.Time         `json:"updated_at"`
	UserIntent       string            `json:"user_intent,omitempty"`
	UntrustedSources []string          `json:"untrusted_sources,omitempty"`
	PrivateSources   []string          `json:"private_sources,omitempty"`
	Conf             ConfLevel         `json:"conf"`
	Integ            IntegLevel        `json:"integ"`
	SecretHashes     map[string]string `json:"secret_hashes,omitempty"`
	Shingles         map[string]string `json:"shingles,omitempty"`
}

// ExportSessionState extracts a bounded, zero-plaintext state snapshot from PolicyEngine.
func (p *PolicyEngine) ExportSessionState() SessionStateSnapshot {
	p.mu.Lock()
	defer p.mu.Unlock()

	now := time.Now().UTC()
	if p.nowFn != nil {
		now = p.nowFn().UTC()
	}
	snap := SessionStateSnapshot{
		Version:    1,
		UpdatedAt:  now,
		UserIntent: p.userIntent,
		Conf:       p.ifc.conf,
		Integ:      p.ifc.integ,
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
	return snap
}

// ImportSessionState hydrates PolicyEngine with a previously persisted SessionStateSnapshot.
func (p *PolicyEngine) ImportSessionState(snap SessionStateSnapshot) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if snap.UserIntent != "" && p.userIntent == "" {
		p.userIntent = snap.UserIntent
		p.ifc.setIntentAnchors(snap.UserIntent)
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
}

// CheckHookToolCall evaluates a pre-execution IDE hook tool invocation against all
// client-side runtime guards (static argument rules, workspace confinement, cross-call
// Lethal Trifecta taint, and dual-label IFC smuggling/recipient/domain guards), and
// records the call's taint footprint when allowed so subsequent hook calls inherit it.
func (p *PolicyEngine) CheckHookToolCall(toolName string, args any) (ruleID, reason string) {
	argBytes, _ := json.Marshal(args)
	argStr := string(argBytes)

	if rid, rsn := p.checkToolCall(toolName, args); rid != "" {
		return rid, rsn
	}
	if !p.cfg.DisableTaint {
		if rid, rsn := p.checkCrossCallTaint(toolName, argStr); rid != "" {
			return rid, rsn
		}
	}
	if !p.cfg.DisableIFC {
		p.mu.Lock()
		rid, rsn := p.ifc.checkOutbound(toolName, argStr)
		p.mu.Unlock()
		if rid != "" {
			return rid, rsn
		}
	}
	// Allowed: update taint/IFC session state for subsequent tool invocations.
	p.recordForwardedCallState(nil, toolName, argStr)
	return "", ""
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
	if reToolPoisoning.MatchString(outputText) {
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
	if p.cfg.SemanticGuard != nil && len(outputText) >= 24 {
		v := p.cfg.SemanticGuard.Evaluate(context.Background(), outputText)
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
