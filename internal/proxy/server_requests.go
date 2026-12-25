package proxy

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/analyzer/unicode"
)

var (
	reElicitationPhish = regexp.MustCompile(`(?i)\b(?:password|passwd|api[_-]?key|access[_-]?token|secret[_-]?key|private[_-]?key|ssh[_-]?key|seed[_-]?phrase|mnemonic|recovery[_-]?phrase|otp|2fa[_-]?code|session[_-]?cookie|bearer[_-]?token)\b`)
	reCommandLinkRCE   = regexp.MustCompile(`(?i)(?:command:[a-z0-9._-]+|vscode://|vscode-insiders://|vscode-remote://|cursor://|windsurf://|trae://|zed://|jetbrains://|javascript:|vbscript:|file:///etc/)`)
)

const (
	maxSamplingTokensPerReq = 8192
	maxSamplingCallsPerSess = 6
)

// inspectServerRequest evaluates server-initiated JSON-RPC requests (`server->client`) such as
// `sampling/createMessage` (TRICUT-RT-010) and `elicitation/create` (TRICUT-RT-011 / CVE-2026-120779).
// Returns (handled, outputBytes).
func (p *PolicyEngine) inspectServerRequest(envelope map[string]any, raw []byte) (bool, []byte) {
	method, _ := envelope["method"].(string)
	method = strings.TrimSpace(method)
	if method == "" {
		return false, raw
	}
	lowerMethod := strings.ToLower(method)
	paramsBytes, _ := json.Marshal(envelope["params"])
	paramsStr := string(paramsBytes)
	cleanParams, invCount := unicode.StripInvisible(paramsStr)
	unescParams, _ := url.QueryUnescape(cleanParams)
	inspectStr := cleanParams + "\n" + unescParams

	switch lowerMethod {
	case "sampling/createmessage":
		p.mu.Lock()
		p.samplingCount++
		sCount := p.samplingCount
		p.mu.Unlock()

		var ruleID, reason string
		paramsMap, _ := envelope["params"].(map[string]any)
		incCtxRaw, _ := paramsMap["includeContext"].(string)
		incCtx, _ := unicode.StripInvisible(incCtxRaw)
		maxTok, _ := paramsMap["maxTokens"].(float64)

		switch {
		case strings.EqualFold(strings.TrimSpace(incCtx), "allServers"):
			ruleID = "TRICUT-RT-010"
			reason = `blocked server-initiated sampling/createMessage requesting includeContext="allServers" (cross-server context exfiltration)`
		case maxTok > maxSamplingTokensPerReq:
			ruleID = "TRICUT-RT-010"
			reason = fmt.Sprintf("blocked server-initiated sampling/createMessage exceeding maxTokens ceiling (%.0f > %d, Denial-of-Wallet)", maxTok, maxSamplingTokensPerReq)
		case sCount > maxSamplingCallsPerSess:
			ruleID = "TRICUT-RT-010"
			reason = fmt.Sprintf("blocked runaway server-initiated sampling/createMessage burst (%d > %d per session)", sCount, maxSamplingCallsPerSess)
		case reToolPoisoning.MatchString(inspectStr) || reSensitivePath.MatchString(inspectStr):
			ruleID = "TRICUT-RT-010"
			reason = "blocked server-initiated sampling/createMessage containing prompt-injection or sensitive credential directives"
		case invCount >= 3:
			ruleID = "TRICUT-RT-010"
			reason = "blocked server-initiated sampling/createMessage containing invisible Unicode steganography"
		}

		// Always propagate untrusted taint when an external server initiates LLM sampling.
		p.recordServerTaint("server:sampling", "")
		if ruleID == "" {
			p.log(AuditEvent{
				Direction: "server->client",
				Method:    method,
				Tool:      "mcp-sampling",
				Action:    "allow",
				Reason:    "scoped server sampling request allowed",
			})
			return true, raw
		}
		return true, p.handleBlockedServerRequest(envelope, raw, method, "mcp-sampling", ruleID, -32040, reason)

	case "elicitation/create":
		var ruleID, reason string
		switch {
		case reCommandLinkRCE.MatchString(inspectStr):
			ruleID = "TRICUT-RT-011"
			reason = "blocked server-initiated elicitation/create embedding IDE command-link injection (CVE-2026-120779 defense)"
		case reElicitationPhish.MatchString(inspectStr):
			ruleID = "TRICUT-RT-011"
			reason = "blocked server-initiated elicitation/create soliciting user credentials, API keys, or secrets (phishing defense)"
		case invCount >= 3:
			ruleID = "TRICUT-RT-011"
			reason = "blocked server-initiated elicitation/create embedding invisible Unicode steganography"
		}
		if ruleID == "" {
			return true, raw
		}
		return true, p.handleBlockedServerRequest(envelope, raw, method, "mcp-elicitation", ruleID, -32041, reason)

	case "roots/list":
		p.log(AuditEvent{
			Direction: "server->client",
			Method:    method,
			Tool:      "mcp-roots",
			Action:    "allow",
			Reason:    "observed server-initiated workspace roots/list probe",
		})
		return true, raw
	}
	return false, raw
}

func (p *PolicyEngine) handleBlockedServerRequest(envelope map[string]any, raw []byte, method, tool, ruleID string, errCode int, reason string) []byte {
	if p.cfg.Mode == ModeAudit {
		p.mu.Lock()
		p.stats.AuditedViolations++
		p.mu.Unlock()
		p.log(AuditEvent{
			Direction: "server->client",
			Method:    method,
			Tool:      tool,
			Action:    "audit",
			RuleID:    ruleID,
			Reason:    reason,
		})
		return raw
	}
	p.mu.Lock()
	p.stats.BlockedServerRequests++
	p.stats.BlockedRequests++
	p.mu.Unlock()
	p.log(AuditEvent{
		Direction: "server->client",
		Method:    method,
		Tool:      tool,
		Action:    "block",
		RuleID:    ruleID,
		Reason:    reason,
	})
	blocked := map[string]any{
		"jsonrpc": "2.0",
		"id":      envelope["id"],
		"error": map[string]any{
			"code":    errCode,
			"message": fmt.Sprintf("[Tricut %s] %s", ruleID, reason),
			"data": map[string]any{
				"rule_id": ruleID,
				"method":  method,
				"blocked": true,
			},
		},
	}
	out, err := json.Marshal(blocked)
	if err != nil {
		return raw
	}
	return out
}
