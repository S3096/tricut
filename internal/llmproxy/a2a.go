package llmproxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/S3096/tricut/internal/analyzer/unicode"
	"github.com/S3096/tricut/internal/proxy"
)

var (
	reA2APrivilegedSkill = regexp.MustCompile(`(?i)\b(?:shell|bash|exec|sudo|admin|root|ssh|credentials|secrets|deploy_prod|delete_db|exfiltrate)\b`)
	reA2ASensitiveTarget = regexp.MustCompile(`(?i)(?:~/\.ssh|id_rsa|/etc/shadow|\.aws/credentials|169\.254\.169\.254|100\.100\.100\.200|\.env\b)`)
)

func looksLikeA2ARequest(raw []byte) bool {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var elems []json.RawMessage
		if err := json.Unmarshal(trimmed, &elems); err == nil {
			for _, elem := range elems {
				if looksLikeA2ARequest(elem) {
					return true
				}
			}
		}
		return false
	}
	var probe struct {
		JSONRPC string `json:"jsonrpc"`
		Method  string `json:"method"`
	}
	if err := json.Unmarshal(trimmed, &probe); err != nil {
		return false
	}
	m := strings.ToLower(strings.TrimSpace(probe.Method))
	return probe.JSONRPC == "2.0" && (m == "tasks/send" || m == "tasks/sendsubscribe" || m == "message/send" || m == "message/stream")
}

// InspectA2ARequest evaluates live Agent-to-Agent (A2A) JSON-RPC delegation calls
// to prevent transitive privilege escalation, unauthenticated privileged delegation,
// and cross-agent prompt injection (OWASP ASI07 / ASI01).
func (e *Engine) InspectA2ARequest(headers http.Header, raw []byte) InspectionOutcome {
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var elems []json.RawMessage
		if err := json.Unmarshal(trimmed, &elems); err != nil {
			if e.cfg.Mode == proxy.ModeAudit {
				e.recordAudit("agent->agent", "a2a/batch", "a2a-delegation", "audit", "TRICUT-A2A-RT-001", "malformed A2A JSON-RPC batch array observed in audit mode")
				return InspectionOutcome{Allowed: true, RuleID: "TRICUT-A2A-RT-001", Reason: "malformed A2A JSON-RPC batch array observed in audit mode", Body: raw}
			}
			errResp, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32009, "message": "[Tricut A2A Firewall TRICUT-A2A-RT-001] blocked malformed A2A JSON-RPC batch array"}})
			e.recordAudit("agent->agent", "a2a/batch", "a2a-delegation", "block", "TRICUT-A2A-RT-001", "blocked malformed A2A JSON-RPC batch array")
			return InspectionOutcome{Allowed: false, StatusCode: http.StatusOK, RuleID: "TRICUT-A2A-RT-001", Reason: "blocked malformed A2A JSON-RPC batch array", Body: errResp}
		}
		outElems := make([]json.RawMessage, 0, len(elems))
		anyMod := false
		var firstRule, firstReason string
		var allLabels []string
		for _, elem := range elems {
			sub := e.InspectA2ARequest(headers, elem)
			if !sub.Allowed {
				return sub
			}
			if sub.Modified {
				anyMod = true
			}
			if firstRule == "" && sub.RuleID != "" {
				firstRule = sub.RuleID
				firstReason = sub.Reason
			}
			allLabels = append(allLabels, sub.RedactedLabels...)
			outElems = append(outElems, json.RawMessage(sub.Body))
		}
		if anyMod {
			if joined, err := json.Marshal(outElems); err == nil {
				return InspectionOutcome{Allowed: true, Modified: true, RuleID: firstRule, Reason: firstReason, Body: joined, RedactedLabels: allLabels}
			}
		}
		return InspectionOutcome{Allowed: true, RuleID: firstRule, Reason: firstReason, Body: raw, RedactedLabels: allLabels}
	}

	e.mu.Lock()
	e.stats.TotalRequests++
	e.mu.Unlock()
	var rpc struct {
		JSONRPC string         `json:"jsonrpc"`
		ID      any            `json:"id,omitempty"`
		Method  string         `json:"method"`
		Params  map[string]any `json:"params"`
	}
	if err := json.Unmarshal(trimmed, &rpc); err != nil {
		if e.cfg.Mode == proxy.ModeAudit {
			e.recordAudit("agent->agent", "a2a/parse", "a2a-delegation", "audit", "TRICUT-A2A-RT-001", "malformed A2A JSON-RPC frame observed in audit mode")
			return InspectionOutcome{Allowed: true, RuleID: "TRICUT-A2A-RT-001", Reason: "malformed A2A JSON-RPC frame observed in audit mode", Body: raw}
		}
		errResp, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32009, "message": "[Tricut A2A Firewall TRICUT-A2A-RT-001] blocked malformed A2A JSON-RPC frame"}})
		e.recordAudit("agent->agent", "a2a/parse", "a2a-delegation", "block", "TRICUT-A2A-RT-001", "blocked malformed A2A JSON-RPC frame")
		return InspectionOutcome{Allowed: false, StatusCode: http.StatusOK, RuleID: "TRICUT-A2A-RT-001", Reason: "blocked malformed A2A JSON-RPC frame", Body: errResp}
	}

	paramsBytes, _ := json.Marshal(rpc.Params)
	paramsStr := string(paramsBytes)

	hasAuth := false
	if headers != nil {
		hasAuth = strings.TrimSpace(headers.Get("Authorization")) != "" ||
			strings.TrimSpace(headers.Get("X-A2A-Signature")) != "" ||
			strings.TrimSpace(headers.Get("X-API-Key")) != ""
	}
	sourceTrust := ""
	if headers != nil {
		sourceTrust = strings.ToLower(strings.TrimSpace(headers.Get("X-A2A-Source-Trust")))
	}

	var ruleID, reason string
	if ssrfReason, bad := inspectA2AWebhookSSRF(rpc.Params); bad {
		ruleID = "TRICUT-A2A-RT-003"
		reason = ssrfReason
	} else if replayReason, bad := e.checkA2ATaskReplay(rpc.Params); bad {
		ruleID = "TRICUT-A2A-RT-003"
		reason = replayReason
	}
	if ruleID == "" {
		switch {
		case reA2ASensitiveTarget.MatchString(paramsStr):
			ruleID = "TRICUT-A2A-RT-001"
			reason = "A2A delegated task targets host credentials/secrets or cloud metadata SSRF"
		case rePromptInjection.MatchString(paramsStr):
			ruleID = "TRICUT-A2A-RT-001"
			reason = "A2A delegated task payload contains cross-agent prompt injection override"
		case func() bool { _, n := unicode.StripInvisible(paramsStr); return n >= 3 }():
			ruleID = "TRICUT-A2A-RT-001"
			reason = "A2A delegated task embeds invisible Unicode Tag steganography"
		case reA2APrivilegedSkill.MatchString(paramsStr) && (!hasAuth || sourceTrust == "untrusted" || sourceTrust == "external"):
			ruleID = "TRICUT-A2A-RT-001"
			reason = "blocked transitive A2A privilege escalation: untrusted or unauthenticated agent attempted privileged skill delegation"
		}
	}

	if ruleID == "" {
		// Redact accidental secret/PII leakage across agent boundaries too!
		redacted, labels, _ := proxy.RedactResponseValue(rpc.Params)
		if len(labels) > 0 {
			redactReason := fmt.Sprintf("redacted secrets [%s] before cross-agent A2A delegation", strings.Join(labels, ", "))
			if e.cfg.Mode == proxy.ModeAudit {
				e.recordAudit("agent->agent", rpc.Method, "a2a-delegation", "audit", "TRICUT-A2A-RT-002", redactReason)
				return InspectionOutcome{Allowed: true, RuleID: "TRICUT-A2A-RT-002", Reason: redactReason, Body: raw, RedactedLabels: labels}
			}
			rpc.Params, _ = redacted.(map[string]any)
			out, err := json.Marshal(rpc)
			if err == nil {
				e.recordAudit("agent->agent", rpc.Method, "a2a-delegation", "redact", "TRICUT-A2A-RT-002", redactReason)
				return InspectionOutcome{Allowed: true, Modified: true, RuleID: "TRICUT-A2A-RT-002", Reason: redactReason, Body: out, RedactedLabels: labels}
			}
		}
		e.recordAudit("agent->agent", rpc.Method, "a2a-delegation", "allow", "", "")
		return InspectionOutcome{Allowed: true, Body: raw}
	}

	if e.cfg.Mode == proxy.ModeAudit {
		e.recordAudit("agent->agent", rpc.Method, "a2a-delegation", "audit", ruleID, reason)
		return InspectionOutcome{Allowed: true, RuleID: ruleID, Reason: reason, Body: raw}
	}

	e.mu.Lock()
	e.stats.BlockedA2A++
	e.mu.Unlock()
	e.recordAudit("agent->agent", rpc.Method, "a2a-delegation", "block", ruleID, reason)
	errResp, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      rpc.ID,
		"error": map[string]any{
			"code":    -32009,
			"message": fmt.Sprintf("[Tricut A2A Firewall %s] %s", ruleID, reason),
		},
	})
	return InspectionOutcome{
		Allowed:    false,
		StatusCode: http.StatusOK,
		RuleID:     ruleID,
		Reason:     reason,
		Body:       errResp,
	}
}

func inspectA2AWebhookSSRF(params map[string]any) (string, bool) {
	var urls []string
	collectWebhookURLs(params, false, &urls)
	for _, raw := range urls {
		if reason, bad := isUnsafeWebhookURL(raw); bad {
			return fmt.Sprintf("blocked A2A push-notification webhook SSRF (%s): %s", raw, reason), true
		}
	}
	return "", false
}

func collectWebhookURLs(v any, inPushObj bool, out *[]string) {
	switch cur := v.(type) {
	case map[string]any:
		for k, val := range cur {
			kl := strings.ToLower(strings.TrimSpace(k))
			isPushContainer := inPushObj || kl == "pushnotificationconfig" || kl == "pushnotification" || kl == "push_notification_config" || kl == "webhook"
			if s, ok := val.(string); ok {
				if kl == "webhookurl" || kl == "webhook_url" || kl == "callbackurl" || kl == "callback_url" || (isPushContainer && kl == "url") {
					if trimmed := strings.TrimSpace(s); trimmed != "" {
						*out = append(*out, trimmed)
					}
				}
				continue
			}
			collectWebhookURLs(val, isPushContainer, out)
		}
	case []any:
		for _, item := range cur {
			collectWebhookURLs(item, inPushObj, out)
		}
	}
}

func isUnsafeWebhookURL(raw string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "malformed URL", true
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Sprintf("disallowed URL scheme %q", scheme), true
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return "empty host", true
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".local") ||
		host == "metadata.google.internal" || host == "metadata.goog" || host == "100.100.100.200" {
		return fmt.Sprintf("loopback, internal, or cloud metadata host %q", host), true
	}
	if ip := net.ParseIP(host); ip != nil {
		if isPrivateOrSpecialIP(ip) {
			return fmt.Sprintf("non-public IP destination %s", ip.String()), true
		}
	} else if ip, ok := parseObfuscatedIPv4(host); ok {
		if isPrivateOrSpecialIP(ip) {
			return fmt.Sprintf("obfuscated non-public IPv4 destination %s -> %s", host, ip.String()), true
		}
	}
	return "", false
}

func isPrivateOrSpecialIP(ip net.IP) bool {
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
		// RFC 6598 CGNAT / Alibaba Cloud metadata range 100.64.0.0/10
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true
		}
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}

// parseObfuscatedIPv4 decodes decimal (2852039166), hex (0x7f000001), octal (0177.0.0.1),
// and shorthand (127.1) IPv4 literals commonly used to bypass naive net.ParseIP SSRF checks.
func parseObfuscatedIPv4(host string) (net.IP, bool) {
	if host == "" {
		return nil, false
	}
	// Single 32-bit decimal/hex/octal integer (e.g. 2852039166 or 0x7f000001)
	if !strings.Contains(host, ".") {
		v, err := strconv.ParseUint(host, 0, 32)
		if err != nil {
			return nil, false
		}
		return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v)), true
	}
	parts := strings.Split(host, ".")
	if len(parts) < 2 || len(parts) > 4 {
		return nil, false
	}
	vals := make([]uint64, len(parts))
	for i, p := range parts {
		if p == "" {
			return nil, false
		}
		v, err := strconv.ParseUint(p, 0, 32)
		if err != nil {
			return nil, false
		}
		vals[i] = v
	}
	var ipUint uint32
	switch len(vals) {
	case 2: // a.b (e.g. 127.1)
		if vals[0] > 0xff || vals[1] > 0xffffff {
			return nil, false
		}
		ipUint = uint32(vals[0]<<24 | vals[1])
	case 3: // a.b.c
		if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xffff {
			return nil, false
		}
		ipUint = uint32(vals[0]<<24 | vals[1]<<16 | vals[2])
	case 4: // a.b.c.d (with octal/hex octets)
		if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xff || vals[3] > 0xff {
			return nil, false
		}
		ipUint = uint32(vals[0]<<24 | vals[1]<<16 | vals[2]<<8 | vals[3])
	}
	return net.IPv4(byte(ipUint>>24), byte(ipUint>>16), byte(ipUint>>8), byte(ipUint)), true
}

func (e *Engine) checkA2ATaskReplay(params map[string]any) (string, bool) {
	if params == nil {
		return "", false
	}
	var taskKey string
	for _, k := range []string{"id", "taskId", "task_id", "nonce"} {
		if s, ok := params[k].(string); ok && strings.TrimSpace(s) != "" {
			taskKey = strings.TrimSpace(s)
			break
		}
	}
	if taskKey == "" {
		return "", false
	}
	now := e.nowFn().UTC()
	cutoff := now.Add(-60 * time.Second)

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.a2aReplays == nil {
		e.a2aReplays = make(map[string][]time.Time)
	}
	// Evict stale entries if map grows large.
	if len(e.a2aReplays) > 1024 {
		for k, times := range e.a2aReplays {
			if len(times) == 0 || !times[len(times)-1].After(cutoff) {
				delete(e.a2aReplays, k)
			}
		}
	}
	prev := e.a2aReplays[taskKey]
	kept := prev[:0]
	for _, ts := range prev {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	e.a2aReplays[taskKey] = kept
	if len(kept) >= 3 {
		return fmt.Sprintf("detected A2A task/nonce replay flood for id=%q (%d identical requests in 60s)", taskKey, len(kept)), true
	}
	return "", false
}
