package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
)

const (
	maxJSONRPCBatchSize = 32
	maxJSONNestingDepth = 48
)

// exceedsJSONDepth scans raw JSON bytes in O(N) time without allocating to reject
// deeply-nested stack-exhaustion / parser-DoS payloads.
func exceedsJSONDepth(raw []byte, limit int) bool {
	depth := 0
	inStr := false
	esc := false
	for _, b := range raw {
		if inStr {
			if esc {
				esc = false
				continue
			}
			if b == '\\' {
				esc = true
				continue
			}
			if b == '"' {
				inStr = false
			}
			continue
		}
		switch b {
		case '"':
			inStr = true
		case '{', '[':
			depth++
			if depth > limit {
				return true
			}
		case '}', ']':
			if depth > 0 {
				depth--
			}
		}
	}
	return false
}

// inspectClientBatch unrolls JSON-RPC 2.0 batch arrays (`[...]`), enforcing a batch size cap
// and inspecting every element individually so attackers cannot smuggle poisoned tool calls
// past object-only JSON-RPC parsers (TRICUT-RT-012).
func (p *PolicyEngine) inspectClientBatch(raw []byte) (bool, []byte) {
	var elems []json.RawMessage
	if err := json.Unmarshal(raw, &elems); err != nil {
		if p.cfg.Mode == ModeAudit {
			p.log(AuditEvent{Direction: "client->server", Method: "jsonrpc/batch", Tool: "mcp-batch", Action: "audit", RuleID: "TRICUT-RT-012", Reason: "malformed JSON-RPC batch array observed in audit mode"})
			return true, nil
		}
		return p.blockBatchPayload("TRICUT-RT-012", "blocked malformed JSON-RPC batch array (fail-closed parser differential defense)")
	}
	if len(elems) > maxJSONRPCBatchSize {
		reason := fmt.Sprintf("blocked oversized JSON-RPC batch bomb (%d > %d items)", len(elems), maxJSONRPCBatchSize)
		return p.blockBatchPayload("TRICUT-RT-012", reason)
	}
	for _, elem := range elems {
		fwd, blockResp := p.InspectClientMessage(elem)
		if !fwd {
			// Wrap blocked element error into a valid JSON-RPC batch response array.
			var errObj any
			if err := json.Unmarshal(blockResp, &errObj); err == nil {
				if wrapped, err := json.Marshal([]any{errObj}); err == nil {
					return false, wrapped
				}
			}
			return false, blockResp
		}
	}
	return true, nil
}

// inspectServerBatch unrolls server->client JSON-RPC batch arrays and inspects/redacts every element.
func (p *PolicyEngine) inspectServerBatch(raw []byte) []byte {
	var elems []json.RawMessage
	if err := json.Unmarshal(raw, &elems); err != nil {
		return raw
	}
	if len(elems) > maxJSONRPCBatchSize {
		p.log(AuditEvent{
			Direction: "server->client",
			Method:    "jsonrpc/batch",
			Tool:      "mcp-batch",
			Action:    "block",
			RuleID:    "TRICUT-RT-012",
			Reason:    fmt.Sprintf("dropped oversized server JSON-RPC batch (%d > %d)", len(elems), maxJSONRPCBatchSize),
		})
		return []byte(`[{"jsonrpc":"2.0","id":null,"error":{"code":-32042,"message":"[Tricut TRICUT-RT-012] Oversized server JSON-RPC batch blocked"}}]`)
	}
	out := make([]json.RawMessage, 0, len(elems))
	for _, elem := range elems {
		out = append(out, json.RawMessage(p.InspectServerMessage(elem)))
	}
	b, err := json.Marshal(out)
	if err != nil {
		return raw
	}
	return b
}

func (p *PolicyEngine) blockBatchPayload(ruleID, reason string) (bool, []byte) {
	if p.cfg.Mode == ModeAudit {
		p.mu.Lock()
		p.stats.AuditedViolations++
		p.mu.Unlock()
		p.log(AuditEvent{
			Direction: "client->server",
			Method:    "jsonrpc/batch",
			Tool:      "mcp-batch",
			Action:    "audit",
			RuleID:    ruleID,
			Reason:    reason,
		})
		return true, nil
	}
	p.mu.Lock()
	p.stats.BlockedRequests++
	p.mu.Unlock()
	p.log(AuditEvent{
		Direction: "client->server",
		Method:    "jsonrpc/batch",
		Tool:      "mcp-batch",
		Action:    "block",
		RuleID:    ruleID,
		Reason:    reason,
	})
	resp, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      nil,
		"error": map[string]any{
			"code":    -32042,
			"message": fmt.Sprintf("[Tricut %s] %s", ruleID, reason),
			"data":    map[string]any{"rule_id": ruleID, "blocked": true},
		},
	})
	return false, resp
}

// ValidateDNSRebinding enforces strict Origin and loopback Host header validation on local
// HTTP/Streamable-HTTP MCP proxy requests to block cross-site DNS Rebinding attacks (CVE-2025-9611).
func ValidateDNSRebinding(r *http.Request) (ruleID, reason string) {
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || !isLoopbackHost(u.Hostname()) {
			return "TRICUT-RT-013", fmt.Sprintf("blocked cross-origin browser request to local MCP proxy (Origin=%q, DNS rebinding / CSRF defense)", origin)
		}
	}
	// If the TCP peer is loopback, Host MUST also be loopback (blocks DNS rebinding like attacker.rebind.io -> 127.0.0.1).
	remoteHost, _, _ := net.SplitHostPort(r.RemoteAddr)
	if isLoopbackHost(remoteHost) && strings.TrimSpace(r.Host) != "" {
		reqHost := r.Host
		if h, _, err := net.SplitHostPort(reqHost); err == nil {
			reqHost = h
		}
		reqHost = strings.Trim(reqHost, "[]")
		if !isLoopbackHost(reqHost) {
			return "TRICUT-RT-013", fmt.Sprintf("blocked DNS rebinding Host header %q on loopback MCP proxy (CVE-2025-9611 defense)", r.Host)
		}
	}
	return "", ""
}

func isLoopbackHost(h string) bool {
	h = strings.ToLower(strings.Trim(strings.TrimSpace(h), "[]"))
	if h == "localhost" || h == "127.0.0.1" || h == "::1" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func isJSONArrayPayload(raw []byte) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && trimmed[0] == '['
}
