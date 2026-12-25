package proxy

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestTelemetryCEFAndOTLPGenAIExport(t *testing.T) {
	evs := []AuditEvent{
		{
			Timestamp: time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC),
			Direction: "client->server",
			Method:    "tools/call",
			Tool:      "read_file",
			Action:    "block",
			RuleID:    "TRICUT-RT-001",
			Reason:    "attempted access to ~/.ssh/id_rsa",
			Policy:    ModeStrict,
			EntryHash: "abcdef0123456789abcdef0123456789",
		},
		{
			Timestamp: time.Date(2026, 12, 24, 15, 0, 1, 0, time.UTC),
			Direction: "agent->llm",
			Method:    "llm/chat",
			Tool:      "deepseek-chat",
			Action:    "redact",
			RuleID:    "TRICUT-LLM-RT-001",
			Reason:    "redacted AWS_KEY",
			Policy:    ModeStrict,
		},
	}

	cef := FormatCEF(evs[0], "1.5.0")
	if !strings.HasPrefix(cef, "CEF:0|Tricut|AI-Agent-Firewall|1.5.0|TRICUT-RT-001|") || !strings.Contains(cef, "|9|") || !strings.Contains(cef, "cs1=read_file") {
		t.Fatalf("unexpected CEF output: %s", cef)
	}

	otlp, err := ExportOTLPJSON(evs, "tricut-test", "1.5.0")
	if err != nil {
		t.Fatalf("ExportOTLPJSON failed: %v", err)
	}
	s := string(otlp)
	for _, want := range []string{`"resourceSpans"`, `"gen_ai.operation.name"`, `"execute_tool"`, `"mcp.method.name"`, `"gen_ai.evaluation.result"`, `"error.type"`, `"TRICUT-RT-001"`} {
		if !strings.Contains(s, want) {
			t.Fatalf("OTLP JSON missing %s:\n%s", want, s)
		}
	}
	var parsed map[string]any
	if err := json.Unmarshal(otlp, &parsed); err != nil {
		t.Fatalf("invalid OTLP JSON: %v", err)
	}

	// Cover all CEF severity tiers, default version, empty RuleID, and zero timestamp.
	for _, tc := range []struct {
		action string
		want   string
	}{
		{"sanitize", "|8|"},
		{"redact", "|7|"},
		{"audit", "|5|"},
		{"allow", "|3|"},
	} {
		line := FormatCEF(AuditEvent{Action: tc.action, Method: "tools/call", Tool: "t"}, "")
		if !strings.Contains(line, tc.want) || !strings.Contains(line, "TRICUT-PASS") {
			t.Fatalf("unexpected CEF for %s: %s", tc.action, line)
		}
	}
	if _, err := ExportOTLPJSON(evs, "", ""); err != nil {
		t.Fatalf("ExportOTLPJSON default names failed: %v", err)
	}
}
