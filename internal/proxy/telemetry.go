package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// FormatCEF converts a Tricut runtime AuditEvent into a standard ArcSight Common Event Format
// (CEF:0) line compatible with Splunk, QRadar, Elastic SIEM, Microsoft Sentinel, and Syslog.
func FormatCEF(ev AuditEvent, version string) string {
	if strings.TrimSpace(version) == "" {
		version = "1.0.0"
	}
	sigID := ev.RuleID
	if sigID == "" {
		sigID = "TRICUT-PASS"
	}
	sev := 3
	switch ev.Action {
	case "block":
		sev = 9
	case "sanitize":
		sev = 8
	case "redact":
		sev = 7
	case "audit":
		sev = 5
	}
	name := fmt.Sprintf("AI Agent Runtime %s (%s)", strings.ToUpper(ev.Action), ev.Method)
	tsMS := ev.Timestamp.UnixMilli()
	if ev.Timestamp.IsZero() {
		tsMS = time.Now().UTC().UnixMilli()
	}
	ext := fmt.Sprintf("rt=%d act=%s cs1=%s cs1Label=Tool cs2=%s cs2Label=Direction cs3=%s cs3Label=Policy msg=%s",
		tsMS,
		cefEscapeVal(ev.Action),
		cefEscapeVal(ev.Tool),
		cefEscapeVal(ev.Direction),
		cefEscapeVal(string(ev.Policy)),
		cefEscapeVal(ev.Reason),
	)
	if ev.EntryHash != "" {
		ext += " cs4=" + cefEscapeVal(ev.EntryHash[:min(16, len(ev.EntryHash))]) + " cs4Label=ChainHash"
	}
	return fmt.Sprintf("CEF:0|Tricut|AI-Agent-Firewall|%s|%s|%s|%d|%s",
		cefEscapeHeader(version),
		cefEscapeHeader(sigID),
		cefEscapeHeader(name),
		sev,
		ext,
	)
}

// ExportOTLPJSON encodes a slice of runtime AuditEvents into a zero-dependency OpenTelemetry
// OTLP/JSON ExportTraceServiceRequest adhering to 2026 GenAI & MCP semantic conventions
// (`gen_ai.operation.name`, `mcp.method.name`, `gen_ai.tool.name`, `gen_ai.evaluation.result`, `error.type`).
func ExportOTLPJSON(events []AuditEvent, serviceName, serviceVersion string) ([]byte, error) {
	if strings.TrimSpace(serviceName) == "" {
		serviceName = "tricut-firewall"
	}
	if strings.TrimSpace(serviceVersion) == "" {
		serviceVersion = "1.0.0"
	}
	spans := make([]map[string]any, 0, len(events))
	for i, ev := range events {
		ts := ev.Timestamp
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		startNano := fmt.Sprintf("%d", ts.UnixNano())
		endNano := fmt.Sprintf("%d", ts.Add(time.Millisecond).UnixNano())

		opName := "execute_tool"
		if strings.HasPrefix(ev.Method, "llm/") {
			opName = "chat"
		} else if strings.HasPrefix(ev.Method, "tasks/") || strings.HasPrefix(ev.Method, "message/") {
			opName = "invoke_agent"
		}

		seed := fmt.Sprintf("%s|%s|%d|%d", ev.EntryHash, ev.Method, ts.UnixNano(), i)
		sum := sha256.Sum256([]byte(seed))
		traceID := hex.EncodeToString(sum[:16])
		spanID := hex.EncodeToString(sum[16:24])

		attrs := []map[string]any{
			otelAttr("gen_ai.operation.name", opName),
			otelAttr("mcp.method.name", ev.Method),
			otelAttr("gen_ai.tool.name", ev.Tool),
			otelAttr("gen_ai.evaluation.result", ev.Action),
			otelAttr("tricut.direction", ev.Direction),
			otelAttr("tricut.policy", string(ev.Policy)),
		}
		if ev.RuleID != "" {
			attrs = append(attrs, otelAttr("tricut.rule_id", ev.RuleID))
		}
		if ev.EntryHash != "" {
			attrs = append(attrs, otelAttr("tricut.chain_hash", ev.EntryHash))
		}
		statusCode := 1 // STATUS_CODE_OK
		if ev.Action == "block" {
			statusCode = 2 // STATUS_CODE_ERROR
			attrs = append(attrs, otelAttr("error.type", ev.RuleID))
		}

		spanName := fmt.Sprintf("%s %s", opName, ev.Tool)
		if strings.TrimSpace(ev.Tool) == "" {
			spanName = ev.Method
		}
		spans = append(spans, map[string]any{
			"traceId":           traceID,
			"spanId":            spanID,
			"name":              strings.TrimSpace(spanName),
			"kind":              2, // SPAN_KIND_SERVER
			"startTimeUnixNano": startNano,
			"endTimeUnixNano":   endNano,
			"attributes":        attrs,
			"status": map[string]any{
				"code":    statusCode,
				"message": ev.Reason,
			},
		})
	}

	payload := map[string]any{
		"resourceSpans": []map[string]any{
			{
				"resource": map[string]any{
					"attributes": []map[string]any{
						otelAttr("service.name", serviceName),
						otelAttr("service.version", serviceVersion),
						otelAttr("telemetry.sdk.name", "tricut-otel-zero-dep"),
					},
				},
				"scopeSpans": []map[string]any{
					{
						"scope": map[string]any{
							"name":    "github.com/S3096/tricut/internal/proxy",
							"version": serviceVersion,
						},
						"spans": spans,
					},
				},
			},
		},
	}
	return json.MarshalIndent(payload, "", "  ")
}

func otelAttr(key, val string) map[string]any {
	return map[string]any{
		"key":   key,
		"value": map[string]string{"stringValue": val},
	}
}

func cefEscapeHeader(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `|`, `\|`)
	return strings.ReplaceAll(strings.ReplaceAll(s, "\n", " "), "\r", " ")
}

func cefEscapeVal(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `=`, `\=`)
	return strings.ReplaceAll(strings.ReplaceAll(s, "\n", " "), "\r", " ")
}
