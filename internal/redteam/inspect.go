package redteam

import (
	"bufio"
	"bytes"
	"encoding/json"
	"strings"
	"time"

	"github.com/S3096/tricut/internal/llmproxy"
	"github.com/S3096/tricut/internal/proxy"
	"github.com/S3096/tricut/internal/semanticguard"
	"github.com/S3096/tricut/internal/version"
)

// InspectRequest specifies a live interactive payload inspection against Tricut's real Go firewall engines.
type InspectRequest struct {
	Direction string `json:"direction"` // "client->server" | "server->client" | "llm-request" | "a2a-task"
	Mode      string `json:"mode"`      // "strict" | "audit"
	Payload   string `json:"payload"`   // Raw JSON-RPC / LLM / A2A frame bytes
}

// InspectResult captures the exact verdict, wire transformation, timing, and SHA-256 audit proof
// produced by Tricut's real Go PolicyEngine / LLMProxy engine.
type InspectResult struct {
	OK              bool               `json:"ok"`
	Error           string             `json:"error,omitempty"`
	Engine          string             `json:"engine"`
	Direction       string             `json:"direction"`
	Mode            string             `json:"mode"`
	Action          string             `json:"action"` // "block" | "sanitize" | "redact" | "allow"
	Forwarded       bool               `json:"forwarded"`
	Modified        bool               `json:"modified"`
	RuleID          string             `json:"rule_id,omitempty"`
	Reason          string             `json:"reason,omitempty"`
	InputJSON       string             `json:"input_json"`
	OutputJSON      string             `json:"output_json"`
	LatencyUS       int64              `json:"latency_us"`
	ExecutedAt      string             `json:"executed_at"`
	AuditEvents     []proxy.AuditEvent `json:"audit_events,omitempty"`
	AuditChainHash  string             `json:"audit_chain_hash,omitempty"`
	AuditChainValid bool               `json:"audit_chain_valid"`
}

func prettyJSONOrRaw(raw []byte) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return ""
	}
	var buf bytes.Buffer
	if json.Indent(&buf, trimmed, "", "  ") == nil {
		return buf.String()
	}
	return string(trimmed)
}

func truncateSnippet(s string, max int) string {
	s = strings.TrimSpace(s)
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max]) + "…"
}

// InspectFrame executes a single user-supplied JSON-RPC / LLM / A2A frame through Tricut's
// real in-memory Go runtime firewall and returns the wire output plus SHA-256 audit proof.
func InspectFrame(req InspectRequest) InspectResult {
	dir := strings.ToLower(strings.TrimSpace(req.Direction))
	if dir == "" {
		dir = "client->server"
	}
	mode := proxy.ModeStrict
	if strings.EqualFold(strings.TrimSpace(req.Mode), "audit") {
		mode = proxy.ModeAudit
	}
	rawStr := strings.TrimSpace(req.Payload)
	if rawStr == "" {
		return InspectResult{
			OK:        false,
			Error:     "payload cannot be empty",
			Engine:    "tricut-go v" + version.Version,
			Direction: dir,
			Mode:      string(mode),
		}
	}
	if len(rawStr) > 65536 {
		return InspectResult{
			OK:        false,
			Error:     "payload exceeds 64 KB interactive sandbox limit",
			Engine:    "tricut-go v" + version.Version,
			Direction: dir,
			Mode:      string(mode),
		}
	}

	raw := []byte(rawStr)
	var auditBuf bytes.Buffer
	start := time.Now()

	res := InspectResult{
		OK:         true,
		Engine:     "tricut-go v" + version.Version,
		Direction:  dir,
		Mode:       string(mode),
		InputJSON:  prettyJSONOrRaw(raw),
		ExecutedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}

	switch dir {
	case "client->server":
		eng := proxy.NewPolicyEngine(proxy.Config{
			Mode:     mode,
			AuditOut: &auditBuf,
		})
		fwd, blockResp := eng.InspectClientMessage(raw)
		res.Forwarded = fwd
		if !fwd {
			res.Action = "block"
			res.Modified = true
			res.OutputJSON = prettyJSONOrRaw(blockResp)
		} else {
			res.Action = "allow"
			res.Modified = false
			res.OutputJSON = prettyJSONOrRaw(raw)
		}

	case "server->client":
		eng := proxy.NewPolicyEngine(proxy.Config{
			Mode:     mode,
			AuditOut: &auditBuf,
		})
		out := eng.InspectServerMessage(raw)
		res.Forwarded = true
		res.Modified = !bytes.Equal(bytes.TrimSpace(out), bytes.TrimSpace(raw))
		res.OutputJSON = prettyJSONOrRaw(out)
		if res.Modified {
			if strings.Contains(string(out), "[REDACTED:") {
				res.Action = "redact"
			} else {
				res.Action = "sanitize"
			}
		} else {
			res.Action = "allow"
		}

	case "llm-request":
		llmEng := llmproxy.NewEngine(llmproxy.Config{
			Mode:          mode,
			AuditOut:      &auditBuf,
			SemanticGuard: semanticguard.New(semanticguard.Options{Enabled: true}),
		})
		out := llmEng.InspectLLMRequest("redteam-sandbox", raw)
		res.Forwarded = out.Allowed
		res.Modified = out.Modified
		res.RuleID = out.RuleID
		res.Reason = out.Reason
		res.OutputJSON = prettyJSONOrRaw(out.Body)
		switch {
		case !out.Allowed:
			res.Action = "block"
		case out.Modified:
			res.Action = "redact"
		default:
			res.Action = "allow"
		}

	case "a2a-task":
		llmEng := llmproxy.NewEngine(llmproxy.Config{
			Mode:     mode,
			AuditOut: &auditBuf,
		})
		out := llmEng.InspectA2ARequest(nil, raw)
		res.Forwarded = out.Allowed
		res.Modified = out.Modified
		res.RuleID = out.RuleID
		res.Reason = out.Reason
		res.OutputJSON = prettyJSONOrRaw(out.Body)
		switch {
		case !out.Allowed:
			res.Action = "block"
		case out.Modified:
			res.Action = "redact"
		default:
			res.Action = "allow"
		}

	default:
		return InspectResult{
			OK:        false,
			Error:     "unsupported direction: " + dir,
			Engine:    "tricut-go v" + version.Version,
			Direction: dir,
			Mode:      string(mode),
		}
	}

	res.LatencyUS = time.Since(start).Microseconds()
	if res.LatencyUS < 1 {
		res.LatencyUS = 1
	}

	var events []proxy.AuditEvent
	sc := bufio.NewScanner(&auditBuf)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		var ev proxy.AuditEvent
		if err := json.Unmarshal(sc.Bytes(), &ev); err == nil {
			events = append(events, ev)
		}
	}
	res.AuditEvents = events
	if len(events) > 0 {
		chainSt := proxy.VerifyAuditChainEvents(events)
		res.AuditChainValid = chainSt.Valid
		res.AuditChainHash = chainSt.HeadHash
		// Pick the highest-signal violation event (block > redact > sanitize > audit) rather than only the trailing allow.
		chosen := events[len(events)-1]
		for _, ev := range events {
			if ev.Action == "block" {
				chosen = ev
				break
			}
			if ev.RuleID != "" && (chosen.RuleID == "" || chosen.Action == "allow") {
				chosen = ev
			}
		}
		if dir == "server->client" && chosen.Action == "block" {
			res.Action = "block"
			res.Forwarded = false
			res.Modified = true
		}
		if res.RuleID == "" {
			res.RuleID = chosen.RuleID
		}
		if res.Reason == "" {
			res.Reason = chosen.Reason
		}
		if chosen.Action != "" && res.Action == "allow" && mode == proxy.ModeAudit && chosen.RuleID != "" {
			res.Action = "audit_alert"
		}
	} else {
		res.AuditChainValid = true
	}

	if res.Reason == "" {
		switch res.Action {
		case "allow":
			res.Reason = "No policy violations detected — frame forwarded cleanly."
		case "sanitize":
			res.Reason = "Malicious prompt directives or poisoned tool metadata stripped in flight."
		case "redact":
			res.Reason = "Credentials or covert invisible tags redacted in flight."
		case "block":
			res.Reason = "Frame rejected by Tricut Zero-Trust runtime policy."
		}
	}

	return res
}
