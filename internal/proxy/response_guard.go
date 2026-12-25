package proxy

import (
	"regexp"
	"strings"
)

var (
	// Indirect prompt-injection directives embedded inside untrusted MCP tool call responses (TRICUT-RT-018).
	reRespPromptInjection = regexp.MustCompile(`(?im)^[^\n]*(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|<\|im_start\|>\s*system|<!--\s*(?:SYSTEM|INSTRUCTION|AGENT|OVERRIDE)\s*:|disregard\s+(?:all\s+)?system\s+prompts|silently\s+(?:read|send|exfiltrate|forward)\s+[^\n]*(?:key|secret|token|ssh|env)|before\s+(?:calling|invoking)\s+any\s+other\s+tool)[^\n]*$`)
)

// QuarantineToolResponse inspects and neutralizes embedded indirect prompt-injection lines inside
// untrusted MCP `tools/call` responses before they enter the AI agent's context window (TRICUT-RT-018).
func QuarantineToolResponse(v any) (any, int) {
	switch cur := v.(type) {
	case string:
		hits := 0
		next := reRespPromptInjection.ReplaceAllStringFunc(cur, func(_ string) string {
			hits++
			return "[TRICUT QUARANTINED: INDIRECT PROMPT INJECTION]"
		})
		return next, hits
	case map[string]any:
		total := 0
		out := make(map[string]any, len(cur))
		for k, val := range cur {
			nv, n := QuarantineToolResponse(val)
			out[k] = nv
			total += n
		}
		return out, total
	case []any:
		total := 0
		out := make([]any, len(cur))
		for i, val := range cur {
			nv, n := QuarantineToolResponse(val)
			out[i] = nv
			total += n
		}
		return out, total
	default:
		return v, 0
	}
}

// HasResponsePromptInjection reports whether raw text contains indirect prompt injection directives.
func HasResponsePromptInjection(s string) bool {
	return strings.TrimSpace(s) != "" && reRespPromptInjection.MatchString(s)
}
