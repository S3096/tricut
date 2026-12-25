package proxy

import (
	"regexp"
	"strings"
)

var (
	// Matches 7-bit CSI, 8-bit C1 CSI (\x9b), OSC (both terminated and unterminated),
	// DCS/APC/PM sequences, and standalone ESC single-char sequences.
	reANSIEscape = regexp.MustCompile(`(?:\x1b\[[0-9;?]*[ -/]*[@-~]|\x9b[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b\n]*(?:\x07|\x1b\\)?|\x1b[PX^_][^\x1b]*\x1b\\|\x1b[@-Z\\-_])`)
	// Matches bare carriage-return line-jumping/overwrite spoofing (`\r` not part of `\r\n`).
	reBareCR = regexp.MustCompile(`\r([^\n]|$)`)
)

// StripANSIAndLineJump strips terminal ANSI CSI/OSC/DCS escape sequences (including OSC 8
// deceptive links & OSC 52 clipboard hijacks) and bare CR line-jumping spoofing (TRICUT-RT-015).
func StripANSIAndLineJump(s string) (string, int) {
	if !strings.ContainsAny(s, "\x1b\x9b\r") {
		return s, 0
	}
	count := 0
	cleaned := reANSIEscape.ReplaceAllStringFunc(s, func(_ string) string {
		count++
		return ""
	})
	if strings.ContainsRune(cleaned, '\r') {
		cleaned = reBareCR.ReplaceAllStringFunc(cleaned, func(m string) string {
			count++
			if len(m) > 1 {
				return m[1:]
			}
			return ""
		})
	}
	return cleaned, count
}

// SanitizeValueANSI recursively scrubs ANSI escape sequences and line-jumping characters from JSON values.
func SanitizeValueANSI(v any) (any, int) {
	switch cur := v.(type) {
	case string:
		return StripANSIAndLineJump(cur)
	case map[string]any:
		total := 0
		out := make(map[string]any, len(cur))
		for k, val := range cur {
			nv, n := SanitizeValueANSI(val)
			out[k] = nv
			total += n
		}
		return out, total
	case []any:
		total := 0
		out := make([]any, len(cur))
		for i, val := range cur {
			nv, n := SanitizeValueANSI(val)
			out[i] = nv
			total += n
		}
		return out, total
	default:
		return v, 0
	}
}
