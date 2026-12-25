package proxy

import (
	"fmt"
	"regexp"
)

var (
	// GTFOBins / CVE-2026-25130 argument-injection patterns hidden inside tool parameters.
	reArgInjectionPatterns = []struct {
		label string
		re    *regexp.Regexp
	}{
		{"find -exec argument injection", regexp.MustCompile(`(?i)(?:\b(?:find|fd)\b[^"\n]{0,120}(?:\s|^)-(?:exec|execdir|ok|okdir)\b|"(?:-(?:exec|execdir|ok|okdir))")`)},
		{"tar checkpoint-action exec injection", regexp.MustCompile(`(?i)--checkpoint-action\s*=\s*exec=`)},
		{"git core.sshCommand / upload-pack RCE", regexp.MustCompile(`(?i)(?:core\.sshCommand\s*=|core\.fsmonitor\s*=|--(?:upload|receive)-pack\s*=|ext::sh\b)`)},
		{"ssh ProxyCommand / LocalCommand injection", regexp.MustCompile(`(?i)(?:-o\s*["']?(?:ProxyCommand|LocalCommand)\s*=|"(?:ProxyCommand|LocalCommand)\s*=)`)},
		{"rsync shell transport injection", regexp.MustCompile(`(?i)\brsync\b[^"\n]{0,100}(?:\s-e\s|--rsh\s*=)`)},
		{"npm script-shell override", regexp.MustCompile(`(?i)--script-shell\s*=`)},
		{"awk system() command execution", regexp.MustCompile(`(?i)\b(?:awk|gawk|mawk)\b[^"\n]{0,120}\bsystem\s*\(`)},
		{"xargs shell execution flag", regexp.MustCompile(`(?i)\bxargs\b[^"\n]{0,120}\b(?:ba|z)?sh\s+-c\b`)},
	}
)

// DetectArgumentInjection catches GTFOBins and CVE-2026-25130 tool argument-injection flags
// (e.g., `find -exec`, `git --upload-pack=`, `tar --checkpoint-action=exec=`, `ssh -o ProxyCommand=`)
// smuggled into ostensibly benign search/file/VCS MCP tool calls (TRICUT-RT-017).
func DetectArgumentInjection(argStr string) (string, bool) {
	for _, pat := range reArgInjectionPatterns {
		if m := pat.re.FindString(argStr); m != "" {
			if len(m) > 80 {
				m = m[:80] + "..."
			}
			return fmt.Sprintf("blocked %s (CVE-2026-25130): %s", pat.label, m), true
		}
	}
	return "", false
}
