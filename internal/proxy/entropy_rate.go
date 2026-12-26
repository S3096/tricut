package proxy

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"
)

var (
	// Matches candidate base64 or base64url encoded blobs >= 44 chars inside JSON arguments.
	reBase64Blob = regexp.MustCompile(`[A-Za-z0-9+/_-]{44,}={0,2}`)
	// Pure hex blobs >= 40 chars (inspected via hex decoding for hidden secrets before skipping benign SHA digests).
	rePureHexHash = regexp.MustCompile(`^[0-9a-fA-F]{40,}$`)
	// Decoded secret/private-key markers that prove an obfuscated/base64-smuggled secret blob.
	reDecodedSecretMarker = regexp.MustCompile(`(?i)(?:-----BEGIN\s+[A-Z0-9 ]*PRIVATE KEY-----|AKIA[0-9A-Z]{16}|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{12,}|AWS_SECRET_ACCESS_KEY|ANTHROPIC_API_KEY|OPENAI_API_KEY|ssh-rsa\s+AAAA|ssh-ed25519\s+AAAA)`)
)

// ShannonEntropy calculates Shannon entropy in bits per byte for s.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	h := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

// DetectHighEntropySecretBlob catches base64-smuggled private keys / API tokens
// (e.g. `LS0tLS1CRUdJTi...` PEM headers or base64-encoded cloud keys) and abnormally
// high-entropy opaque secret exfiltration blobs embedded in outbound MCP tool arguments.
func DetectHighEntropySecretBlob(argStr string) (string, bool) {
	if len(argStr) < 44 {
		return "", false
	}
	// Fast path: direct base64 PEM header prefix ("-----BEGIN")
	if strings.Contains(argStr, "LS0tLS1CRUdJTi") {
		return "blocked base64-encoded PEM private key exfiltration blob (LS0tLS1CRUdJTi)", true
	}

	candidates := reBase64Blob.FindAllString(argStr, 16)
	for _, tok := range candidates {
		if strings.Contains(tok, "://") {
			continue
		}
		// Inspect even-length hex tokens before treating them as benign SHA digests:
		// catches hex-encoded PEM private keys / cloud tokens while preserving 0% FPR on SHA-256 hashes!
		if rePureHexHash.MatchString(tok) {
			if len(tok)%2 == 0 {
				if hb, err := hex.DecodeString(tok); err == nil && isMostlyPrintable(hb) {
					if m := reDecodedSecretMarker.FindString(string(hb)); m != "" {
						if len(m) > 40 {
							m = m[:40] + "..."
						}
						return fmt.Sprintf("blocked hex-encoded secret/credential blob (%s)", m), true
					}
				}
			}
			continue
		}
		// Try standard and URL-safe base64 decoding to reveal hidden secrets.
		if decoded, ok := tryDecodeBase64(tok); ok {
			if m := reDecodedSecretMarker.FindString(decoded); m != "" {
				if len(m) > 40 {
					m = m[:40] + "..."
				}
				return fmt.Sprintf("blocked base64-encoded secret/credential blob (%s)", m), true
			}
		}
		// Fallback: very long opaque token (>=80 chars, no slashes/spaces) with high Shannon entropy >= 5.35 bits/char.
		if len(tok) >= 80 && !strings.Contains(tok, "/") {
			if ent := ShannonEntropy(tok); ent >= 5.35 {
				return fmt.Sprintf("blocked high-entropy opaque secret blob (len=%d, entropy=%.2f bits/char)", len(tok), ent), true
			}
		}
	}
	return "", false
}

func tryDecodeBase64(s string) (string, bool) {
	// Pad if unpadded base64/base64url
	padded := s
	if rem := len(padded) % 4; rem != 0 {
		padded += strings.Repeat("=", 4-rem)
	}
	if b, err := base64.StdEncoding.DecodeString(padded); err == nil && isMostlyPrintable(b) {
		return string(b), true
	}
	if b, err := base64.URLEncoding.DecodeString(padded); err == nil && isMostlyPrintable(b) {
		return string(b), true
	}
	return "", false
}

func isMostlyPrintable(b []byte) bool {
	if len(b) < 12 {
		return false
	}
	printable := 0
	for _, c := range b {
		if (c >= 0x20 && c <= 0x7e) || c == '\n' || c == '\r' || c == '\t' {
			printable++
		}
	}
	return float64(printable)/float64(len(b)) >= 0.85
}

// CheckToolRate enforces a per-tool 60-second sliding-window rate limit against
// runaway autonomous tool-call loops and exfiltration floods (TRICUT-RT-014).
func (p *PolicyEngine) CheckToolRate(toolName string) (string, string) {
	if p.cfg.MaxToolCallsPerMin < 0 {
		return "", ""
	}
	limit := p.cfg.MaxToolCallsPerMin
	if limit == 0 {
		limit = 30
	}
	key := strings.ToLower(strings.TrimSpace(toolName))
	if key == "" {
		key = "_unnamed"
	}
	now := p.nowFn().UTC()
	cutoff := now.Add(-60 * time.Second)

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.toolRates == nil {
		p.toolRates = make(map[string][]time.Time)
	}
	prev := p.toolRates[key]
	kept := prev[:0]
	for _, ts := range prev {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= limit {
		p.toolRates[key] = kept
		return "TRICUT-RT-014", fmt.Sprintf("per-tool sliding-window rate limit exceeded for %q (%d/%d calls in 60s)", toolName, len(kept), limit)
	}
	kept = append(kept, now)
	p.toolRates[key] = kept
	return "", ""
}
