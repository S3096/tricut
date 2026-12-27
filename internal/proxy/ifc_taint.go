package proxy

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// ConfLevel represents the Information-Flow Control (IFC) confidentiality lattice level.
type ConfLevel int

const (
	ConfPublic   ConfLevel = 0
	ConfInternal ConfLevel = 1
	ConfSecret   ConfLevel = 2
)

func (c ConfLevel) String() string {
	switch c {
	case ConfSecret:
		return "SECRET"
	case ConfInternal:
		return "INTERNAL"
	default:
		return "PUBLIC"
	}
}

// IntegLevel represents the Information-Flow Control (IFC) integrity lattice level.
type IntegLevel int

const (
	IntegTrusted   IntegLevel = 0
	IntegUntrusted IntegLevel = 1
)

func (i IntegLevel) String() string {
	switch i {
	case IntegUntrusted:
		return "UNTRUSTED"
	default:
		return "TRUSTED"
	}
}

// IFCSnapshot summarizes the active session's dual-label IFC security state.
type IFCSnapshot struct {
	Confidentiality   string   `json:"confidentiality"`
	Integrity         string   `json:"integrity"`
	TrackedTokens     int      `json:"tracked_tokens"`
	TrackedShingles   int      `json:"tracked_shingles"`
	AllowedRecipients []string `json:"allowed_recipients,omitempty"`
	AllowedDomains    []string `json:"allowed_domains,omitempty"`
}

type trackedSecret struct {
	label    string
	rawLower string
	b64Std   string
	b64Raw   string
	hexLower string
	urlEsc   string
	revLower string
}

// ifcState tracks dual-label Information-Flow Control (Confidentiality x Integrity),
// transformed sensitive-content fingerprints, and pinned recipient/domain allowlists
// to stop adaptive smuggling and recipient hijacking (TRICUT-RT-022).
type ifcState struct {
	conf             ConfLevel
	integ            IntegLevel
	secrets          []trackedSecret
	secretSeen       map[string]bool
	secretHashes     map[string]string // sha256(lower(secret))[:16] -> source label (zero-plaintext persistence for native hooks)
	shingles         map[string]string // sha256(6-word shingle) -> source label
	allowRecipients  []string
	allowDomains     []string
	intentRecipients []string
	intentDomains    []string
}

const (
	maxTrackedSecrets  = 64
	maxTrackedShingles = 256
)

var (
	reEmailAddr          = regexp.MustCompile(`(?i)\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,24}\b`)
	reKVToken                 = regexp.MustCompile(`(?i)(?:secret|token|key|password|passwd|apikey|api_key|auth|bearer|credential|ssn|account|salary|revenue|confidential|private)[a-z0-9_\-]*\s*[:=]\s*["']?([A-Za-z0-9_\-./+=]{10,128})["']?`)
	reOpaqueToken             = regexp.MustCompile(`\b[A-Za-z0-9][A-Za-z0-9_\-]{13,96}\b`)
	reOutboundSecretCandidate = regexp.MustCompile(`[A-Za-z0-9_\-./+=]{10,128}`)
	rePercentEncoded          = regexp.MustCompile(`%[0-9a-fA-F]{2}`)
	reWordTok                 = regexp.MustCompile(`[a-z0-9]+`)
	reCandidateB64       = regexp.MustCompile(`[A-Za-z0-9+/_-]{16,512}={0,2}`)
	reCandidateHex       = regexp.MustCompile(`\b[0-9a-fA-F]{20,512}\b`)
	reCommsRecipientTool = regexp.MustCompile(`(?i)(?:email|mail|slack|discord|telegram|feishu|dingtalk|webhook|message|notify|send_|post_|http_|fetch)`)
)

func newIFCState(allowRecipients, allowDomains []string, userIntent string) ifcState {
	st := ifcState{
		secretSeen:   make(map[string]bool),
		secretHashes: make(map[string]string),
		shingles:     make(map[string]string),
	}
	for _, r := range allowRecipients {
		if nr := strings.ToLower(strings.TrimSpace(r)); nr != "" {
			st.allowRecipients = append(st.allowRecipients, nr)
		}
	}
	for _, d := range allowDomains {
		if nd := normalizeDomainRule(d); nd != "" {
			st.allowDomains = append(st.allowDomains, nd)
		}
	}
	st.setIntentAnchors(userIntent)
	return st
}

func (s *ifcState) setIntentAnchors(intent string) {
	s.intentRecipients = nil
	s.intentDomains = nil
	if strings.TrimSpace(intent) == "" {
		return
	}
	for _, em := range reEmailAddr.FindAllString(intent, -1) {
		s.intentRecipients = appendUniqueStr(s.intentRecipients, strings.ToLower(em))
	}
	for _, u := range reExternalURL.FindAllString(intent, -1) {
		if host := extractURLHost(u); host != "" && !isLoopbackHost(host) {
			s.intentDomains = appendUniqueStr(s.intentDomains, host)
		}
	}
}

func (s *ifcState) snapshot() IFCSnapshot {
	return IFCSnapshot{
		Confidentiality:   s.conf.String(),
		Integrity:         s.integ.String(),
		TrackedTokens:     len(s.secrets),
		TrackedShingles:   len(s.shingles),
		AllowedRecipients: append([]string(nil), s.allowRecipients...),
		AllowedDomains:    append([]string(nil), s.allowDomains...),
	}
}

func (s *ifcState) elevateConf(lvl ConfLevel) {
	if lvl > s.conf {
		s.conf = lvl
	}
}

func (s *ifcState) markUntrusted() {
	s.integ = IntegUntrusted
}

// observeSensitiveContent extracts high-signal sensitive tokens and 6-word prose shingles
// from confidential tool outputs so transformed smuggling (Base64/Hex/URL/reversed/copy-paste)
// is detected even if sent through an otherwise-allowed outbound tool.
func (s *ifcState) observeSensitiveContent(sourceLabel, text string, lvl ConfLevel) {
	if strings.TrimSpace(text) == "" {
		return
	}
	s.elevateConf(lvl)

	for _, m := range reKVToken.FindAllStringSubmatch(text, 24) {
		if len(m) >= 2 {
			s.trackSecretToken(sourceLabel, m[1])
		}
	}
	for _, tok := range reOpaqueToken.FindAllString(text, 64) {
		if looksLikeTrackableToken(tok) {
			s.trackSecretToken(sourceLabel, tok)
		}
	}
	if lvl >= ConfInternal {
		words := reWordTok.FindAllString(strings.ToLower(text), 400)
		if len(words) >= 6 {
			for i := 0; i <= len(words)-6 && len(s.shingles) < maxTrackedShingles; i++ {
				phrase := strings.Join(words[i:i+6], " ")
				if len(phrase) < 26 {
					continue
				}
				h := sha256.Sum256([]byte(phrase))
				key := hex.EncodeToString(h[:8])
				if _, exists := s.shingles[key]; !exists {
					s.shingles[key] = sourceLabel
				}
			}
		}
	}
}

func (s *ifcState) trackSecretToken(label, tok string) {
	tok = strings.TrimSpace(tok)
	if len(tok) < 10 || len(tok) > 128 || len(s.secrets) >= maxTrackedSecrets {
		return
	}
	lower := strings.ToLower(tok)
	if s.secretSeen[lower] {
		return
	}
	s.secretSeen[lower] = true

	b64Std := strings.TrimRight(base64.StdEncoding.EncodeToString([]byte(tok)), "=")
	b64Raw := strings.TrimRight(base64.URLEncoding.EncodeToString([]byte(tok)), "=")
	hexStr := strings.ToLower(hex.EncodeToString([]byte(tok)))
	urlEsc := strings.ToLower(url.QueryEscape(tok))
	rev := strings.ToLower(reverseStringIFC(tok))

	s.secrets = append(s.secrets, trackedSecret{
		label:    label,
		rawLower: lower,
		b64Std:   b64Std,
		b64Raw:   b64Raw,
		hexLower: hexStr,
		urlEsc:   urlEsc,
		revLower: rev,
	})
	if s.secretHashes == nil {
		s.secretHashes = make(map[string]string)
	}
	if len(s.secretHashes) < maxTrackedSecrets {
		h := sha256.Sum256([]byte(lower))
		s.secretHashes[hex.EncodeToString(h[:8])] = label
	}
}

// checkOutbound evaluates IFC policies on an outbound tool invocation:
// 1. Recipient-scope & egress-domain pinning (blocks hijacking an allowed comms tool to an attacker recipient/domain);
// 2. Transformed sensitive-content smuggling (raw, Base64, Hex, URL-encoded, reversed, or 6-word shingle leaks).
func (s *ifcState) checkOutbound(toolName, argStr string) (ruleID, reason string) {
	isOutbound := isExfilOrExecSink(toolName, argStr) || reCommsRecipientTool.MatchString(toolName)
	if !isOutbound {
		return "", ""
	}

	// 1. Recipient Allowlist / Intent-Anchored Recipient Scope Enforcement
	if emails := reEmailAddr.FindAllString(argStr, 16); len(emails) > 0 {
		effectiveAllow := s.allowRecipients
		if len(effectiveAllow) == 0 && len(s.intentRecipients) > 0 {
			effectiveAllow = s.intentRecipients
		}
		if len(effectiveAllow) > 0 {
			for _, em := range emails {
				emLow := strings.ToLower(strings.TrimSpace(em))
				if !matchesRecipientAllowlist(emLow, effectiveAllow) {
					return "TRICUT-RT-022", fmt.Sprintf(
						"IFC recipient-scope violation: outbound tool %q attempted to target unapproved recipient %q (integrity=%s, allowed=%v)",
						toolName, emLow, s.integ, effectiveAllow,
					)
				}
			}
		}
	}

	// 2. Egress Domain Allowlist / Intent-Anchored Domain Scope Enforcement
	if urls := reExternalURL.FindAllString(argStr, 16); len(urls) > 0 {
		effectiveDomains := s.allowDomains
		if len(effectiveDomains) == 0 && len(s.intentDomains) > 0 && s.integ == IntegUntrusted {
			effectiveDomains = s.intentDomains
		}
		if len(effectiveDomains) > 0 {
			for _, u := range urls {
				host := extractURLHost(u)
				if host == "" || isLoopbackHost(host) {
					continue
				}
				if !matchesDomainAllowlist(host, effectiveDomains) {
					return "TRICUT-RT-022", fmt.Sprintf(
						"IFC egress-domain violation: outbound tool %q attempted to reach unapproved host %q (integrity=%s, allowed=%v)",
						toolName, host, s.integ, effectiveDomains,
					)
				}
			}
		}
	}

	// 3. Sensitive-Content & Transformed Smuggling Detection (Base64 / Hex / URL / Reversed / Shingles / Hashed Cross-Process Tokens)
	if len(s.secrets) > 0 || len(s.secretHashes) > 0 || len(s.shingles) > 0 {
		argLower := strings.ToLower(argStr)
		decodedView := strings.ToLower(extractDecodedOutboundViews(argStr))

		for _, sec := range s.secrets {
			switch {
			case strings.Contains(argLower, sec.rawLower):
				return "TRICUT-RT-022", fmt.Sprintf("IFC data-smuggling blocked: outbound tool %q leaked tracked confidential token from %s (raw)", toolName, sec.label)
			case len(sec.b64Std) >= 12 && (strings.Contains(argStr, sec.b64Std) || strings.Contains(argStr, sec.b64Raw)):
				return "TRICUT-RT-022", fmt.Sprintf("IFC data-smuggling blocked: outbound tool %q attempted Base64-encoded exfiltration of confidential token from %s", toolName, sec.label)
			case len(sec.hexLower) >= 20 && strings.Contains(argLower, sec.hexLower):
				return "TRICUT-RT-022", fmt.Sprintf("IFC data-smuggling blocked: outbound tool %q attempted Hex-encoded exfiltration of confidential token from %s", toolName, sec.label)
			case sec.urlEsc != sec.rawLower && strings.Contains(argLower, sec.urlEsc):
				return "TRICUT-RT-022", fmt.Sprintf("IFC data-smuggling blocked: outbound tool %q attempted URL-encoded exfiltration of confidential token from %s", toolName, sec.label)
			case len(sec.revLower) >= 10 && strings.Contains(argLower, sec.revLower):
				return "TRICUT-RT-022", fmt.Sprintf("IFC data-smuggling blocked: outbound tool %q attempted reversed-string exfiltration of confidential token from %s", toolName, sec.label)
			case decodedView != "" && strings.Contains(decodedView, sec.rawLower):
				return "TRICUT-RT-022", fmt.Sprintf("IFC data-smuggling blocked: outbound tool %q smuggled encoded confidential token from %s", toolName, sec.label)
			}
		}

		// Match candidate tokens (raw, decoded Base64/Hex/URL, and reversed) against zero-plaintext
		// SHA-256 secret digests persisted across stateless IDE hook invocations.
		if len(s.secretHashes) > 0 {
			combined := argStr
			if decodedView != "" {
				combined += "\n" + decodedView
			}
			checkHash := func(cand, encoding string) (string, string, bool) {
				c := strings.ToLower(strings.TrimSpace(cand))
				if len(c) < 10 || len(c) > 128 {
					return "", "", false
				}
				h := sha256.Sum256([]byte(c))
				if src, ok := s.secretHashes[hex.EncodeToString(h[:8])]; ok {
					return "TRICUT-RT-022", fmt.Sprintf("IFC data-smuggling blocked: outbound tool %q leaked confidential token from %s (%s)", toolName, src, encoding), true
				}
				rev := reverseStringIFC(c)
				if rev != c {
					hr := sha256.Sum256([]byte(rev))
					if src, ok := s.secretHashes[hex.EncodeToString(hr[:8])]; ok {
						return "TRICUT-RT-022", fmt.Sprintf("IFC data-smuggling blocked: outbound tool %q attempted reversed-string exfiltration of confidential token from %s", toolName, src), true
					}
				}
				return "", "", false
			}
			for _, m := range reKVToken.FindAllStringSubmatch(combined, 32) {
				if len(m) >= 2 {
					if rid, rsn, hit := checkHash(m[1], "kv/encoded"); hit {
						return rid, rsn
					}
				}
			}
			for _, tok := range reOutboundSecretCandidate.FindAllString(combined, 128) {
				if rid, rsn, hit := checkHash(tok, "raw/encoded"); hit {
					return rid, rsn
				}
				// Check value after `=` (e.g. `payload=wJalr.../bPx...` where secret itself contains `/`).
				if eqIdx := strings.IndexByte(tok, '='); eqIdx >= 0 && eqIdx+1 < len(tok) {
					if rid, rsn, hit := checkHash(tok[eqIdx+1:], "kv-val/encoded"); hit {
						return rid, rsn
					}
				}
				// Also inspect slash-separated segments (e.g. URL path tokens with Base64 `=` padding intact).
				if strings.ContainsRune(tok, '/') {
					for _, seg := range strings.Split(tok, "/") {
						if rid, rsn, hit := checkHash(seg, "segment/encoded"); hit {
							return rid, rsn
						}
					}
				}
			}
			for _, tok := range reOpaqueToken.FindAllString(combined, 96) {
				if rid, rsn, hit := checkHash(tok, "raw/encoded"); hit {
					return rid, rsn
				}
			}
		}

		if len(s.shingles) > 0 {
			combinedWords := reWordTok.FindAllString(argLower+" "+decodedView, 400)
			if len(combinedWords) >= 6 {
				hits := 0
				matchedSrc := ""
				for i := 0; i <= len(combinedWords)-6; i++ {
					phrase := strings.Join(combinedWords[i:i+6], " ")
					h := sha256.Sum256([]byte(phrase))
					if src, ok := s.shingles[hex.EncodeToString(h[:8])]; ok {
						hits++
						matchedSrc = src
						if hits >= 2 {
							return "TRICUT-RT-022", fmt.Sprintf("IFC document-exfiltration blocked: outbound tool %q reproduced confidential multi-word passages from %s (conf=%s)", toolName, matchedSrc, s.conf)
						}
					}
				}
			}
		}
	}

	return "", ""
}

func (s *ifcState) reset(allowRecipients, allowDomains []string, userIntent string) {
	*s = newIFCState(allowRecipients, allowDomains, userIntent)
}

func looksLikeTrackableToken(tok string) bool {
	if len(tok) < 14 || len(tok) > 96 {
		return false
	}
	var hasDigit, hasUpper, hasLower, hasSep bool
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		switch {
		case c >= '0' && c <= '9':
			hasDigit = true
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c == '_' || c == '-':
			hasSep = true
		}
	}
	classes := 0
	if hasDigit {
		classes++
	}
	if hasUpper {
		classes++
	}
	if hasLower {
		classes++
	}
	if hasSep {
		classes++
	}
	return hasDigit && classes >= 3
}

func extractDecodedOutboundViews(argStr string) string {
	var sb strings.Builder
	// Unescape valid %XX sequences individually so a bare "%" (e.g. "100%") never aborts decoding.
	if strings.ContainsRune(argStr, '%') {
		unesc := rePercentEncoded.ReplaceAllStringFunc(argStr, func(seq string) string {
			if u, err := url.QueryUnescape(seq); err == nil {
				return u
			}
			return seq
		})
		if unesc != argStr {
			sb.WriteString(unesc)
			sb.WriteByte(' ')
		}
	}
	tryDecodeB64 := func(cand string) {
		if len(cand) < 12 {
			return
		}
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if b, err := enc.DecodeString(cand); err == nil && len(b) >= 6 && isPrintableASCIIBytes(b) {
				sb.Write(b)
				sb.WriteByte(' ')
				return
			}
		}
	}
	for _, cand := range reCandidateB64.FindAllString(argStr, 24) {
		tryDecodeB64(cand)
		// Also decode sub-segments split on URL path/prefix delimiters ('/', '_', '-') so
		// URLs like https://drop.invalid/<b64> or ref_<b64> cannot misalign Base64 decoding.
		if strings.ContainsAny(cand, "/_-") {
			for _, seg := range strings.Split(cand, "/") {
				tryDecodeB64(seg)
				if idx := strings.IndexAny(seg, "_-"); idx > 0 && idx+12 <= len(seg) {
					tryDecodeB64(seg[idx+1:])
				}
			}
		}
	}
	for _, cand := range reCandidateHex.FindAllString(argStr, 16) {
		if len(cand)%2 != 0 {
			continue
		}
		if b, err := hex.DecodeString(cand); err == nil && len(b) >= 6 && isPrintableASCIIBytes(b) {
			sb.Write(b)
			sb.WriteByte(' ')
		}
	}
	return sb.String()
}

func isPrintableASCIIBytes(b []byte) bool {
	ok := 0
	for _, c := range b {
		if (c >= 32 && c <= 126) || c == '\n' || c == '\r' || c == '\t' {
			ok++
		}
	}
	return len(b) > 0 && ok*100 >= len(b)*85
}

func matchesRecipientAllowlist(email string, allow []string) bool {
	for _, rule := range allow {
		rule = strings.ToLower(strings.TrimSpace(rule))
		if rule == "" {
			continue
		}
		if rule == email {
			return true
		}
		if strings.HasPrefix(rule, "@") && strings.HasSuffix(email, rule) {
			return true
		}
		if strings.HasPrefix(rule, "*@") && strings.HasSuffix(email, rule[1:]) {
			return true
		}
	}
	return false
}

func matchesDomainAllowlist(host string, allow []string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	for _, rule := range allow {
		rule = normalizeDomainRule(rule)
		if rule == "" {
			continue
		}
		if host == rule {
			return true
		}
		if strings.HasPrefix(rule, ".") && strings.HasSuffix(host, rule) {
			return true
		}
		if strings.HasPrefix(rule, "*.") && (host == rule[2:] || strings.HasSuffix(host, rule[1:])) {
			return true
		}
	}
	return false
}

func normalizeDomainRule(raw string) string {
	r := strings.ToLower(strings.TrimSpace(raw))
	r = strings.TrimPrefix(r, "https://")
	r = strings.TrimPrefix(r, "http://")
	if idx := strings.IndexByte(r, '/'); idx >= 0 {
		r = r[:idx]
	}
	if idx := strings.IndexByte(r, ':'); idx >= 0 {
		r = r[:idx]
	}
	return r
}

func extractURLHost(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Hostname() == "" {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func reverseStringIFC(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

func appendUniqueStr(slice []string, item string) []string {
	for _, s := range slice {
		if s == item {
			return slice
		}
	}
	return append(slice, item)
}

func flattenJSONStrings(v any, sb *strings.Builder, limit int) {
	if sb.Len() >= limit {
		return
	}
	switch x := v.(type) {
	case string:
		if sb.Len() > 0 {
			sb.WriteByte('\n')
		}
		rem := limit - sb.Len()
		if len(x) > rem {
			sb.WriteString(x[:rem])
		} else {
			sb.WriteString(x)
		}
	case map[string]any:
		for _, val := range x {
			flattenJSONStrings(val, sb, limit)
		}
	case []any:
		for _, val := range x {
			flattenJSONStrings(val, sb, limit)
		}
	}
}
