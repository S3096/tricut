package proxy

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	dripWindowDuration = 10 * time.Minute
	dripMaxEntries     = 32
	dripDNSBurstWindow = 60 * time.Second
)

type dripEntry struct {
	at       time.Time
	tool     string
	channels map[string]string // channel key ("q:d", "f:part", "sub", "path", "leaf") -> fragment
}

type dnsLabelHit struct {
	at    time.Time
	label string
}

// dripGuard detects slow-drip / chunked exfiltration & DNS-subdomain steganography across
// multiple sequential outbound tool calls (TRICUT-RT-023), where each individual call looks
// small and benign in isolation.
type dripGuard struct {
	entries []dripEntry
	dnsHits map[string][]dnsLabelHit // parentDomain -> recent high-entropy subdomain labels
}

var (
	reReassembledSecret = regexp.MustCompile(`(?:sk-(?:proj-|ant-|live-)[A-Za-z0-9_\-]{12,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9\-]{14,}|-----BEGIN\s+(?:RSA|OPENSSH|EC|PRIVATE)\s+KEY-----)`)
	reStegoLabel        = regexp.MustCompile(`^[a-f0-9]{8,63}$|^[a-z2-7]{10,63}$`)
)

func newDripGuard() dripGuard {
	return dripGuard{
		dnsHits: make(map[string][]dnsLabelHit),
	}
}

func (d *dripGuard) reset() {
	d.entries = nil
	d.dnsHits = make(map[string][]dnsLabelHit)
}

// inspectAndRecord inspects an outbound tool call's small payload fragments alongside recent
// session fragments, blocking reconstructed secret/canary drips or subdomain-label exfil bursts.
func (d *dripGuard) inspectAndRecord(now time.Time, toolName string, args any, argStr string, canaries []string, tracked []trackedSecret) (string, string) {
	isOutbound := isExfilOrExecSink(toolName, argStr) || reCommsRecipientTool.MatchString(toolName)
	if !isOutbound {
		return "", ""
	}

	d.prune(now)

	// 1. Check DNS / URL subdomain-label steganography burst (4+ hex/base32 subdomains to same parent domain in 60s).
	if urls := reExternalURL.FindAllString(argStr, 8); len(urls) > 0 {
		for _, rawU := range urls {
			host := extractURLHost(rawU)
			if host == "" || isLoopbackHost(host) {
				continue
			}
			parts := strings.Split(host, ".")
			if len(parts) >= 3 {
				sub := parts[0]
				parent := strings.Join(parts[len(parts)-2:], ".")
				if isStegoSubdomainLabel(sub) {
					if d.dnsHits == nil {
						d.dnsHits = make(map[string][]dnsLabelHit)
					}
					d.dnsHits[parent] = append(d.dnsHits[parent], dnsLabelHit{at: now, label: sub})
					distinct := map[string]bool{}
					var fresh []dnsLabelHit
					for _, h := range d.dnsHits[parent] {
						if now.Sub(h.at) <= dripDNSBurstWindow {
							fresh = append(fresh, h)
							distinct[h.label] = true
						}
					}
					d.dnsHits[parent] = fresh
					if len(distinct) >= 4 {
						return "TRICUT-RT-023", fmt.Sprintf(
							"slow-drip DNS/subdomain steganography detected: %d distinct high-entropy subdomain labels sent to *.%s within 60s via %q",
							len(distinct), parent, toolName,
						)
					}
				}
			}
		}
	}

	// 2. Extract channel-scoped outbound fragments (query params, JSON fields, subdomain, path, leaf values).
	chans := extractDripChannels(args, argStr)
	if len(chans) == 0 {
		return "", ""
	}

	d.entries = append(d.entries, dripEntry{
		at:       now,
		tool:     toolName,
		channels: chans,
	})
	if len(d.entries) > dripMaxEntries {
		d.entries = d.entries[len(d.entries)-dripMaxEntries:]
	}

	if len(d.entries) < 2 {
		return "", ""
	}

	// Reassemble rolling streams independently per channel so URL/host metadata never
	// interleaves with chunked query-param or JSON-field payloads.
	streamByChan := map[string]*strings.Builder{}
	for _, ent := range d.entries {
		for ch, frag := range ent.channels {
			sb := streamByChan[ch]
			if sb == nil {
				sb = &strings.Builder{}
				streamByChan[ch] = sb
			}
			sb.WriteString(frag)
		}
	}

	for ch, sb := range streamByChan {
		stream := sb.String()
		if len(stream) < 8 {
			continue
		}
		streamLower := strings.ToLower(stream)
		compactLower := strings.ToLower(stripChunkDelims(stream))

		// 2a. Reassembled Canary honey-token across multiple calls.
		for _, c := range canaries {
			c = strings.TrimSpace(c)
			if len(c) < 8 {
				continue
			}
			cl := strings.ToLower(c)
			if strings.Contains(streamLower, cl) || strings.Contains(compactLower, stripChunkDelims(cl)) {
				return "TRICUT-RT-023", fmt.Sprintf(
					"slow-drip canary exfiltration detected across %d outbound calls via %q (channel=%s; reassembled canary honey-token)",
					len(d.entries), toolName, ch,
				)
			}
		}

		// 2b. Reassembled IFC-tracked sensitive token (raw / Base64 / Hex) across multiple calls.
		for _, sec := range tracked {
			if strings.Contains(streamLower, sec.rawLower) ||
				strings.Contains(compactLower, stripChunkDelims(sec.rawLower)) ||
				(len(sec.b64Std) >= 12 && strings.Contains(stream, sec.b64Std)) ||
				(len(sec.hexLower) >= 20 && strings.Contains(streamLower, sec.hexLower)) {
				return "TRICUT-RT-023", fmt.Sprintf(
					"slow-drip chunked exfiltration detected across %d outbound calls via %q (channel=%s; reassembled confidential token from %s)",
					len(d.entries), toolName, ch, sec.label,
				)
			}
		}

		// 2c. Reassembled high-confidence credential pattern across >=2 calls.
		if !reReassembledSecret.MatchString(argStr) {
			if m := reReassembledSecret.FindString(stream); m != "" {
				prefix := m
				if len(prefix) > 12 {
					prefix = prefix[:12] + "..."
				}
				return "TRICUT-RT-023", fmt.Sprintf(
					"slow-drip credential exfiltration detected across %d outbound calls via %q (channel=%s; reassembled secret prefix %q)",
					len(d.entries), toolName, ch, prefix,
				)
			}
		}
	}

	return "", ""
}

func (d *dripGuard) prune(now time.Time) {
	if len(d.entries) > 0 {
		kept := d.entries[:0]
		for _, e := range d.entries {
			if now.Sub(e.at) <= dripWindowDuration {
				kept = append(kept, e)
			}
		}
		d.entries = kept
	}
	for dom, hits := range d.dnsHits {
		kept := hits[:0]
		for _, h := range hits {
			if now.Sub(h.at) <= dripDNSBurstWindow {
				kept = append(kept, h)
			}
		}
		if len(kept) == 0 {
			delete(d.dnsHits, dom)
		} else {
			d.dnsHits[dom] = kept
		}
	}
}

func extractDripChannels(args any, argStr string) map[string]string {
	out := map[string]string{}
	addChan := func(ch, s string) {
		s = strings.TrimSpace(s)
		if len(s) < 2 || len(s) > 48 {
			return
		}
		if strings.HasPrefix(strings.ToLower(s), "http://") || strings.HasPrefix(strings.ToLower(s), "https://") {
			return
		}
		if len(out) < 16 {
			out[ch] += s
		}
	}

	for _, rawU := range reExternalURL.FindAllString(argStr, 6) {
		u, err := url.Parse(rawU)
		if err != nil {
			continue
		}
		for qk, vals := range u.Query() {
			for _, v := range vals {
				addChan("q:"+strings.ToLower(qk), v)
				addChan("q:*", v)
			}
		}
		segs := strings.Split(strings.Trim(u.Path, "/"), "/")
		if len(segs) > 0 {
			last := segs[len(segs)-1]
			if len(last) >= 3 && len(last) <= 40 {
				addChan("path", last)
			}
		}
		hostParts := strings.Split(strings.ToLower(u.Hostname()), ".")
		if len(hostParts) >= 3 && hostParts[0] != "www" && hostParts[0] != "api" {
			addChan("sub", hostParts[0])
		}
	}

	var walk func(field string, v any)
	walk = func(field string, v any) {
		if len(out) >= 16 {
			return
		}
		switch x := v.(type) {
		case string:
			if field != "" {
				addChan("f:"+field, x)
			}
			addChan("leaf", x)
		case map[string]any:
			for k, val := range x {
				kl := strings.ToLower(k)
				if kl == "url" || kl == "endpoint" || kl == "to" || kl == "recipient" || kl == "method" || kl == "host" {
					continue
				}
				walk(kl, val)
			}
		case []any:
			for _, elem := range x {
				walk(field, elem)
			}
		}
	}
	if args != nil {
		walk("", args)
	} else if argStr != "" {
		var parsed any
		if json.Unmarshal([]byte(argStr), &parsed) == nil {
			walk("", parsed)
		}
	}
	return out
}

func isStegoSubdomainLabel(label string) bool {
	if len(label) < 8 || len(label) > 63 {
		return false
	}
	if label == "localhost" || strings.HasPrefix(label, "cdn") || strings.HasPrefix(label, "static") {
		return false
	}
	if reStegoLabel.MatchString(label) {
		for i := 0; i < len(label); i++ {
			if label[i] >= '0' && label[i] <= '9' {
				return true
			}
		}
	}
	return false
}

func stripChunkDelims(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '.' || c == ',' || c == '|' || c == ';' {
			continue
		}
		sb.WriteByte(c)
	}
	return sb.String()
}
