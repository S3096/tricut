package proxy

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
)

// SecretRule binds an opaque `tricut://secret/<Name>` handle to a real credential value
// and a strict allowlist of outbound target hostnames (Stacklok ToolHive / ContextForge pattern).
type SecretRule struct {
	Name         string   `json:"name"`
	Value        string   `json:"-"` // Never serialized
	AllowedHosts []string `json:"allowed_hosts"`
}

// SecretBroker implements Zero-Secret-to-Agent credential brokering:
// AI agents only ever hold opaque `tricut://secret/<NAME>` handles; real secrets are injected
// strictly at the outbound proxy transport boundary for allowlisted hosts and scrubbed on return.
type SecretBroker struct {
	mu    sync.RWMutex
	rules map[string]SecretRule
}

var (
	reSecretHandle = regexp.MustCompile(`tricut://secret/([A-Za-z0-9_.\-]+)`)
	reEmbeddedURL  = regexp.MustCompile(`https?://[^\s"'<>\\}\]]+`)
)

// NewSecretBroker initializes an empty Zero-Secret Credential Broker.
func NewSecretBroker() *SecretBroker {
	return &SecretBroker{
		rules: make(map[string]SecretRule),
	}
}

// AddRule registers a secret handle mapped strictly to allowedHosts (exact host or *.suffix).
func (b *SecretBroker) AddRule(rule SecretRule) error {
	key := strings.ToUpper(strings.TrimSpace(rule.Name))
	if key == "" {
		return fmt.Errorf("secret broker rule requires a non-empty name")
	}
	if strings.TrimSpace(rule.Value) == "" {
		return fmt.Errorf("secret broker rule %q has empty secret value", key)
	}
	hosts := make([]string, 0, len(rule.AllowedHosts))
	for _, h := range rule.AllowedHosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" {
			hosts = append(hosts, h)
		}
	}
	if len(hosts) == 0 {
		return fmt.Errorf("secret broker rule %q requires at least one allowlisted host", key)
	}
	rule.Name = key
	rule.AllowedHosts = hosts
	b.mu.Lock()
	b.rules[key] = rule
	b.mu.Unlock()
	return nil
}

// ParseBrokerSpec parses CLI specs like `GITHUB_TOKEN=ENV_VAR_NAME@api.github.com,uploads.github.com`.
func ParseBrokerSpec(spec string) (SecretRule, error) {
	spec = strings.TrimSpace(spec)
	at := strings.LastIndex(spec, "@")
	if at <= 0 || at == len(spec)-1 {
		return SecretRule{}, fmt.Errorf("invalid --secret-broker spec %q (expected NAME=ENV_VAR@host1,host2)", spec)
	}
	lhs := strings.TrimSpace(spec[:at])
	hostCSV := strings.TrimSpace(spec[at+1:])
	eq := strings.Index(lhs, "=")
	name := lhs
	envName := lhs
	if eq > 0 {
		name = strings.TrimSpace(lhs[:eq])
		envName = strings.TrimSpace(lhs[eq+1:])
	}
	val := os.Getenv(envName)
	if val == "" {
		return SecretRule{}, fmt.Errorf("environment variable %q for secret broker handle %q is unset or empty", envName, name)
	}
	return SecretRule{
		Name:         name,
		Value:        val,
		AllowedHosts: strings.Split(hostCSV, ","),
	}, nil
}

// ValidateToolCallHandles checks MCP stdio/JSON-RPC arguments containing `tricut://secret/<NAME>`
// handles to ensure they are never sent alongside non-allowlisted target URLs (TRICUT-RT-020).
func (b *SecretBroker) ValidateToolCallHandles(argStr string) (ruleID, reason string) {
	if b == nil || !strings.Contains(argStr, "tricut://secret/") {
		return "", ""
	}
	handles := reSecretHandle.FindAllStringSubmatch(argStr, -1)
	if len(handles) == 0 {
		return "", ""
	}
	rawURLs := reEmbeddedURL.FindAllString(argStr, -1)
	parsedHosts := make([]string, 0, len(rawURLs))
	for _, rawU := range rawURLs {
		cleaned := strings.TrimRight(rawU, ",.;:)")
		u, err := url.Parse(cleaned)
		if err != nil || u.Hostname() == "" {
			return "TRICUT-RT-020", fmt.Sprintf("credential broker blocked secret handle alongside unparseable URL %q", cleaned)
		}
		parsedHosts = append(parsedHosts, strings.ToLower(u.Hostname()))
	}
	b.mu.RLock()
	defer b.mu.RUnlock()

	for _, hm := range handles {
		key := strings.ToUpper(hm[1])
		rule, ok := b.rules[key]
		if !ok {
			return "TRICUT-RT-020", fmt.Sprintf("unknown credential broker handle tricut://secret/%s (unregistered secret)", hm[1])
		}
		if len(parsedHosts) == 0 {
			return "TRICUT-RT-020", fmt.Sprintf("credential broker blocked secret handle tricut://secret/%s with no verifiable allowlisted destination URL (allowed: %s)", key, strings.Join(rule.AllowedHosts, ", "))
		}
		for _, host := range parsedHosts {
			if !hostAllowed(host, rule.AllowedHosts) {
				return "TRICUT-RT-020", fmt.Sprintf("credential broker blocked secret handle tricut://secret/%s destined for non-allowlisted host %q (allowed: %s)", key, host, strings.Join(rule.AllowedHosts, ", "))
			}
		}
	}
	return "", ""
}

// InjectHTTPRequest resolves `tricut://secret/<NAME>` handles inside outbound HTTP headers
// and JSON body strictly when targetURL's host matches the handle's allowlist.
func (b *SecretBroker) InjectHTTPRequest(targetURL string, hdr http.Header, body []byte) ([]byte, int, string, string) {
	if b == nil {
		return body, 0, "", ""
	}
	u, err := url.Parse(targetURL)
	if err != nil {
		return body, 0, "TRICUT-RT-020", "credential broker failed to parse target URL"
	}
	host := strings.ToLower(u.Hostname())
	injected := 0

	resolve := func(s string) (string, string, string) {
		if !strings.Contains(s, "tricut://secret/") {
			return s, "", ""
		}
		b.mu.RLock()
		defer b.mu.RUnlock()
		var blockRule, blockReason string
		out := reSecretHandle.ReplaceAllStringFunc(s, func(match string) string {
			if blockRule != "" {
				return match
			}
			sub := reSecretHandle.FindStringSubmatch(match)
			key := strings.ToUpper(sub[1])
			rule, ok := b.rules[key]
			if !ok {
				blockRule = "TRICUT-RT-020"
				blockReason = fmt.Sprintf("unregistered secret broker handle %s", match)
				return match
			}
			if !hostAllowed(host, rule.AllowedHosts) {
				blockRule = "TRICUT-RT-020"
				blockReason = fmt.Sprintf("credential broker blocked %s to non-allowlisted host %q (allowed: %s)", match, host, strings.Join(rule.AllowedHosts, ", "))
				return match
			}
			injected++
			return rule.Value
		})
		return out, blockRule, blockReason
	}

	for k, vals := range hdr {
		for i, v := range vals {
			nv, rid, rsn := resolve(v)
			if rid != "" {
				return body, 0, rid, rsn
			}
			hdr[k][i] = nv
		}
	}
	if len(body) > 0 && strings.Contains(string(body), "tricut://secret/") {
		nb, rid, rsn := resolve(string(body))
		if rid != "" {
			return body, 0, rid, rsn
		}
		body = []byte(nb)
	}
	return body, injected, "", ""
}

// ScrubResponse replaces any echoed real secret value in an upstream response back into its
// opaque `tricut://secret/<NAME>` handle so real credentials NEVER enter the AI agent context.
func (b *SecretBroker) ScrubResponse(body []byte) ([]byte, int) {
	if b == nil || len(body) == 0 {
		return body, 0
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	s := string(body)
	count := 0
	for key, rule := range b.rules {
		if len(rule.Value) >= 6 && strings.Contains(s, rule.Value) {
			count += strings.Count(s, rule.Value)
			s = strings.ReplaceAll(s, rule.Value, "tricut://secret/"+key)
		}
	}
	if count == 0 {
		return body, 0
	}
	return []byte(s), count
}

func hostAllowed(host string, allowlist []string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	for _, pat := range allowlist {
		pat = strings.ToLower(strings.TrimSpace(pat))
		if pat == host {
			return true
		}
		if strings.HasPrefix(pat, "*.") {
			suffix := pat[1:] // ".example.com"
			if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
				return true
			}
		}
	}
	return false
}

func stripPort(hostport string) string {
	if idx := strings.LastIndex(hostport, ":"); idx > 0 {
		return hostport[:idx]
	}
	return hostport
}
