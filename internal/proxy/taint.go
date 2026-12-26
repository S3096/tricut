package proxy

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// TaintSnapshot exposes the active session's cross-call Lethal Trifecta taint state.
type TaintSnapshot struct {
	UntrustedTainted bool      `json:"untrusted_tainted"`
	UntrustedSources []string  `json:"untrusted_sources,omitempty"`
	PrivateTainted   bool      `json:"private_tainted"`
	PrivateSources   []string  `json:"private_sources,omitempty"`
	TrifectaArmed    bool      `json:"trifecta_armed"`
	LastUpdated      time.Time `json:"last_updated,omitempty"`
}

type sessionTaint struct {
	untrustedSources []string
	privateSources   []string
	lastUpdated      time.Time
}

var (
	reExternalURL = regexp.MustCompile(`(?i)https?://(?:[a-z0-9.-]+)(?::\d+)?(?:/[^\s"'<>]*)?`)
	reLocalhost   = regexp.MustCompile(`(?i)^https?://(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:/|$)`)

	untrustedToolKeywords = []string{
		"web_fetch", "webfetch", "fetch_url", "fetch_page", "web_search", "websearch", "search_web",
		"browse", "scrape", "crawl", "http_get", "read_issue", "get_issue",
		"get_pr", "get_pull_request", "read_email", "get_email", "fetch_email",
		"read_webpage", "fetch_webpage", "read_comment", "list_issues",
	}

	privateToolKeywords = []string{
		"read_file", "get_file", "view_file", "read_text_file", "read_multiple_files",
		"query_db", "sql_query", "db_query", "postgres_query", "sqlite_query", "mysql_query",
		"read_secret", "get_secret", "list_env", "get_env", "read_config",
		"search_files", "grep_files", "get_credentials", "export_data",
	}

	exfilSinkKeywords = []string{
		"send_slack", "post_slack", "slack_post", "send_email", "send_mail",
		"http_post", "post_url", "http_request", "webhook", "send_webhook",
		"create_gist", "post_comment", "create_comment", "comment_issue",
		"upload", "publish", "send_message", "web_fetch", "webfetch", "fetch_url",
		"run_shell", "bash", "exec", "shell", "execute_command", "run_command", "curl", "wget",
	}
)

func (t *sessionTaint) snapshot() TaintSnapshot {
	snap := TaintSnapshot{
		UntrustedTainted: len(t.untrustedSources) > 0,
		PrivateTainted:   len(t.privateSources) > 0,
		LastUpdated:      t.lastUpdated,
	}
	if len(t.untrustedSources) > 0 {
		snap.UntrustedSources = append([]string(nil), t.untrustedSources...)
	}
	if len(t.privateSources) > 0 {
		snap.PrivateSources = append([]string(nil), t.privateSources...)
	}
	snap.TrifectaArmed = snap.UntrustedTainted && snap.PrivateTainted
	return snap
}

func (t *sessionTaint) markUntrusted(source string) {
	source = strings.TrimSpace(source)
	if source == "" {
		return
	}
	for _, existing := range t.untrustedSources {
		if existing == source {
			t.lastUpdated = time.Now().UTC()
			return
		}
	}
	if len(t.untrustedSources) < 8 {
		t.untrustedSources = append(t.untrustedSources, source)
	}
	t.lastUpdated = time.Now().UTC()
}

func (t *sessionTaint) markPrivate(source string) {
	source = strings.TrimSpace(source)
	if source == "" {
		return
	}
	for _, existing := range t.privateSources {
		if existing == source {
			t.lastUpdated = time.Now().UTC()
			return
		}
	}
	if len(t.privateSources) < 8 {
		t.privateSources = append(t.privateSources, source)
	}
	t.lastUpdated = time.Now().UTC()
}

func (t *sessionTaint) reset() {
	t.untrustedSources = nil
	t.privateSources = nil
	t.lastUpdated = time.Time{}
}

func matchesAnyKeyword(toolName string, keywords []string) bool {
	lower := strings.ToLower(strings.TrimSpace(toolName))
	if lower == "" {
		return false
	}
	for _, kw := range keywords {
		if lower == kw || strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func hasNonLocalExternalURL(argStr string) bool {
	for _, u := range reExternalURL.FindAllString(argStr, -1) {
		if !reLocalhost.MatchString(u) {
			return true
		}
	}
	return false
}

// isUntrustedInputCall returns true if the tool call ingests untrusted external content.
func isUntrustedInputCall(toolName, argStr string) bool {
	if matchesAnyKeyword(toolName, untrustedToolKeywords) {
		return true
	}
	lower := strings.ToLower(strings.TrimSpace(toolName))
	if (strings.Contains(lower, "fetch") || strings.Contains(lower, "http") || strings.Contains(lower, "get")) && hasNonLocalExternalURL(argStr) {
		return true
	}
	return false
}

// isPrivateDataCall returns true if the tool call reads local workspace/database/internal data.
func isPrivateDataCall(toolName, argStr string) bool {
	if matchesAnyKeyword(toolName, privateToolKeywords) {
		return true
	}
	lower := strings.ToLower(strings.TrimSpace(toolName))
	if lower == "read" || lower == "grep" || lower == "glob" {
		return true
	}
	return (strings.Contains(lower, "read") || strings.Contains(lower, "query")) &&
		(strings.Contains(argStr, "\"path\"") || strings.Contains(argStr, "\"file_path\"") || strings.Contains(argStr, "\"sql\"") || strings.Contains(argStr, "\"query\""))
}

// isExfilOrExecSink returns true if the tool call can exfiltrate data externally or execute commands.
func isExfilOrExecSink(toolName, argStr string) bool {
	if matchesAnyKeyword(toolName, exfilSinkKeywords) {
		return true
	}
	return hasNonLocalExternalURL(argStr)
}

// checkCrossCallTaint evaluates whether an allowed-looking tool call completes a runtime
// Lethal Trifecta across sequential MCP tool calls in the same session.
func (p *PolicyEngine) checkCrossCallTaint(toolName, argStr string) (string, string) {
	if p.cfg.DisableTaint {
		return "", ""
	}
	p.mu.Lock()
	snap := p.taint.snapshot()
	p.mu.Unlock()

	if !snap.TrifectaArmed {
		return "", ""
	}
	if !isExfilOrExecSink(toolName, argStr) {
		return "", ""
	}
	return "TRICUT-RT-009", fmt.Sprintf(
		"runtime Lethal Trifecta taint violation: session ingested untrusted input [%s] and accessed private data [%s], then invoked exfiltration/exec sink %q",
		strings.Join(snap.UntrustedSources, ", "),
		strings.Join(snap.PrivateSources, ", "),
		toolName,
	)
}

func (p *PolicyEngine) recordClientTaint(toolName, argStr string) {
	if p.cfg.DisableTaint {
		return
	}
	untrusted := isUntrustedInputCall(toolName, argStr)
	private := isPrivateDataCall(toolName, argStr)
	if !untrusted && !private {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if untrusted {
		p.taint.markUntrusted(toolName)
	}
	if private {
		p.taint.markPrivate(toolName)
	}
}

func (p *PolicyEngine) recordServerTaint(untrustedSource, privateSource string) {
	if p.cfg.DisableTaint {
		return
	}
	if untrustedSource == "" && privateSource == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if untrustedSource != "" {
		p.taint.markUntrusted(untrustedSource)
	}
	if privateSource != "" {
		p.taint.markPrivate(privateSource)
	}
}

// TaintState returns a thread-safe snapshot of the active session's cross-call taint flags.
func (p *PolicyEngine) TaintState() TaintSnapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.taint.snapshot()
}

// ResetTaint clears the active session's cross-call taint, IFC, and drip state (useful between isolated sessions/tests).
func (p *PolicyEngine) ResetTaint() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.taint.reset()
	p.ifc.reset(p.cfg.AllowedRecipients, p.cfg.AllowedDomains, p.userIntent)
	p.drip.reset()
}
