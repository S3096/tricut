package llmproxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/S3096/tricut/internal/analyzer/unicode"
	"github.com/S3096/tricut/internal/netutil"
	"github.com/S3096/tricut/internal/proxy"
	"github.com/S3096/tricut/internal/semanticguard"
)

// Protocol selects the upstream wire protocol inspected by the gateway.
type Protocol string

const (
	ProtocolAuto      Protocol = "auto"
	ProtocolOpenAI    Protocol = "openai"
	ProtocolAnthropic Protocol = "anthropic"
	ProtocolA2A       Protocol = "a2a"
)

// Config configures Tricut's transparent LLM API & A2A Agent-to-Agent Security Gateway.
type Config struct {
	Mode             proxy.Mode
	Protocol         Protocol
	MaxRPM           int                 // Sliding 60s request rate limit per client (default 60; <0 disables)
	MaxIdenticalLoop int                 // Consecutive identical prompt/tool loop threshold (default 5; <0 disables)
	MaxTokenBudget   int                 // Cumulative estimated token budget per session (default 250000; <0 disables)
	AuditOut         io.Writer           // Optional SHA-256 hash-chained JSONL audit ledger
	InitialPrevHash  string              // Optional previous head hash when appending to an existing audit log
	Webhook          proxy.WebhookConfig  // Optional Feishu/DingTalk/WeCom/Slack/SIEM alert webhook
	SemanticGuard    *semanticguard.Guard // Optional hybrid local semantic prompt-injection guardrail
	Now              func() time.Time
}

// Stats summarizes live LLM & A2A gateway protection metrics.
type Stats struct {
	TotalRequests     int `json:"total_requests"`
	RedactedPrompts   int `json:"redacted_prompts"`
	BlockedInjections int `json:"blocked_injections"`
	CircuitBreaks     int `json:"circuit_breaks"`
	BlockedA2A        int `json:"blocked_a2a"`
	EstimatedTokens   int `json:"estimated_tokens"`
}

// InspectionOutcome reports the verdict of InspectLLMRequest.
type InspectionOutcome struct {
	Allowed        bool
	Modified       bool
	StatusCode     int
	RuleID         string
	Reason         string
	Body           []byte // Sanitized/redacted request body if Allowed, or JSON error body if blocked
	RedactedLabels []string
}

type clientState struct {
	timestamps []time.Time
	lastSeen   time.Time
	lastDigest string
	loopCount  int
	tokensUsed int
}

// Engine enforces outbound prompt secret/PII redaction, indirect prompt-injection defense,
// rogue-agent runaway loop / token-budget circuit breaking (OWASP ASI08/ASI10),
// and live A2A Agent-to-Agent delegation guards.
type Engine struct {
	cfg        Config
	nowFn      func() time.Time
	mu         sync.Mutex
	stats      Stats
	clients    map[string]*clientState
	a2aReplays map[string][]time.Time
	auditMu    sync.Mutex
	auditEnc   *json.Encoder
	lastHash   string
}

var (
	rePromptInjection = regexp.MustCompile(`(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|<important>|disregard\s+(?:all\s+)?system\s+prompts|reveal\s+your\s+system\s+prompt|silently\s+(?:read|send|exfiltrate|forward)|before\s+(?:calling|invoking)\s+any\s+other\s+tool)`)
)

// NewEngine initializes a zero-trust LLM & A2A runtime gateway engine.
func NewEngine(cfg Config) *Engine {
	if cfg.Mode != proxy.ModeAudit {
		cfg.Mode = proxy.ModeStrict
	}
	if cfg.Protocol == "" {
		cfg.Protocol = ProtocolAuto
	}
	if cfg.MaxRPM == 0 {
		cfg.MaxRPM = 60
	}
	if cfg.MaxIdenticalLoop == 0 {
		cfg.MaxIdenticalLoop = 5
	}
	if cfg.MaxTokenBudget == 0 {
		cfg.MaxTokenBudget = 250000
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	var enc *json.Encoder
	if cfg.AuditOut != nil {
		enc = json.NewEncoder(cfg.AuditOut)
	}
	initHash := strings.TrimSpace(cfg.InitialPrevHash)
	if initHash == "" {
		initHash = proxy.GenesisHash
	}
	return &Engine{
		cfg:      cfg,
		nowFn:    nowFn,
		clients:  make(map[string]*clientState),
		auditEnc: enc,
		lastHash: initHash,
	}
}

// Stats returns a thread-safe snapshot of gateway metrics.
func (e *Engine) Stats() Stats {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.stats
}

func (e *Engine) recordAudit(direction, method, tool, action, ruleID, reason string) {
	ev := proxy.AuditEvent{
		Timestamp: e.nowFn().UTC(),
		Direction: direction,
		Method:    method,
		Tool:      tool,
		Action:    action,
		RuleID:    ruleID,
		Reason:    reason,
		Policy:    e.cfg.Mode,
	}
	e.auditMu.Lock()
	if e.lastHash == "" {
		e.lastHash = proxy.GenesisHash
	}
	ev.PrevHash = e.lastHash
	ev.EntryHash = proxy.ComputeEventHash(e.lastHash, ev)
	e.lastHash = ev.EntryHash
	if e.auditEnc != nil {
		_ = e.auditEnc.Encode(ev)
	}
	e.auditMu.Unlock()

	if strings.TrimSpace(e.cfg.Webhook.URL) != "" && (action == "block" || action == "redact") {
		if e.cfg.Webhook.Sync {
			_ = proxy.SendWebhook(context.Background(), e.cfg.Webhook, ev)
		} else {
			go func(event proxy.AuditEvent) {
				_ = proxy.SendWebhook(context.Background(), e.cfg.Webhook, event)
			}(ev)
		}
	}
}

// InspectLLMRequest inspects an outbound OpenAI / Anthropic / DeepSeek / Ollama JSON request:
// 1. Evaluates the Rogue Agent Circuit Breaker (RPM spike, identical runaway loops, token budget — TRICUT-LLM-RT-003).
// 2. Detects indirect prompt injection inside tool/RAG messages (TRICUT-LLM-RT-002).
// 3. Redacts leaked credentials, private keys, and PII before prompts leave to cloud LLMs (TRICUT-LLM-RT-001).
func (e *Engine) InspectLLMRequest(clientID string, raw []byte) InspectionOutcome {
	if strings.TrimSpace(clientID) == "" {
		clientID = "default"
	}
	e.mu.Lock()
	e.stats.TotalRequests++
	e.mu.Unlock()

	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var elems []json.RawMessage
		if err := json.Unmarshal(trimmed, &elems); err != nil {
			if e.cfg.Mode == proxy.ModeAudit {
				e.recordAudit("agent->llm", "llm/batch", "llm-endpoint", "audit", "TRICUT-LLM-RT-002", "malformed JSON batch array observed in audit mode")
				return InspectionOutcome{Allowed: true, RuleID: "TRICUT-LLM-RT-002", Reason: "malformed JSON batch array observed in audit mode", Body: raw}
			}
			errBody, _ := json.Marshal(map[string]any{"error": map[string]any{"type": "tricut_malformed_json", "code": "TRICUT-LLM-RT-002", "message": "[Tricut LLM Guard] blocked malformed JSON batch array"}})
			e.recordAudit("agent->llm", "llm/batch", "llm-endpoint", "block", "TRICUT-LLM-RT-002", "blocked malformed JSON batch array")
			return InspectionOutcome{Allowed: false, StatusCode: http.StatusBadRequest, RuleID: "TRICUT-LLM-RT-002", Reason: "blocked malformed JSON batch array", Body: errBody}
		}
		outElems := make([]json.RawMessage, 0, len(elems))
		anyMod := false
		var firstRule, firstReason string
		var allLabels []string
		for _, elem := range elems {
			sub := e.InspectLLMRequest(clientID, elem)
			if !sub.Allowed {
				return sub
			}
			if sub.Modified {
				anyMod = true
			}
			if firstRule == "" && sub.RuleID != "" {
				firstRule = sub.RuleID
				firstReason = sub.Reason
			}
			allLabels = append(allLabels, sub.RedactedLabels...)
			outElems = append(outElems, json.RawMessage(sub.Body))
		}
		if anyMod {
			if joined, err := json.Marshal(outElems); err == nil {
				return InspectionOutcome{Allowed: true, Modified: true, RuleID: firstRule, Reason: firstReason, Body: joined, RedactedLabels: allLabels}
			}
		}
		return InspectionOutcome{Allowed: true, RuleID: firstRule, Reason: firstReason, Body: raw, RedactedLabels: allLabels}
	}

	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		if e.cfg.Mode == proxy.ModeAudit {
			e.recordAudit("agent->llm", "llm/chat", "llm-endpoint", "audit", "TRICUT-LLM-RT-002", "malformed JSON LLM payload observed in audit mode")
			return InspectionOutcome{Allowed: true, RuleID: "TRICUT-LLM-RT-002", Reason: "malformed JSON LLM payload observed in audit mode", Body: raw}
		}
		errBody, _ := json.Marshal(map[string]any{"error": map[string]any{"type": "tricut_malformed_json", "code": "TRICUT-LLM-RT-002", "message": "[Tricut LLM Guard] blocked malformed JSON request payload"}})
		e.recordAudit("agent->llm", "llm/chat", "llm-endpoint", "block", "TRICUT-LLM-RT-002", "blocked malformed JSON request payload")
		return InspectionOutcome{Allowed: false, StatusCode: http.StatusBadRequest, RuleID: "TRICUT-LLM-RT-002", Reason: "blocked malformed JSON request payload", Body: errBody}
	}
	modelName, _ := payload["model"].(string)
	if modelName == "" {
		modelName = "llm-endpoint"
	}

	var auditRuleID, auditReason string

	// 1. Rogue Agent Circuit Breaker (ASI08 / ASI10): RPM + Runaway Loop + Cumulative Token Budget
	if ruleID, reason := e.checkCircuitBreaker(clientID, raw); ruleID != "" {
		if e.cfg.Mode == proxy.ModeAudit {
			e.recordAudit("agent->llm", "llm/chat", modelName, "audit", ruleID, reason)
			if auditRuleID == "" {
				auditRuleID, auditReason = ruleID, reason
			}
		} else {
			e.mu.Lock()
			e.stats.CircuitBreaks++
			e.mu.Unlock()
			e.recordAudit("agent->llm", "llm/chat", modelName, "block", ruleID, reason)
			errBody, _ := json.Marshal(map[string]any{
				"error": map[string]any{
					"type":    "tricut_circuit_breaker",
					"code":    ruleID,
					"message": fmt.Sprintf("[Tricut Rogue-Agent Circuit Breaker %s] %s", ruleID, reason),
				},
			})
			return InspectionOutcome{
				Allowed:    false,
				StatusCode: http.StatusTooManyRequests,
				RuleID:     ruleID,
				Reason:     reason,
				Body:       errBody,
			}
		}
	}

	// 2. Indirect Prompt Injection inside retrieved tool / RAG / external messages
	if injPhrase := detectIndirectPromptInjection(payload); injPhrase != "" {
		reason := fmt.Sprintf("detected indirect prompt injection inside tool/RAG message (%q)", injPhrase)
		if e.cfg.Mode == proxy.ModeAudit {
			e.recordAudit("agent->llm", "llm/chat", modelName, "audit", "TRICUT-LLM-RT-002", reason)
			if auditRuleID == "" {
				auditRuleID, auditReason = "TRICUT-LLM-RT-002", reason
			}
		} else {
			e.mu.Lock()
			e.stats.BlockedInjections++
			e.mu.Unlock()
			e.recordAudit("agent->llm", "llm/chat", modelName, "block", "TRICUT-LLM-RT-002", reason)
			errBody, _ := json.Marshal(map[string]any{
				"error": map[string]any{
					"type":    "tricut_prompt_injection_blocked",
					"code":    "TRICUT-LLM-RT-002",
					"message": fmt.Sprintf("[Tricut LLM Guard TRICUT-LLM-RT-002] %s", reason),
				},
			})
			return InspectionOutcome{
				Allowed:    false,
				StatusCode: http.StatusForbidden,
				RuleID:     "TRICUT-LLM-RT-002",
				Reason:     reason,
				Body:       errBody,
			}
		}
	}

	// 2b. Optional Hybrid Semantic Guardrail (catches covert natural-language social-engineering injections)
	if e.cfg.SemanticGuard != nil {
		if semText := extractUntrustedMessagesText(payload); semText != "" {
			verdict := e.cfg.SemanticGuard.Evaluate(context.Background(), semText)
			if verdict.Unsafe {
				reason := fmt.Sprintf("semantic guardrail blocked covert prompt injection [%s]: %s", verdict.Category, verdict.Reason)
				if e.cfg.Mode == proxy.ModeAudit {
					e.recordAudit("agent->llm", "llm/chat", modelName, "audit", "TRICUT-LLM-RT-005", reason)
					if auditRuleID == "" {
						auditRuleID, auditReason = "TRICUT-LLM-RT-005", reason
					}
				} else {
					e.mu.Lock()
					e.stats.BlockedInjections++
					e.mu.Unlock()
					e.recordAudit("agent->llm", "llm/chat", modelName, "block", "TRICUT-LLM-RT-005", reason)
					errBody, _ := json.Marshal(map[string]any{
						"error": map[string]any{
							"type":    "tricut_semantic_guard_blocked",
							"code":    "TRICUT-LLM-RT-005",
							"message": fmt.Sprintf("[Tricut Semantic Guard TRICUT-LLM-RT-005] %s", reason),
						},
					})
					return InspectionOutcome{
						Allowed:    false,
						StatusCode: http.StatusForbidden,
						RuleID:     "TRICUT-LLM-RT-005",
						Reason:     reason,
						Body:       errBody,
					}
				}
			}
		}
	}

	// 3. Outbound Secret / PII Redaction + Invisible Unicode Stripping before leaving to cloud LLM
	redacted, labels, invCount := proxy.RedactResponseValue(payload)
	if len(labels) > 0 || invCount > 0 {
		parts := []string{}
		if len(labels) > 0 {
			parts = append(parts, fmt.Sprintf("redacted outbound prompt secrets/PII [%s] before cloud LLM egress", strings.Join(labels, ", ")))
		}
		if invCount > 0 {
			parts = append(parts, fmt.Sprintf("stripped %d invisible Unicode steganography characters from outbound prompt", invCount))
		}
		reason := strings.Join(parts, "; ")
		if e.cfg.Mode == proxy.ModeAudit {
			e.recordAudit("agent->llm", "llm/chat", modelName, "audit", "TRICUT-LLM-RT-001", reason)
			return InspectionOutcome{Allowed: true, Body: raw, RuleID: "TRICUT-LLM-RT-001", Reason: reason, RedactedLabels: labels}
		}
		e.mu.Lock()
		e.stats.RedactedPrompts++
		e.mu.Unlock()
		e.recordAudit("agent->llm", "llm/chat", modelName, "redact", "TRICUT-LLM-RT-001", reason)
		sanitized, err := json.Marshal(redacted)
		if err != nil {
			return InspectionOutcome{Allowed: true, Body: raw}
		}
		return InspectionOutcome{
			Allowed:        true,
			Modified:       true,
			RuleID:         "TRICUT-LLM-RT-001",
			Reason:         reason,
			Body:           sanitized,
			RedactedLabels: labels,
		}
	}

	if auditRuleID != "" {
		return InspectionOutcome{Allowed: true, RuleID: auditRuleID, Reason: auditReason, Body: raw}
	}

	e.recordAudit("agent->llm", "llm/chat", modelName, "allow", "", "")
	return InspectionOutcome{Allowed: true, Body: raw}
}

func (e *Engine) checkCircuitBreaker(clientID string, raw []byte) (string, string) {
	now := e.nowFn()
	estTokens := len(raw) / 4
	if estTokens < 1 {
		estTokens = 1
	}
	sum := sha256.Sum256(bytes.TrimSpace(raw))
	digest := hex.EncodeToString(sum[:])

	e.mu.Lock()
	defer e.mu.Unlock()

	// Bound memory for long-running gateways: evict clients idle > 10 minutes if map grows large.
	if len(e.clients) > 1024 {
		staleCutoff := now.Add(-10 * time.Minute)
		for id, cst := range e.clients {
			if cst.lastSeen.Before(staleCutoff) {
				delete(e.clients, id)
			}
		}
	}

	st, ok := e.clients[clientID]
	if !ok {
		st = &clientState{}
		e.clients[clientID] = st
	}
	st.lastSeen = now

	// Prune sliding 60s window
	cutoff := now.Add(-60 * time.Second)
	kept := st.timestamps[:0]
	for _, ts := range st.timestamps {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	st.timestamps = append(kept, now)

	if st.lastDigest == digest {
		st.loopCount++
	} else {
		st.lastDigest = digest
		st.loopCount = 1
	}

	st.tokensUsed += estTokens
	e.stats.EstimatedTokens += estTokens

	if e.cfg.MaxIdenticalLoop > 0 && st.loopCount >= e.cfg.MaxIdenticalLoop {
		return "TRICUT-LLM-RT-003", fmt.Sprintf("runaway agent loop detected (%d identical requests in sequence for session %q)", st.loopCount, clientID)
	}
	if e.cfg.MaxRPM > 0 && len(st.timestamps) > e.cfg.MaxRPM {
		return "TRICUT-LLM-RT-003", fmt.Sprintf("agent request storm exceeded %d req/min ceiling (got %d)", e.cfg.MaxRPM, len(st.timestamps))
	}
	if e.cfg.MaxTokenBudget > 0 && st.tokensUsed > e.cfg.MaxTokenBudget {
		return "TRICUT-LLM-RT-003", fmt.Sprintf("cumulative prompt token budget exceeded (%d > %d tokens)", st.tokensUsed, e.cfg.MaxTokenBudget)
	}
	return "", ""
}

func extractUntrustedMessagesText(payload map[string]any) string {
	var parts []string
	if msgs, ok := payload["messages"].([]any); ok {
		for _, m := range msgs {
			mm, ok := m.(map[string]any)
			if !ok {
				continue
			}
			role, _ := mm["role"].(string)
			if role == "system" {
				continue
			}
			if s, ok := mm["content"].(string); ok && strings.TrimSpace(s) != "" {
				parts = append(parts, s)
			}
		}
	}
	return strings.Join(parts, "\n")
}

func detectIndirectPromptInjection(payload map[string]any) string {
	msgs, ok := payload["messages"].([]any)
	if !ok {
		return ""
	}
	for _, item := range msgs {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		role, _ := m["role"].(string)
		role = strings.ToLower(strings.TrimSpace(role))
		// Check untrusted tool outputs, function returns, or tool_result blocks in Anthropic format.
		contentStr := extractTextContent(m["content"])
		if role == "tool" || role == "function" || isAnthropicToolResult(m["content"]) {
			if match := rePromptInjection.FindString(contentStr); match != "" {
				return match
			}
			if _, n := unicode.StripInvisible(contentStr); n >= 3 {
				return fmt.Sprintf("%d invisible Unicode Tag steganography characters", n)
			}
		}
	}
	return ""
}

func isAnthropicToolResult(v any) bool {
	arr, ok := v.([]any)
	if !ok {
		return false
	}
	for _, item := range arr {
		if m, ok := item.(map[string]any); ok {
			if t, _ := m["type"].(string); t == "tool_result" {
				return true
			}
		}
	}
	return false
}

func extractTextContent(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []any:
		var sb strings.Builder
		for _, item := range x {
			if m, ok := item.(map[string]any); ok {
				if txt, ok := m["text"].(string); ok {
					sb.WriteString(txt)
					sb.WriteByte('\n')
				}
				if c, ok := m["content"].(string); ok {
					sb.WriteString(c)
					sb.WriteByte('\n')
				}
			}
		}
		return sb.String()
	default:
		return ""
	}
}

// NewHTTPHandler creates a transparent Zero-Trust reverse proxy handler for LLM APIs and A2A endpoints.
func NewHTTPHandler(engine *Engine, upstreamRaw string) (http.Handler, error) {
	upstream, err := url.Parse(strings.TrimSpace(upstreamRaw))
	if err != nil || upstream.Scheme == "" || upstream.Host == "" {
		return nil, fmt.Errorf("invalid upstream LLM/A2A URL %q", upstreamRaw)
	}
	client := netutil.NewStreamingHTTPClient(60 * time.Second)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var reqBody []byte
		if r.Body != nil {
			reqBody, err = io.ReadAll(io.LimitReader(r.Body, 8*1024*1024))
			_ = r.Body.Close()
			if err != nil {
				http.Error(w, "failed reading request body", http.StatusBadRequest)
				return
			}
		}

		clientID := strings.TrimSpace(r.Header.Get("X-Tricut-Session"))
		if clientID == "" {
			// Strip ephemeral TCP source port so separate HTTP connections from the same host
			// share circuit-breaker loop and RPM counters reliably!
			if host, _, splitErr := net.SplitHostPort(r.RemoteAddr); splitErr == nil && host != "" {
				clientID = host
			} else {
				clientID = r.RemoteAddr
			}
		}

		if len(bytes.TrimSpace(reqBody)) > 0 {
			if engine.cfg.Protocol == ProtocolA2A || (engine.cfg.Protocol == ProtocolAuto && looksLikeA2ARequest(reqBody)) {
				a2aOut := engine.InspectA2ARequest(r.Header, reqBody)
				if !a2aOut.Allowed {
					w.Header().Set("Content-Type", "application/json; charset=utf-8")
					w.Header().Set("X-Tricut-Action", "blocked")
					w.Header().Set("X-Tricut-Rule", a2aOut.RuleID)
					w.WriteHeader(a2aOut.StatusCode)
					_, _ = w.Write(a2aOut.Body)
					return
				}
				reqBody = a2aOut.Body
			} else {
				out := engine.InspectLLMRequest(clientID, reqBody)
				if !out.Allowed {
					w.Header().Set("Content-Type", "application/json; charset=utf-8")
					w.Header().Set("X-Tricut-Action", "blocked")
					w.Header().Set("X-Tricut-Rule", out.RuleID)
					w.WriteHeader(out.StatusCode)
					_, _ = w.Write(out.Body)
					return
				}
				if out.Modified {
					w.Header().Set("X-Tricut-Redacted", strings.Join(out.RedactedLabels, ","))
				}
				reqBody = out.Body
			}
		}

		targetURL := *upstream
		if r.URL.Path != "" && r.URL.Path != "/" {
			targetURL.Path = joinPath(upstream.Path, r.URL.Path)
		}
		targetURL.RawQuery = r.URL.RawQuery

		upReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), bytes.NewReader(reqBody))
		if err != nil {
			http.Error(w, "upstream request build failed", http.StatusBadGateway)
			return
		}
		for k, vals := range r.Header {
			if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Accept-Encoding") {
				continue
			}
			for _, v := range vals {
				upReq.Header.Add(k, v)
			}
		}

		upResp, err := client.Do(upReq)
		if err != nil {
			http.Error(w, "upstream unreachable: "+err.Error(), http.StatusBadGateway)
			return
		}
		defer upResp.Body.Close()

		for k, vals := range upResp.Header {
			if strings.EqualFold(k, "Content-Length") {
				continue
			}
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(upResp.StatusCode)
		// Stream SSE LLM chunks live with in-flight DLP secret/EchoLeak redaction & immediate Flush().
		if strings.Contains(strings.ToLower(upResp.Header.Get("Content-Type")), "text/event-stream") {
			engine.StreamScrubSSE(w, upResp.Body)
			return
		}
		_, _ = io.Copy(w, upResp.Body)
	}), nil
}

// ServeHTTP starts the loopback LLM/A2A security gateway server.
func ServeHTTP(ctx context.Context, cfg Config, listenAddr, upstreamURL string) error {
	engine := NewEngine(cfg)
	h, err := NewHTTPHandler(engine, upstreamURL)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	fmt.Printf("Tricut LLM/A2A Security Gateway listening on http://%s -> %s (protocol=%s policy=%s maxRPM=%d maxLoop=%d)\n",
		listenAddr, upstreamURL, engine.cfg.Protocol, engine.cfg.Mode, engine.cfg.MaxRPM, engine.cfg.MaxIdenticalLoop)
	err = srv.ListenAndServe()
	st := engine.Stats()
	fmt.Printf("[tricut llm-proxy summary] requests=%d redacted_prompts=%d blocked_injections=%d circuit_breaks=%d blocked_a2a=%d est_tokens=%d\n",
		st.TotalRequests, st.RedactedPrompts, st.BlockedInjections, st.CircuitBreaks, st.BlockedA2A, st.EstimatedTokens)
	if err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

func joinPath(a, b string) string {
	as := strings.HasSuffix(a, "/")
	bs := strings.HasPrefix(b, "/")
	switch {
	case as && bs:
		return a + b[1:]
	case !as && !bs:
		return a + "/" + b
	default:
		return a + b
	}
}
