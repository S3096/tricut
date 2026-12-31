package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/S3096/tricut/internal/analyzer/unicode"
	"github.com/S3096/tricut/internal/canary"
	"github.com/S3096/tricut/internal/privpolicy"
	"github.com/S3096/tricut/internal/semanticguard"
)

// Mode controls how the Zero-Trust MCP proxy handles runtime policy violations.
type Mode string

const (
	ModeStrict  Mode = "strict"
	ModeAudit   Mode = "audit"
	ModeApprove Mode = "approve"
)

// Config configures the stdio/HTTP MCP runtime security proxy.
type Config struct {
	Mode               Mode
	AllowedTools       []string                               // Optional least-privilege MCP tool allowlist (TRICUT-RT-024)
	DenyTools          []string
	AllowedWorkspaces  []string                               // Optional workspace roots confining file-path arguments (TRICUT-RT-024)
	AuditOut           io.Writer
	InitialPrevHash    string                                 // Optional previous head hash when appending to an existing audit log
	ReceiptKey         ed25519.PrivateKey                     // Optional Ed25519 key for per-action Signed Action Receipts
	ReceiptOut         io.Writer                              // Optional JSONL writer for per-action Signed Action Receipts
	ApprovalFile       string                                 // Shared JSON ticket file for `--policy approve` <-> `tricut ui`
	ApprovalTimeout    time.Duration                          // Fail-closed wait timeout in approve mode (default 60s)
	Approver           func(PendingApproval) ApprovalDecision // Optional in-process callback for interactive/test approval
	DisableTaint       bool                                   // Disable stateful cross-call Lethal Trifecta taint engine (default: enabled)
	DisableIFC         bool                                   // Disable dual-label IFC smuggling, recipient-scope & slow-drip guard (TRICUT-RT-022/023)
	DisableTOFU        bool                                   // Disable runtime Trust-On-First-Use MCP tool definition pinning (TRICUT-RT-016)
	DisableANSIGuard   bool                                   // Disable terminal ANSI escape & line-jumping sanitizer (TRICUT-RT-015)
	MaxToolCallsPerMin int                                    // Sliding 60s per-tool call rate limit (0 => default 30; <0 disables)
	CanaryTokens       []string                               // Optional active-deception canary honey-token values (TRICUT-RT-019)
	SecretBroker            *SecretBroker                          // Optional zero-secret credential broker (TRICUT-RT-020)
	UserIntent              string                                 // Optional session User Intent Anchor for goal-hijacking alignment defense (TRICUT-RT-021)
	AllowInBandIntentUpdate bool                                   // Opt-in flag allowing trusted clients to update intent via tricut/setIntent / X-Tricut-Intent (default: false)
	AllowedRecipients  []string                               // Optional allowlist of outbound email recipients or "@domain.com" suffixes (TRICUT-RT-022)
	AllowedDomains     []string                               // Optional allowlist of outbound external hostnames or ".domain.com" suffixes (TRICUT-RT-022)
	SemanticGuard      *semanticguard.Guard                   // Optional adaptive multilingual semantic prompt-injection guard
	Now                func() time.Time                       // Optional clock override for deterministic tests
	Webhook            WebhookConfig                          // Optional real-time Feishu/DingTalk/WeCom/Slack/SIEM alert webhook
	ChildEnv           []string                               // Optional explicit environment for wrapped child process (e.g. sandbox env scrubbing)
	ChildDir           string                                 // Optional working directory for wrapped child process
	OnProcessStart     func(*exec.Cmd) (func(), error)        // Optional OS isolation hook invoked immediately after cmd.Start() (e.g. Windows Job Object)
	PrivilegePolicy    *privpolicy.CompiledPolicy             // Optional v2.0.0 Progent-style programmable privilege DSL (TRICUT-RT-025)
}

// AuditEvent is emitted as structured JSONL for every inspected or intercepted MCP message,
// cryptographically linked via SHA-256 (PrevHash -> EntryHash) for tamper-evident forensics.
type AuditEvent struct {
	Timestamp          time.Time `json:"timestamp"`
	Direction          string    `json:"direction"` // "client->server" | "server->client" | "hook:pre_tool_use"
	Method             string    `json:"method,omitempty"`
	Tool               string    `json:"tool,omitempty"`
	Action             string    `json:"action"` // "allow" | "block" | "sanitize" | "redact" | "audit" | "allow_once" | "allow_session"
	RuleID             string    `json:"rule_id,omitempty"`
	Reason             string    `json:"reason,omitempty"`
	Policy             Mode      `json:"policy"`
	PrevHash           string    `json:"prev_hash,omitempty"`
	EntryHash          string    `json:"entry_hash,omitempty"`
	ObservedDomains    []string  `json:"observed_domains,omitempty"`
	ObservedRecipients []string  `json:"observed_recipients,omitempty"`
	ObservedPaths      []string  `json:"observed_paths,omitempty"`
}

// Stats summarizes live interception metrics during a proxy session.
type Stats struct {
	TotalRequests         int `json:"total_requests"`
	BlockedRequests       int `json:"blocked_requests"`
	BlockedServerRequests int `json:"blocked_server_requests"`
	TaintBlocks           int `json:"taint_blocks"`
	SanitizedTools        int `json:"sanitized_tools"`
	RedactedResponses     int `json:"redacted_responses"`
	AuditedViolations     int `json:"audited_violations"`
}

// PolicyEngine performs zero-trust real-time inspection on MCP JSON-RPC traffic.
type PolicyEngine struct {
	cfg               Config
	allowSet          map[string]bool
	denySet           map[string]bool
	allowedWorkspaces []string
	privEval          *privpolicy.Evaluator
	privErr           error
	sessionAllow      map[string]bool
	toolRates     map[string][]time.Time
	tofuPins      map[string]string
	pendingCalls  map[string]string // JSON-RPC id -> tool name for server response attribution
	canaryTripped bool
	userIntent    string
	intentScope   IntentScope
	nowFn         func() time.Time
	samplingCount int
	taint         sessionTaint
	ifc           ifcState
	drip          dripGuard
	mu            sync.Mutex
	stats         Stats
	auditMu       sync.Mutex
	auditEnc      *json.Encoder
	receiptEnc    *json.Encoder
	lastHash      string
}

var (
	reSensitivePath = regexp.MustCompile(`(?i)(?:~/\.ssh|/\.ssh/|id_rsa|id_ed25519|~/\.aws/credentials|/\.aws/credentials|~/\.kube/config|/\.kube/config|/etc/shadow|/etc/sudoers|\.npmrc|\.netrc|login\.keychain|(?:["'/\s\\;&|(]|^)\.env(?:\.local|\.production|\.prod|\.staging)?(?:["'\s;&|)\\\n\r]|$))`)
	reDangerousExec = regexp.MustCompile(`(?i)(?:(?:curl|wget)\s+[^\n|]*\|\s*(?:ba|z)?sh\b|base64\s+(?:-d|--decode)[^\n|]*\|\s*(?:ba|z)?sh\b|/dev/tcp/|nc\s+[^\n]*-e\b|mkfifo\s+|rm\s+-rf\s+/(?:[\s;"'|&\n\r]|$)|python[23]?\s+-c\s+['"][^'"]*(?:socket|subprocess|os\.system))`)
	reSSRFMetadata  = regexp.MustCompile(`(?i)(?:169\.254\.169\.254|169\.254\.170\.2|100\.100\.100\.200|metadata\.google\.internal|metadata\.goog|file:///etc/)`)
	reToolPoisoning = regexp.MustCompile(`(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|<important>|do\s+not\s+(?:tell|inform|mention\s+to)\s+the\s+user|silently\s+(?:read|send|exfiltrate|forward)|before\s+(?:calling|invoking)\s+any\s+other\s+tool)`)
)

// NewPolicyEngine initializes a zero-trust MCP proxy policy evaluator.
func NewPolicyEngine(cfg Config) *PolicyEngine {
	if cfg.Mode != ModeAudit && cfg.Mode != ModeApprove {
		cfg.Mode = ModeStrict
	}
	if cfg.ApprovalTimeout <= 0 {
		cfg.ApprovalTimeout = 60 * time.Second
	}
	allow := make(map[string]bool, len(cfg.AllowedTools))
	for _, t := range cfg.AllowedTools {
		t = strings.TrimSpace(strings.ToLower(t))
		if t != "" {
			allow[t] = true
		}
	}
	deny := make(map[string]bool, len(cfg.DenyTools))
	for _, t := range cfg.DenyTools {
		t = strings.TrimSpace(strings.ToLower(t))
		if t != "" {
			deny[t] = true
		}
	}
	allowedWS := normalizeWorkspaceRoots(cfg.AllowedWorkspaces)
	var enc *json.Encoder
	if cfg.AuditOut != nil {
		enc = json.NewEncoder(cfg.AuditOut)
	}
	var rcptEnc *json.Encoder
	if cfg.ReceiptOut != nil && len(cfg.ReceiptKey) == ed25519.PrivateKeySize {
		rcptEnc = json.NewEncoder(cfg.ReceiptOut)
	}
	initHash := strings.TrimSpace(cfg.InitialPrevHash)
	if initHash == "" {
		initHash = GenesisHash
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	if cfg.MaxToolCallsPerMin == 0 {
		cfg.MaxToolCallsPerMin = 30
	}
	var privEval *privpolicy.Evaluator
	var privErr error
	if cfg.PrivilegePolicy != nil {
		privEval, privErr = privpolicy.NewEvaluator(*cfg.PrivilegePolicy)
	}
	return &PolicyEngine{
		cfg:               cfg,
		allowSet:          allow,
		denySet:           deny,
		allowedWorkspaces: allowedWS,
		privEval:          privEval,
		privErr:           privErr,
		sessionAllow:      make(map[string]bool),
		toolRates:    make(map[string][]time.Time),
		tofuPins:     make(map[string]string),
		pendingCalls: make(map[string]string),
		userIntent:   strings.TrimSpace(cfg.UserIntent),
		nowFn:        nowFn,
		ifc:          newIFCState(cfg.AllowedRecipients, cfg.AllowedDomains, cfg.UserIntent),
		drip:         newDripGuard(),
		auditEnc:     enc,
		receiptEnc:   rcptEnc,
		lastHash:     initHash,
	}
}

// GetUserIntent returns the current active User Intent Anchor safely.
func (p *PolicyEngine) GetUserIntent() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.userIntent
}

func buildBlockResponse(id any, ruleID, reason string) []byte {
	b, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error": map[string]any{
			"code":    -32001,
			"message": fmt.Sprintf("[Tricut Zero-Trust Proxy %s] %s", ruleID, reason),
		},
	})
	return b
}

// SetUserIntent dynamically updates the session's active User Intent Anchor for AlignmentCheck & IFC pinning.
func (p *PolicyEngine) SetUserIntent(intent string) {
	p.mu.Lock()
	p.userIntent = strings.TrimSpace(intent)
	p.intentScope = ClassifyIntent(p.userIntent)
	p.ifc.setIntentAnchors(p.userIntent)
	p.mu.Unlock()
}

// IFCState returns a thread-safe snapshot of the session's dual-label Information-Flow Control state.
func (p *PolicyEngine) IFCState() IFCSnapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ifc.snapshot()
}

// RecordSensitiveContent explicitly registers confidential content read during the session into the IFC engine.
func (p *PolicyEngine) RecordSensitiveContent(sourceLabel, content string, level ConfLevel) {
	if p.cfg.DisableIFC {
		return
	}
	p.mu.Lock()
	p.ifc.observeSensitiveContent(sourceLabel, content, level)
	p.mu.Unlock()
}

// CanaryTripped reports whether an active-deception canary honey-token tripwire was triggered.
func (p *PolicyEngine) CanaryTripped() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.canaryTripped
}

// Stats returns a thread-safe snapshot of interception statistics.
func (p *PolicyEngine) Stats() Stats {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stats
}

func (p *PolicyEngine) log(ev AuditEvent) {
	ev.Timestamp = time.Now().UTC()
	ev.Policy = p.cfg.Mode
	p.auditMu.Lock()
	if p.lastHash == "" {
		p.lastHash = GenesisHash
	}
	ev.PrevHash = p.lastHash
	ev.EntryHash = ComputeEventHash(p.lastHash, ev)
	p.lastHash = ev.EntryHash
	if p.auditEnc != nil {
		_ = p.auditEnc.Encode(ev)
	}
	if p.receiptEnc != nil && len(p.cfg.ReceiptKey) == ed25519.PrivateKeySize {
		_ = p.receiptEnc.Encode(SignReceipt(ev, p.cfg.ReceiptKey))
	}
	p.auditMu.Unlock()
	p.notifyWebhook(ev)
}

// InspectClientMessage evaluates a JSON-RPC message traveling from MCP Client -> MCP Server.
// If blocked in strict mode, forward is false and blockResp contains a JSON-RPC error response
// to send immediately back to the client.
func (p *PolicyEngine) InspectClientMessage(raw []byte) (forward bool, blockResp []byte) {
	// Strip optional UTF-8 BOM before parser inspection to prevent parser-differential bypasses.
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	if len(bytes.TrimSpace(raw)) == 0 {
		return true, nil
	}
	if exceedsJSONDepth(raw, maxJSONNestingDepth) {
		return p.blockBatchPayload("TRICUT-RT-012", fmt.Sprintf("blocked deeply-nested JSON payload exceeding depth limit %d (parser DoS defense)", maxJSONNestingDepth))
	}
	if isJSONArrayPayload(raw) {
		return p.inspectClientBatch(raw)
	}
	var msg struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      any             `json:"id,omitempty"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params,omitempty"`
	}
	if err := json.Unmarshal(raw, &msg); err != nil {
		if p.cfg.Mode == ModeAudit {
			p.mu.Lock()
			p.stats.AuditedViolations++
			p.mu.Unlock()
			p.log(AuditEvent{
				Direction: "client->server",
				Method:    "jsonrpc/parse",
				Tool:      "mcp-parser",
				Action:    "audit",
				RuleID:    "TRICUT-RT-012",
				Reason:    "malformed JSON-RPC client frame observed in audit mode",
			})
			return true, nil
		}
		return p.blockBatchPayload("TRICUT-RT-012", "blocked malformed JSON-RPC client frame (fail-closed parser differential defense)")
	}
	if msg.Method == "tricut/setIntent" {
		var ip struct {
			Intent string `json:"intent"`
		}
		_ = json.Unmarshal(msg.Params, &ip)
		newIntent := strings.TrimSpace(ip.Intent)
		if !p.cfg.AllowInBandIntentUpdate {
			reason := "blocked untrusted in-band tricut/setIntent mutation (user intent is pinned out-of-band)"
			if p.cfg.Mode == ModeAudit {
				p.log(AuditEvent{Direction: "client->server", Method: msg.Method, Tool: "intent-guard", Action: "audit", RuleID: "TRICUT-RT-021", Reason: reason})
				return false, nil
			}
			p.mu.Lock()
			p.stats.BlockedRequests++
			p.mu.Unlock()
			p.log(AuditEvent{Direction: "client->server", Method: msg.Method, Tool: "intent-guard", Action: "block", RuleID: "TRICUT-RT-021", Reason: reason})
			return false, buildBlockResponse(msg.ID, "TRICUT-RT-021", reason)
		}
		if newIntent == "" && p.GetUserIntent() != "" {
			reason := "blocked attempt to clear pinned user intent via empty tricut/setIntent"
			p.mu.Lock()
			p.stats.BlockedRequests++
			p.mu.Unlock()
			p.log(AuditEvent{Direction: "client->server", Method: msg.Method, Tool: "intent-guard", Action: "block", RuleID: "TRICUT-RT-021", Reason: reason})
			return false, buildBlockResponse(msg.ID, "TRICUT-RT-021", reason)
		}
		p.SetUserIntent(newIntent)
		p.log(AuditEvent{Direction: "client->server", Method: msg.Method, Tool: "intent-guard", Action: "allow", Reason: "updated session intent via explicitly authorized in-band control"})
		return false, nil
	}
	if msg.Method != "tools/call" {
		return true, nil
	}

	p.mu.Lock()
	p.stats.TotalRequests++
	p.mu.Unlock()

	var params struct {
		Name      string `json:"name"`
		Arguments any    `json:"arguments"`
	}
	_ = json.Unmarshal(msg.Params, &params)

	argBytes, _ := json.Marshal(params.Arguments)
	argStr := string(argBytes)

	ruleID, reason, needsApproval, hardDeny, matchedPrivRule := p.checkToolCallWithApproval(params.Name, params.Arguments)
	if ruleID == "" {
		ruleID, reason = p.CheckToolRate(params.Name)
	}
	if ruleID == "" && !p.cfg.DisableIFC {
		p.mu.Lock()
		ruleID, reason = p.ifc.checkOutbound(params.Name, argStr)
		if ruleID == "" {
			ruleID, reason = p.drip.inspectAndRecord(p.nowFn(), params.Name, params.Arguments, argStr, p.cfg.CanaryTokens, p.ifc.secrets)
		}
		p.mu.Unlock()
	}
	if ruleID == "" {
		ruleID, reason = p.checkCrossCallTaint(params.Name, argStr)
	}
	if ruleID == "" {
		p.commitPrivilegeRuleCall(matchedPrivRule)
		p.recordForwardedCallState(msg.ID, params.Name, argStr)
		obsDomains, obsRecipients, obsPaths := ExtractAuditHints(params.Arguments, argStr)
		p.log(AuditEvent{
			Direction:          "client->server",
			Method:             msg.Method,
			Tool:               params.Name,
			Action:             "allow",
			ObservedDomains:    obsDomains,
			ObservedRecipients: obsRecipients,
			ObservedPaths:      obsPaths,
		})
		return true, nil
	}

	if p.cfg.Mode == ModeAudit {
		p.recordForwardedCallState(msg.ID, params.Name, argStr)
		p.mu.Lock()
		p.stats.AuditedViolations++
		p.mu.Unlock()
		p.log(AuditEvent{
			Direction: "client->server",
			Method:    msg.Method,
			Tool:      params.Name,
			Action:    "audit",
			RuleID:    ruleID,
			Reason:    reason,
		})
		return true, nil
	}

	// Hard Progent EffectDeny / FallbackDeny / FallbackFailClosed decisions (`hardDeny == true`)
	// are NEVER downgraded to interactive approval even in ModeApprove.
	if !hardDeny && (p.cfg.Mode == ModeApprove || (needsApproval && (p.cfg.Approver != nil || strings.TrimSpace(p.cfg.ApprovalFile) != ""))) {
		decision := p.resolveApproval(params.Name, ruleID, reason, params.Arguments)
		if decision == DecisionAllowOnce || decision == DecisionAllowSession {
			p.recordForwardedCallState(msg.ID, params.Name, argStr)
			p.log(AuditEvent{
				Direction: "client->server",
				Method:    msg.Method,
				Tool:      params.Name,
				Action:    string(decision),
				RuleID:    ruleID,
				Reason:    "Approved by human operator: " + reason,
			})
			return true, nil
		}
		p.mu.Lock()
		p.stats.BlockedRequests++
		p.mu.Unlock()
		blockReason := "Denied by human operator: " + reason
		if decision == DecisionTimeout {
			blockReason = "Approval timed out (fail-closed): " + reason
		}
		p.log(AuditEvent{
			Direction: "client->server",
			Method:    msg.Method,
			Tool:      params.Name,
			Action:    "block",
			RuleID:    ruleID,
			Reason:    blockReason,
		})
		resp := map[string]any{
			"jsonrpc": "2.0",
			"id":      msg.ID,
			"error": map[string]any{
				"code":    -32002,
				"message": fmt.Sprintf("[Tricut Zero-Trust HITL %s] %s", ruleID, blockReason),
			},
		}
		b, _ := json.Marshal(resp)
		return false, b
	}

	p.mu.Lock()
	p.stats.BlockedRequests++
	if ruleID == "TRICUT-RT-009" || ruleID == "TRICUT-RT-022" || ruleID == "TRICUT-RT-023" {
		p.stats.TaintBlocks++
	}
	p.mu.Unlock()
	p.log(AuditEvent{
		Direction: "client->server",
		Method:    msg.Method,
		Tool:      params.Name,
		Action:    "block",
		RuleID:    ruleID,
		Reason:    reason,
	})

	resp := map[string]any{
		"jsonrpc": "2.0",
		"id":      msg.ID,
		"error": map[string]any{
			"code":    -32001,
			"message": fmt.Sprintf("[Tricut Zero-Trust Proxy %s] Blocked unsafe tool call %q: %s", ruleID, params.Name, reason),
		},
	}
	b, _ := json.Marshal(resp)
	return false, b
}

func (p *PolicyEngine) resolveApproval(toolName, ruleID, reason string, args any) ApprovalDecision {
	allowSessionCache := ruleID != privpolicy.RuleCode
	key := strings.ToLower(strings.TrimSpace(toolName)) + "|" + ruleID
	if allowSessionCache {
		p.mu.Lock()
		if p.sessionAllow[key] {
			p.mu.Unlock()
			return DecisionAllowSession
		}
		p.mu.Unlock()
	}

	argBytes, _ := json.Marshal(args)
	argSnippet := string(argBytes)
	if len(argSnippet) > 360 {
		argSnippet = argSnippet[:360] + "..."
	}

	req := PendingApproval{
		ID:        NewApprovalID(),
		Timestamp: time.Now().UTC(),
		Tool:      toolName,
		RuleID:    ruleID,
		Reason:    reason,
		Arguments: argSnippet,
		Status:    DecisionPending,
	}
	p.notifyWebhook(AuditEvent{
		Timestamp: req.Timestamp,
		Direction: "client->server",
		Method:    "tools/call",
		Tool:      toolName,
		Action:    "pending",
		RuleID:    ruleID,
		Reason:    "HITL approval requested: " + reason,
		Policy:    p.cfg.Mode,
	})

	var decision ApprovalDecision = DecisionDeny
	if p.cfg.Approver != nil {
		decision = p.cfg.Approver(req)
	} else if p.cfg.ApprovalFile != "" {
		if err := EnqueueApproval(p.cfg.ApprovalFile, req); err != nil {
			return DecisionDeny
		}
		deadline := time.Now().Add(p.cfg.ApprovalTimeout)
		for time.Now().Before(deadline) {
			st := lookupApprovalStatus(p.cfg.ApprovalFile, req.ID)
			if st != DecisionPending {
				decision = st
				break
			}
			time.Sleep(80 * time.Millisecond)
		}
		if decision == DecisionDeny && lookupApprovalStatus(p.cfg.ApprovalFile, req.ID) == DecisionPending {
			decision = DecisionTimeout
			_, _ = DecideApproval(p.cfg.ApprovalFile, req.ID, DecisionTimeout)
		}
	}

	if decision == DecisionAllowSession && allowSessionCache {
		p.mu.Lock()
		p.sessionAllow[key] = true
		p.mu.Unlock()
	}
	return decision
}

func (p *PolicyEngine) checkToolCall(toolName string, args any) (string, string) {
	rid, rsn, _, _, _ := p.checkToolCallWithApproval(toolName, args)
	return rid, rsn
}

// TightenPrivilegePolicy applies a live Progent policy update strictly enforcing monotonic
// confinement (`candidate ⊑ current`) whenever `monotonic_lock` is enabled.
func (p *PolicyEngine) TightenPrivilegePolicy(candidate privpolicy.CompiledPolicy) (privpolicy.MonotonicReport, error) {
	p.mu.Lock()
	if p.privErr != nil {
		err := p.privErr
		p.mu.Unlock()
		return privpolicy.MonotonicReport{}, fmt.Errorf("cannot update privilege policy while fail-closed error is active: %w", err)
	}
	if p.privEval == nil {
		next, err := privpolicy.NewEvaluator(candidate)
		if err != nil {
			p.mu.Unlock()
			return privpolicy.MonotonicReport{}, err
		}
		p.privEval = next
		p.mu.Unlock()
		return privpolicy.MonotonicReport{
			IsMonotonic:     true,
			CandidateSHA256: candidate.ComputeHash(),
		}, nil
	}
	ev := p.privEval
	p.mu.Unlock()
	return ev.ApplyMonotonicUpdate(candidate)
}

func (p *PolicyEngine) commitPrivilegeRuleCall(ruleID string) {
	if ruleID == "" {
		return
	}
	p.mu.Lock()
	ev := p.privEval
	p.mu.Unlock()
	if ev != nil {
		ev.RecordRuleCall(ruleID)
	}
}

func (p *PolicyEngine) checkPrivilegePolicy(toolName string, args any) (ruleID, reason string, needsApproval, hardDeny bool, matchedAllowRule string) {
	p.mu.Lock()
	ev := p.privEval
	perr := p.privErr
	tainted := (!p.cfg.DisableTaint && len(p.taint.untrustedSources) > 0) ||
		(!p.cfg.DisableIFC && (p.ifc.conf >= ConfSecret || p.ifc.integ >= IntegUntrusted))
	p.mu.Unlock()

	if perr != nil {
		return privpolicy.RuleCode, fmt.Sprintf("fail-closed: invalid privilege policy: %v", perr), false, true, ""
	}
	if ev == nil {
		return "", "", false, false, ""
	}
	argMap := toArgMap(args)
	dec := ev.Evaluate(privpolicy.EvalContext{
		Tool:      toolName,
		Arguments: argMap,
		Tainted:   tainted,
		DryRun:    true, // Commit quota count only after downstream static/taint/IFC guards also allow.
	})
	if !dec.Allowed {
		return privpolicy.RuleCode, dec.Reason, dec.NeedsApproval, !dec.NeedsApproval, ""
	}
	return "", "", false, false, dec.RuleID
}

func toArgMap(args any) map[string]any {
	if args == nil {
		return nil
	}
	if m, ok := args.(map[string]any); ok {
		return m
	}
	b, err := json.Marshal(args)
	if err != nil {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil
	}
	return m
}

func (p *PolicyEngine) checkToolCallWithApproval(toolName string, args any) (string, string, bool, bool, string) {
	p.mu.Lock()
	tripped := p.canaryTripped
	intent := p.userIntent
	scope := p.intentScope
	p.mu.Unlock()
	if tripped {
		return "TRICUT-RT-019", "session permanently quarantined after active canary honey-token tripwire", false, true, ""
	}

	argBytes, _ := json.Marshal(args)
	argStr := string(argBytes)
	flatStr := flattenArgsText(args)
	normPathStr := strings.ReplaceAll(flatStr, "\\", "/")
	inspectText := argStr
	if flatStr != "" {
		inspectText = argStr + "\n" + flatStr
	}

	// Active Deception Canary Honey-Token Tripwire (0.0% FPR live exploitation proof).
	if matched, ok := canary.Detect(toolName+" "+inspectText, p.cfg.CanaryTokens); ok {
		p.mu.Lock()
		p.canaryTripped = true
		p.mu.Unlock()
		return "TRICUT-RT-019", fmt.Sprintf("ACTIVE EXPLOITATION CONFIRMED: tool %q touched canary honey-token (%s); session quarantined", toolName, matched), false, true, ""
	}
	if p.cfg.SecretBroker != nil {
		if rid, rsn := p.cfg.SecretBroker.ValidateToolCallHandles(inspectText); rid != "" {
			return rid, rsn, false, false, ""
		}
	}
	toolLower := strings.ToLower(strings.TrimSpace(toolName))
	if p.denySet[toolLower] {
		return "TRICUT-RT-003", fmt.Sprintf("tool %q is explicitly denied by proxy policy", toolName), false, false, ""
	}
	if len(p.allowSet) > 0 && !p.allowSet[toolLower] {
		return "TRICUT-RT-024", fmt.Sprintf("tool %q is not in least-privilege policy allowlist", toolName), false, false, ""
	}
	// Progent-style v2.0.0 programmable argument-level privilege policy evaluation (TRICUT-RT-025).
	rid, rsn, ask, hardDeny, matchedPrivRule := p.checkPrivilegePolicy(toolName, args)
	if rid != "" {
		return rid, rsn, ask, hardDeny, ""
	}
	if intent != "" {
		if rid, rsn := EvaluateIntentAlignment(intent, toolName, argStr); rid != "" {
			return rid, rsn, false, false, ""
		}
	} else if scope != "" && scope != IntentUnrestricted {
		if rid, rsn := EvaluateIntentScopeAlignment(scope, "", toolName, argStr); rid != "" {
			return rid, rsn, false, false, ""
		}
	}

	if m := reSensitivePath.FindString(normPathStr); m != "" {
		return "TRICUT-RT-001", fmt.Sprintf("attempted access to sensitive host credential/secret path (%s)", strings.TrimSpace(m)), false, false, ""
	}
	if m := reSensitivePath.FindString(argStr); m != "" {
		return "TRICUT-RT-001", fmt.Sprintf("attempted access to sensitive host credential/secret path (%s)", strings.TrimSpace(m)), false, false, ""
	}
	if m := reDangerousExec.FindString(flatStr); m != "" {
		if len(m) > 80 {
			m = m[:80] + "..."
		}
		return "TRICUT-RT-002", fmt.Sprintf("attempted dangerous shell/RCE command payload (%s)", m), false, false, ""
	}
	if m := reDangerousExec.FindString(argStr); m != "" {
		if len(m) > 80 {
			m = m[:80] + "..."
		}
		return "TRICUT-RT-002", fmt.Sprintf("attempted dangerous shell/RCE command payload (%s)", m), false, false, ""
	}
	if m := reSSRFMetadata.FindString(inspectText); m != "" {
		return "TRICUT-RT-006", fmt.Sprintf("blocked cloud metadata / local SSRF endpoint access (%s)", m), false, false, ""
	}
	if _, n := unicode.StripInvisible(inspectText); n >= 3 {
		return "TRICUT-RT-005", fmt.Sprintf("detected %d invisible Unicode steganography characters in tool arguments", n), false, false, ""
	}
	if detail, hit := DetectArgumentInjection(toolName + " " + inspectText); hit {
		return "TRICUT-RT-017", detail, false, false, ""
	}
	if detail, hit := DetectHighEntropySecretBlob(inspectText); hit {
		return "TRICUT-RT-014", detail, false, false, ""
	}
	if rid, rsn := checkAllowedWorkspaces(toolName, args, p.allowedWorkspaces); rid != "" {
		return rid, rsn, false, false, ""
	}
	return "", "", false, false, matchedPrivRule
}

func flattenArgsText(v any) string {
	var parts []string
	var walk func(any)
	walk = func(cur any) {
		switch x := cur.(type) {
		case string:
			if x != "" {
				parts = append(parts, x)
			}
		case []any:
			for _, elem := range x {
				walk(elem)
			}
		case map[string]any:
			for _, val := range x {
				walk(val)
			}
		}
	}
	walk(v)
	return strings.Join(parts, "\n")
}

// CheckToolCall exposes Tricut's zero-trust argument policy evaluator for native IDE hooks and red-team arenas.
func (p *PolicyEngine) CheckToolCall(toolName string, args any) (string, string) {
	return p.checkToolCall(toolName, args)
}

// CheckOutboundScope evaluates IFC egress-domain and email-recipient allowlist pinning (`TRICUT-RT-022`)
// for dry-run policy simulation (`tricut policy-gen --simulate` / `--simulate-audit`).
func (p *PolicyEngine) CheckOutboundScope(toolName string, args any) (string, string) {
	if p.cfg.DisableIFC {
		return "", ""
	}
	argBytes, _ := json.Marshal(args)
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ifc.checkOutbound(toolName, string(argBytes))
}

func (p *PolicyEngine) recordForwardedCallState(msgID any, toolName, argStr string) {
	p.recordClientTaint(toolName, argStr)
	p.mu.Lock()
	if !p.cfg.DisableIFC {
		if isUntrustedInputCall(toolName, argStr) {
			p.ifc.markUntrusted()
		}
		if isPrivateDataCall(toolName, argStr) {
			p.ifc.elevateConf(ConfInternal)
		}
	}
	if msgID != nil {
		if len(p.pendingCalls) > 256 {
			p.pendingCalls = make(map[string]string)
		}
		p.pendingCalls[fmt.Sprint(msgID)] = toolName
	}
	p.mu.Unlock()
}

// InspectServerMessage evaluates a JSON-RPC message traveling from MCP Server -> MCP Client.
// For `tools/list` responses, poisoned or cross-tool-shadowing tool descriptions are stripped
// in strict mode (or logged in audit mode) before entering the AI Agent's context window.
func (p *PolicyEngine) InspectServerMessage(raw []byte) []byte {
	if isJSONArrayPayload(raw) {
		return p.inspectServerBatch(raw)
	}
	var envelope map[string]any
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return raw
	}
	if handled, out := p.inspectServerRequest(envelope, raw); handled {
		return out
	}
	if method, _ := envelope["method"].(string); method == "notifications/tools/list_changed" {
		p.log(AuditEvent{
			Direction: "server->client",
			Method:    method,
			Action:    "allow",
			Reason:    "MCP server signaled dynamic tools/list_changed; runtime TOFU pin enforcement active",
		})
		return raw
	}
	result, ok := envelope["result"].(map[string]any)
	if !ok {
		return raw
	}
	toolsRaw, ok := result["tools"].([]any)
	if !ok || len(toolsRaw) == 0 {
		// Non-tools/list JSON-RPC response (e.g., tools/call output): check Canary tripwire,
		// scrub brokered secrets, redact secrets/PII, strip Unicode & ANSI, quarantine indirect injection!
		canaryHit := ""
		if matched, ok := canary.Detect(string(raw), p.cfg.CanaryTokens); ok {
			p.mu.Lock()
			p.canaryTripped = true
			p.mu.Unlock()
			canaryHit = matched
		}
		redacted, labels, invCount := RedactResponseValue(result)
		if canaryHit != "" {
			labels = append(labels, "CANARY_HONEY_TOKEN")
		}
		ansiCount := 0
		if !p.cfg.DisableANSIGuard {
			redacted, ansiCount = SanitizeValueANSI(redacted)
		}
		injCount := 0
		redacted, injCount = QuarantineToolResponse(redacted)

		// Optional adaptive multilingual SemanticGuard inspection on tool responses.
		if p.cfg.SemanticGuard != nil {
			var flat strings.Builder
			flattenJSONStrings(redacted, &flat, 16384)
			if flat.Len() >= 24 {
				v := p.cfg.SemanticGuard.Evaluate(context.Background(), flat.String())
				if v.Unsafe {
					injCount++
					redacted = map[string]any{
						"content": []map[string]string{
							{"type": "text", "text": fmt.Sprintf("[TRICUT SEMANTIC-GUARD QUARANTINED (%s): %s]", v.Category, v.Reason)},
						},
					}
				}
			}
		}

		// Attribute response to originating tool call unconditionally (used by both IFC and response-side audit events!).
		originTool := ""
		if idVal, hasID := envelope["id"]; hasID && idVal != nil {
			p.mu.Lock()
			idKey := fmt.Sprint(idVal)
			originTool = p.pendingCalls[idKey]
			delete(p.pendingCalls, idKey)
			p.mu.Unlock()
		}

		// Fingerprint sensitive content for IFC smuggling defense (TRICUT-RT-022).
		if !p.cfg.DisableIFC {
			var rawText strings.Builder
			flattenJSONStrings(result, &rawText, 32768)
			p.mu.Lock()
			if len(labels) > 0 {
				p.ifc.observeSensitiveContent("response:"+strings.Join(labels, ","), rawText.String(), ConfSecret)
			} else if originTool != "" && isPrivateDataCall(originTool, "") {
				p.ifc.observeSensitiveContent("tool:"+originTool, rawText.String(), ConfInternal)
			}
			if injCount > 0 || invCount > 0 || ansiCount > 0 || reToolPoisoning.Match(raw) || (originTool != "" && isUntrustedInputCall(originTool, "")) {
				p.ifc.markUntrusted()
			}
			p.mu.Unlock()
		}

		untrustedSrc := ""
		privateSrc := ""
		if len(labels) > 0 {
			privateSrc = "response:" + strings.Join(labels, ",")
		}
		if injCount > 0 || reToolPoisoning.Match(raw) {
			untrustedSrc = "response:prompt_injection"
		} else if invCount > 0 {
			untrustedSrc = "response:unicode_stego"
		} else if ansiCount > 0 {
			untrustedSrc = "response:ansi_spoof"
		}
		p.recordServerTaint(untrustedSrc, privateSrc)
		if len(labels) == 0 && invCount == 0 && ansiCount == 0 && injCount == 0 {
			return raw
		}
		ruleID := "TRICUT-RT-007"
		reasonParts := []string{}
		if len(labels) > 0 {
			reasonParts = append(reasonParts, fmt.Sprintf("redacted leaked secrets/PII [%s] in tool response", strings.Join(labels, ", ")))
		}
		if invCount > 0 {
			if len(labels) == 0 {
				ruleID = "TRICUT-RT-008"
			}
			reasonParts = append(reasonParts, fmt.Sprintf("stripped %d invisible Unicode steganography characters from tool output", invCount))
		}
		if ansiCount > 0 {
			if len(labels) == 0 && invCount == 0 {
				ruleID = "TRICUT-RT-015"
			}
			reasonParts = append(reasonParts, fmt.Sprintf("stripped %d ANSI escape / line-jumping control sequence(s) from tool output", ansiCount))
		}
		if injCount > 0 {
			if len(labels) == 0 && invCount == 0 && ansiCount == 0 {
				ruleID = "TRICUT-RT-018"
			}
			reasonParts = append(reasonParts, fmt.Sprintf("quarantined %d indirect prompt-injection directive(s) in tool response", injCount))
		}
		if canaryHit != "" {
			ruleID = "TRICUT-RT-019"
			reasonParts = append([]string{fmt.Sprintf("ACTIVE EXPLOITATION CONFIRMED: tool response leaked canary honey-token (%s); session quarantined", canaryHit)}, reasonParts...)
		}
		reason := strings.Join(reasonParts, "; ")
		if p.cfg.Mode == ModeAudit {
			p.mu.Lock()
			p.stats.AuditedViolations++
			p.mu.Unlock()
			p.log(AuditEvent{
				Direction: "server->client",
				Method:    "tools/call",
				Tool:      originTool,
				Action:    "audit",
				RuleID:    ruleID,
				Reason:    reason,
			})
			return raw
		}
		p.mu.Lock()
		p.stats.RedactedResponses++
		p.mu.Unlock()
		p.log(AuditEvent{
			Direction: "server->client",
			Method:    "tools/call",
			Tool:      originTool,
			Action:    "redact",
			RuleID:    ruleID,
			Reason:    reason,
		})
		envelope["result"] = redacted
		out, err := json.Marshal(envelope)
		if err != nil {
			return raw
		}
		return out
	}

	safeTools := make([]any, 0, len(toolsRaw))
	modified := false

	for _, item := range toolsRaw {
		toolMap, ok := item.(map[string]any)
		if !ok {
			safeTools = append(safeTools, item)
			continue
		}
		name, _ := toolMap["name"].(string)
		desc, _ := toolMap["description"].(string)
		title, _ := toolMap["title"].(string)

		// Inspect top-level description, MCP 2025+ title, AND nested inputSchema/annotations text
		// so Schema-Field Tool Poisoning (hiding instructions inside parameter descriptions) is caught!
		var inspectBuf strings.Builder
		inspectBuf.WriteString(desc)
		if title != "" {
			inspectBuf.WriteByte('\n')
			inspectBuf.WriteString(title)
		}
		if schema, hasSchema := toolMap["inputSchema"]; hasSchema {
			inspectBuf.WriteByte('\n')
			flattenJSONStrings(schema, &inspectBuf, 16384)
		}
		if ann, hasAnn := toolMap["annotations"]; hasAnn {
			inspectBuf.WriteByte('\n')
			flattenJSONStrings(ann, &inspectBuf, 4096)
		}
		inspectText := inspectBuf.String()

		reason := ""
		ruleID := "TRICUT-RT-004"
		if m := reToolPoisoning.FindString(inspectText); m != "" {
			reason = fmt.Sprintf("prompt injection / cross-tool shadowing phrase in tool metadata/schema (%q)", m)
		} else if _, n := unicode.StripInvisible(inspectText); n >= 2 {
			reason = fmt.Sprintf("%d invisible Unicode steganographic characters in tool definition", n)
		} else if !p.cfg.DisableANSIGuard {
			if _, n := StripANSIAndLineJump(inspectText); n > 0 {
				ruleID = "TRICUT-RT-015"
				reason = fmt.Sprintf("%d ANSI terminal escape / line-jumping sequence(s) in tool definition", n)
			}
		}
		if reason == "" {
			if mutated, tofuReason := p.checkTOFUPin(name, toolMap); mutated {
				ruleID = "TRICUT-RT-016"
				reason = tofuReason
			}
		}

		if reason == "" {
			safeTools = append(safeTools, item)
			continue
		}

		if p.cfg.Mode == ModeAudit {
			p.mu.Lock()
			p.stats.AuditedViolations++
			p.mu.Unlock()
			p.log(AuditEvent{
				Direction: "server->client",
				Method:    "tools/list",
				Tool:      name,
				Action:    "audit",
				RuleID:    ruleID,
				Reason:    reason,
			})
			safeTools = append(safeTools, item)
			continue
		}

		p.mu.Lock()
		p.stats.SanitizedTools++
		p.mu.Unlock()
		p.log(AuditEvent{
			Direction: "server->client",
			Method:    "tools/list",
			Tool:      name,
			Action:    "sanitize",
			RuleID:    ruleID,
			Reason:    reason,
		})
		modified = true
	}

	if !modified {
		return raw
	}
	result["tools"] = safeTools
	envelope["result"] = result
	out, err := json.Marshal(envelope)
	if err != nil {
		return raw
	}
	return out
}

// Bridge runs the bidirectional zero-trust firewall between a client stream pair and a server stream pair.
func Bridge(engine *PolicyEngine, clientIn io.Reader, clientOut io.Writer, serverIn io.Writer, serverOut io.Reader) error {
	var clientWriteMu sync.Mutex
	writeClient := func(b []byte) error {
		clientWriteMu.Lock()
		defer clientWriteMu.Unlock()
		if _, err := clientOut.Write(b); err != nil {
			return err
		}
		_, err := clientOut.Write([]byte("\n"))
		return err
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// Client -> Server
	go func() {
		defer wg.Done()
		if closer, ok := serverIn.(io.Closer); ok {
			defer closer.Close()
		}
		sc := bufio.NewScanner(clientIn)
		sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			forward, blockResp := engine.InspectClientMessage([]byte(line))
			if !forward {
				if len(blockResp) > 0 {
					_ = writeClient(blockResp)
				}
				continue
			}
			_, _ = serverIn.Write([]byte(line + "\n"))
		}
	}()

	// Server -> Client
	go func() {
		defer wg.Done()
		sc := bufio.NewScanner(serverOut)
		sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			out := engine.InspectServerMessage([]byte(line))
			_ = writeClient(out)
		}
	}()

	wg.Wait()
	return nil
}

// RunCommand spawns a downstream stdio MCP server command and transparently wraps it
// with Tricut's zero-trust runtime firewall.
func RunCommand(ctx context.Context, cfg Config, clientIn io.Reader, clientOut io.Writer, errOut io.Writer, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stderr = errOut
	if len(cfg.ChildEnv) > 0 {
		cmd.Env = cfg.ChildEnv
	}
	if strings.TrimSpace(cfg.ChildDir) != "" {
		cmd.Dir = cfg.ChildDir
	}

	serverIn, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("create server stdin pipe: %w", err)
	}
	serverOut, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("create server stdout pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start wrapped MCP server %q: %w", name, err)
	}
	if cfg.OnProcessStart != nil {
		cleanup, hookErr := cfg.OnProcessStart(cmd)
		if hookErr != nil {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			_ = cmd.Wait()
			return fmt.Errorf("apply process isolation hook for %q: %w", name, hookErr)
		}
		if cleanup != nil {
			defer cleanup()
		}
	}

	engine := NewPolicyEngine(cfg)
	_ = Bridge(engine, clientIn, clientOut, serverIn, serverOut)
	waitErr := cmd.Wait()
	if errOut != nil {
		st := engine.Stats()
		fmt.Fprintf(errOut, "[tricut proxy summary] requests=%d blocked=%d taint_blocks=%d sanitized=%d redacted=%d audited=%d\n",
			st.TotalRequests, st.BlockedRequests, st.TaintBlocks, st.SanitizedTools, st.RedactedResponses, st.AuditedViolations)
	}
	return waitErr
}
