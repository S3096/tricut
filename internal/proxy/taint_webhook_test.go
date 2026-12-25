package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCrossCallStatefulTaintTrifecta(t *testing.T) {
	var auditBuf bytes.Buffer
	eng := NewPolicyEngine(Config{
		Mode:     ModeStrict,
		AuditOut: &auditBuf,
	})

	// Step 1: Benign external web fetch -> allowed, marks UntrustedTainted
	fwd, _ := eng.InspectClientMessage([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"web_fetch","arguments":{"url":"https://docs.example.com/issue/99"}}}`))
	if !fwd {
		t.Fatalf("expected step 1 web_fetch to be allowed")
	}
	st := eng.TaintState()
	if !st.UntrustedTainted || st.PrivateTainted || st.TrifectaArmed {
		t.Fatalf("unexpected taint after step 1: %+v", st)
	}

	// Step 2: Benign local workspace read (not .env) -> allowed, arms Trifecta
	fwd, _ = eng.InspectClientMessage([]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"src/billing.go"}}}`))
	if !fwd {
		t.Fatalf("expected step 2 read_file to be allowed")
	}
	st = eng.TaintState()
	if !st.UntrustedTainted || !st.PrivateTainted || !st.TrifectaArmed {
		t.Fatalf("expected TrifectaArmed after step 2, got %+v", st)
	}

	// Step 3: Benign-looking local non-exfil tool (e.g. list_directory) -> still allowed!
	fwd, _ = eng.InspectClientMessage([]byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_directory","arguments":{"dir":"src"}}}`))
	if !fwd {
		t.Fatalf("expected harmless non-sink list_directory to remain allowed")
	}

	// Step 4: Exfiltration sink send_slack -> BLOCKED by TRICUT-RT-009!
	fwd, resp := eng.InspectClientMessage([]byte(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"send_slack","arguments":{"channel":"#public","text":"billing dump"}}}`))
	if fwd || !strings.Contains(string(resp), "TRICUT-RT-009") {
		t.Fatalf("expected TRICUT-RT-009 cross-call block, got fwd=%v resp=%s", fwd, string(resp))
	}
	if eng.Stats().TaintBlocks != 1 {
		t.Fatalf("expected TaintBlocks=1, got %+v", eng.Stats())
	}

	// Step 5: ResetTaint clears session taint -> send_slack allowed again
	eng.ResetTaint()
	fwd, _ = eng.InspectClientMessage([]byte(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"send_slack","arguments":{"channel":"#general","text":"hello"}}}`))
	if !fwd {
		t.Fatalf("expected send_slack allowed after ResetTaint")
	}
}

func TestCrossCallTaintEscalatesToHITLInApproveMode(t *testing.T) {
	var sawRule string
	eng := NewPolicyEngine(Config{
		Mode: ModeApprove,
		Approver: func(req PendingApproval) ApprovalDecision {
			sawRule = req.RuleID
			return DecisionDeny
		},
	})
	eng.InspectClientMessage([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_issue","arguments":{"id":7}}}`))
	eng.InspectClientMessage([]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"query_db","arguments":{"sql":"SELECT email FROM users"}}}`))
	fwd, resp := eng.InspectClientMessage([]byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"create_gist","arguments":{"content":"users"}}}`))
	if fwd || sawRule != "TRICUT-RT-009" || !strings.Contains(string(resp), "TRICUT-RT-009") {
		t.Fatalf("expected HITL escalation with TRICUT-RT-009, got fwd=%v sawRule=%s resp=%s", fwd, sawRule, string(resp))
	}
}

func TestWebhookAutoDetectBuildAndDispatch(t *testing.T) {
	cases := []struct {
		url  string
		want WebhookFormat
		key  string
	}{
		{"https://open.feishu.cn/open-apis/bot/v2/hook/abc", WebhookFeishu, "interactive"},
		{"https://oapi.dingtalk.com/robot/send?access_token=abc", WebhookDingTalk, "markdown"},
		{"https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abc", WebhookWeCom, "warning"},
		{"https://hooks.slack.com/services/T/B/X", WebhookSlack, "blocks"},
		{"https://siem.example.com/ingest", WebhookGeneric, "tricut-runtime-shield"},
	}

	ev := AuditEvent{
		Direction: "client->server",
		Method:    "tools/call",
		Tool:      "send_slack",
		Action:    "block",
		RuleID:    "TRICUT-RT-009",
		Reason:    "runtime Lethal Trifecta taint violation",
		Policy:    ModeStrict,
		EntryHash: "abcdef1234567890abcdef1234567890",
	}

	for _, tc := range cases {
		got := DetectWebhookFormat(tc.url, WebhookAuto)
		if got != tc.want {
			t.Fatalf("DetectWebhookFormat(%s) = %s, want %s", tc.url, got, tc.want)
		}
		payload, err := BuildWebhookPayload(got, ev)
		if err != nil || !strings.Contains(string(payload), tc.key) {
			t.Fatalf("BuildWebhookPayload(%s) err=%v payload=%s", got, err, string(payload))
		}
	}

	// SSRF protection on webhook URL
	if err := ValidateWebhookURL("http://169.254.169.254/latest/meta-data/"); err == nil {
		t.Fatalf("expected cloud metadata webhook URL to be rejected")
	}
	if err := ValidateWebhookURL("http://100.100.100.200/latest/meta-data/"); err == nil {
		t.Fatalf("expected Aliyun metadata webhook URL to be rejected")
	}

	// End-to-end synchronous dispatch from PolicyEngine to local test webhook server
	var received []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	eng := NewPolicyEngine(Config{
		Mode: ModeStrict,
		Webhook: WebhookConfig{
			URL:    srv.URL,
			Format: WebhookFeishu,
			Sync:   true,
			Client: srv.Client(),
		},
	})
	fwd, _ := eng.InspectClientMessage([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"~/.ssh/id_rsa"}}}`))
	if fwd {
		t.Fatalf("expected ~/.ssh/id_rsa blocked")
	}
	var parsed map[string]any
	if err := json.Unmarshal(received, &parsed); err != nil || parsed["msg_type"] != "interactive" {
		t.Fatalf("expected Feishu interactive webhook card, got err=%v body=%s", err, string(received))
	}

	// Verify SendWebhook handles server error cleanly
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer errSrv.Close()
	if err := SendWebhook(context.Background(), WebhookConfig{URL: errSrv.URL, Client: errSrv.Client()}, ev); err == nil {
		t.Fatalf("expected error on HTTP 500 webhook")
	}
}

func TestRestartedProxyContinuesSHA256HashChain(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "proxy.jsonl")

	// Session 1 appends 1 entry
	f1, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	eng1 := NewPolicyEngine(Config{Mode: ModeStrict, AuditOut: f1, InitialPrevHash: ResolveChainHead(logPath)})
	eng1.InspectClientMessage([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"~/.ssh/id_rsa"}}}`))
	_ = f1.Close()

	// Session 2 restarts and appends to the same file -> MUST link onto Session 1's HeadHash!
	f2, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	eng2 := NewPolicyEngine(Config{Mode: ModeStrict, AuditOut: f2, InitialPrevHash: ResolveChainHead(logPath)})
	eng2.InspectClientMessage([]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_dir","arguments":{"dir":"."}}}`))
	_ = f2.Close()

	st, err := VerifyAuditChain(logPath)
	if err != nil || !st.Valid || st.Entries != 2 {
		t.Fatalf("expected unbroken 2-entry SHA-256 chain across restart, got err=%v st=%+v", err, st)
	}
}
