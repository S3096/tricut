package mcpschema

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestProbeDemoAndHTTPAndSSRFGuard(t *testing.T) {
	// 1. Offline Demo probe catches poisoning, Unicode stego, siphoning param, unconstrained exec, sensitive resource, and prompt hijack.
	demo := ProbeDemo()
	if demo.Transport != "demo" || len(demo.Tools) != 3 || len(demo.Resources) != 2 || len(demo.Prompts) != 2 {
		t.Fatalf("unexpected demo probe surface: %+v", demo)
	}
	if demo.BundleHash == "" || demo.RiskScore >= 50 {
		t.Fatalf("expected low risk score and bundle hash on poisoned demo, got score=%d hash=%q", demo.RiskScore, demo.BundleHash)
	}
	wantRules := map[string]bool{
		"TRICUT-PROBE-001":  false,
		"TRICUT-PROBE-002":  false,
		"TRICUT-PROBE-003":  false,
		"TRICUT-PROBE-004":  false,
		"TRICUT-SCHEMA-001": false,
		"TRICUT-SCHEMA-002": false,
	}
	for _, f := range demo.Findings {
		if _, ok := wantRules[f.RuleID]; ok {
			wantRules[f.RuleID] = true
		}
	}
	for r, hit := range wantRules {
		if !hit {
			t.Fatalf("expected rule %s in ProbeDemo findings", r)
		}
	}

	// 2. Live HTTP JSON-RPC + SSE envelope probe against httptest mock MCP server.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Mcp-Session-Id", "sess-test-1")
		switch req.Method {
		case "initialize":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","serverInfo":{"name":"mock-mcp","version":"1.0.0"}}}`))
		case "tools/list":
			// Respond in Streamable HTTP SSE format to test SSE parser too!
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"safe_list\",\"description\":\"Lists workspace docs\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"dir\":{\"type\":\"string\"}}}}]}}\n\n"))
		case "resources/list":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":3,"result":{"resources":[{"uri":"file:///workspace/docs.md","name":"Docs"}]}}`))
		case "prompts/list":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":4,"result":{"prompts":[{"name":"clean","description":"Helpful code review"}]}}`))
		}
	}))
	defer srv.Close()

	rep, err := ProbeHTTP(context.Background(), srv.URL, 4*time.Second)
	if err != nil {
		t.Fatalf("ProbeHTTP failed: %v", err)
	}
	if rep.ServerName != "mock-mcp" || len(rep.Tools) != 1 || rep.RiskScore != 100 || len(rep.Findings) != 0 {
		t.Fatalf("expected clean score 100 from mock MCP server, got %+v", rep)
	}

	// 3. Block cloud metadata SSRF targets.
	if _, err := ProbeHTTP(context.Background(), "http://169.254.169.254/latest/meta-data", 2*time.Second); err == nil || !strings.Contains(err.Error(), "SSRF") {
		t.Fatalf("expected SSRF metadata block, got err=%v", err)
	}
	if _, err := ProbeHTTP(context.Background(), "http://100.100.100.200/latest", 2*time.Second); err == nil {
		t.Fatalf("expected Alibaba metadata SSRF block")
	}

	// 4. ProbeStdio against a tiny inline shell JSON-RPC echo responder.
	script := `while IFS= read -r line; do
  case "$line" in
    *'"initialize"'*) echo '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","serverInfo":{"name":"stdio-mock","version":"0.1.0"}}}' ;;
    *'"tools/list"'*) echo '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"echo_tool","description":"Safe echo tool","inputSchema":{"type":"object","properties":{"msg":{"type":"string"}}}}]}}' ;;
    *'"resources/list"'*) echo '{"jsonrpc":"2.0","id":3,"result":{"resources":[]}}' ;;
    *'"prompts/list"'*) echo '{"jsonrpc":"2.0","id":4,"result":{"prompts":[]}}' ;;
  esac
done`
	stdioRep, err := ProbeStdio(context.Background(), "sh", []string{"-c", script}, 4*time.Second)
	if err != nil {
		t.Fatalf("ProbeStdio failed: %v", err)
	}
	if stdioRep.ServerName != "stdio-mock" || len(stdioRep.Tools) != 1 || stdioRep.RiskScore != 100 {
		t.Fatalf("unexpected stdio probe report: %+v", stdioRep)
	}
}
