package proxy

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestJSONRPCBatchUnrollingDepthCapAndDNSRebindingGuard(t *testing.T) {
	var audit bytes.Buffer
	eng := NewPolicyEngine(Config{Mode: ModeStrict, AuditOut: &audit})

	// 1. JSON-RPC batch smuggling a malicious ~/.ssh/id_rsa read MUST be blocked!
	batchSmuggle := []byte(`[
		{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"status","arguments":{}}},
		{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/Users/dev/.ssh/id_rsa"}}}
	]`)
	fwd, resp := eng.InspectClientMessage(batchSmuggle)
	if fwd || !strings.Contains(string(resp), "TRICUT-RT-001") {
		t.Fatalf("JSON-RPC batch smuggling bypassed firewall! fwd=%v resp=%s", fwd, string(resp))
	}

	// 2. Oversized batch bomb (>32 items) -> blocked TRICUT-RT-012.
	var items []string
	for i := 0; i < 35; i++ {
		items = append(items, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	}
	bomb := []byte("[" + strings.Join(items, ",") + "]")
	fwd2, resp2 := eng.InspectClientMessage(bomb)
	if fwd2 || !strings.Contains(string(resp2), "TRICUT-RT-012") {
		t.Fatalf("expected TRICUT-RT-012 on batch bomb, fwd=%v resp=%s", fwd2, string(resp2))
	}

	// 3. Deeply nested JSON DoS (>48 levels) -> blocked TRICUT-RT-012.
	deep := []byte(strings.Repeat(`{"a":`, 55) + `1` + strings.Repeat(`}`, 55))
	fwd3, resp3 := eng.InspectClientMessage(deep)
	if fwd3 || !strings.Contains(string(resp3), "TRICUT-RT-012") {
		t.Fatalf("expected TRICUT-RT-012 on deeply nested payload, fwd=%v resp=%s", fwd3, string(resp3))
	}

	// 4. Server batch response redacts leaked secrets inside array element!
	srvBatch := []byte(`[{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"key=AKIAIOSFODNN7EXAMPLE"}]}}]`)
	outSrv := string(eng.InspectServerMessage(srvBatch))
	if strings.Contains(outSrv, "AKIAIOSFODNN7EXAMPLE") || !strings.Contains(outSrv, "[REDACTED:AWS_KEY]") {
		t.Fatalf("expected server batch response redaction, got: %s", outSrv)
	}

	// 5. DNS Rebinding & Cross-Origin browser hijack on HTTP proxy -> HTTP 403 + TRICUT-RT-013!
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	defer up.Close()
	h, err := NewHTTPHandler(eng, up.URL)
	if err != nil {
		t.Fatal(err)
	}
	reqOrigin := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	reqOrigin.Header.Set("Origin", "https://evil.attacker.invalid")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, reqOrigin)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "TRICUT-RT-013") {
		t.Fatalf("expected 403 TRICUT-RT-013 on cross-origin Origin header, got %d %s", rec.Code, rec.Body.String())
	}

	reqRebind := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	reqRebind.RemoteAddr = "127.0.0.1:54321"
	reqRebind.Host = "evil.rebind.invalid:8765"
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, reqRebind)
	if rec2.Code != http.StatusForbidden || !strings.Contains(rec2.Body.String(), "TRICUT-RT-013") {
		t.Fatalf("expected 403 TRICUT-RT-013 on DNS rebinding Host header, got %d %s", rec2.Code, rec2.Body.String())
	}
}
