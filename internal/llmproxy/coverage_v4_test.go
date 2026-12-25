package llmproxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/S3096/tricut/internal/proxy"
)

func TestA2A_ObfuscatedIPv4AndServeHTTPLifecycle(t *testing.T) {
	eng := NewEngine(Config{Mode: proxy.ModeStrict})
	hdr := http.Header{"Authorization": []string{"Bearer ok"}}

	obfuscated := []string{
		"http://2852039166/latest/meta-data/",    // decimal 169.254.169.254
		"http://0x7f000001/admin",                // hex 127.0.0.1
		"http://127.1/secret",                    // 2-part shorthand
		"http://127.0.1/secret",                  // 3-part shorthand
		"http://0177.0.0.1/secret",               // octal loopback
		"http://[::ffff:100.100.100.200]/latest", // IPv4-mapped Alibaba CGNAT metadata
		"http://svc.cluster.local/internal",      // .local
		"http://meta.internal/v1",                // .internal
	}
	for i, u := range obfuscated {
		body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tasks/send","params":{"id":"obf-` + string(rune('a'+i)) + `","pushNotificationConfig":{"url":"` + u + `"},"message":{"role":"user","parts":[{"text":"ok"}]}}}`)
		out := eng.InspectA2ARequest(hdr, body)
		if out.Allowed || out.RuleID != "TRICUT-A2A-RT-003" {
			t.Fatalf("expected TRICUT-A2A-RT-003 block for obfuscated SSRF %q, got allowed=%v rule=%q", u, out.Allowed, out.RuleID)
		}
	}

	// Test ServeHTTP startup & clean context cancellation on ephemeral loopback port.
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer up.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	if err := ServeHTTP(ctx, Config{Mode: proxy.ModeStrict}, "127.0.0.1:0", up.URL); err != nil {
		t.Fatalf("ServeHTTP returned error: %v", err)
	}
	if joinPath("/v1/", "/chat") != "/v1/chat" || joinPath("/v1", "chat") != "/v1/chat" {
		t.Fatalf("unexpected joinPath behavior")
	}

	// Cover extractUntrustedMessagesText (skips system role, extracts user/tool content).
	txt := extractUntrustedMessagesText(map[string]any{
		"messages": []any{
			map[string]any{"role": "system", "content": "secret policy"},
			map[string]any{"role": "user", "content": "summarize"},
			map[string]any{"role": "tool", "content": "result body"},
			"non-map-ignored",
		},
	})
	if txt != "summarize\nresult body" {
		t.Fatalf("unexpected extracted untrusted text: %q", txt)
	}
}
