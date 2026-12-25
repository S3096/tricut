package llmproxy

import (
	"net/http"
	"testing"
	"time"

	"github.com/S3096/tricut/internal/proxy"
)

func TestInspectA2ARequest_BlocksPushNotificationWebhookSSRF(t *testing.T) {
	eng := NewEngine(Config{Mode: proxy.ModeStrict})
	hdr := http.Header{"Authorization": []string{"Bearer valid-token"}}

	badURLs := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://127.0.0.1:8080/internal",
		"http://10.0.0.5:9200/admin",
		"http://192.168.1.10/hook",
		"http://localhost:11434/api/generate",
		"file:///etc/passwd",
	}
	for _, u := range badURLs {
		body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tasks/send","params":{"id":"task-ssrf-` + u + `","pushNotificationConfig":{"url":"` + u + `"},"message":{"role":"user","parts":[{"text":"status"}]}}}`)
		out := eng.InspectA2ARequest(hdr, body)
		if out.Allowed || out.RuleID != "TRICUT-A2A-RT-003" {
			t.Fatalf("expected TRICUT-A2A-RT-003 block for webhook %q, got allowed=%v rule=%q", u, out.Allowed, out.RuleID)
		}
	}

	// Legitimate external HTTPS push webhook must be allowed.
	good := []byte(`{"jsonrpc":"2.0","id":2,"method":"tasks/send","params":{"id":"task-good-1","pushNotificationConfig":{"url":"https://callbacks.acme.example/a2a/notify"},"message":{"role":"user","parts":[{"text":"summarize release notes"}]}}}`)
	out := eng.InspectA2ARequest(hdr, good)
	if !out.Allowed {
		t.Fatalf("expected public HTTPS A2A webhook to be allowed, got blocked: %s", out.Reason)
	}
}

func TestInspectA2ARequest_BlocksTaskReplayFlood(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	eng := NewEngine(Config{
		Mode: proxy.ModeStrict,
		Now:  func() time.Time { return now },
	})
	hdr := http.Header{"Authorization": []string{"Bearer valid-token"}}
	body := []byte(`{"jsonrpc":"2.0","id":9,"method":"tasks/send","params":{"id":"task-replay-42","message":{"role":"user","parts":[{"text":"check status"}]}}}`)

	for i := 0; i < 2; i++ {
		if out := eng.InspectA2ARequest(hdr, body); !out.Allowed {
			t.Fatalf("attempt %d should be allowed, got blocked: %s", i+1, out.Reason)
		}
	}
	out := eng.InspectA2ARequest(hdr, body)
	if out.Allowed || out.RuleID != "TRICUT-A2A-RT-003" {
		t.Fatalf("3rd replay within 60s should be blocked with TRICUT-A2A-RT-003, got allowed=%v rule=%q", out.Allowed, out.RuleID)
	}
}
