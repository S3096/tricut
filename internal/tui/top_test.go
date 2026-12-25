package tui

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/S3096/tricut/internal/i18n"
)

func TestTopRenderDemoFetchAndHITL(t *testing.T) {
	// 1. Bilingual demo frame rendering (EN + ZH, ANSI & plain).
	st := DemoState()
	enOut := RenderFrame(st, i18n.LangEN, false)
	if !strings.Contains(enOut, "TRICUT TOP") || !strings.Contains(enOut, "apr-demo-001") || !strings.Contains(enOut, "TRICUT-RT-011") {
		t.Fatalf("unexpected EN top frame:\n%s", enOut)
	}
	zhOut := RenderFrame(st, i18n.LangZH, true)
	if !strings.Contains(zhOut, "实时终端监控大屏") || !strings.Contains(zhOut, "待人工审批拦截队列") {
		t.Fatalf("unexpected ZH top frame:\n%s", zhOut)
	}

	// 2. FetchState + SendHITLDecision against mock Command Center server.
	approved := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/proxy/events":
			_, _ = w.Write([]byte(`{"stats":{"total_requests":42,"blocked_requests":5,"redacted_outputs":2,"taint_blocks":1},"taint":{"untrusted_seen":true,"private_seen":true},"pending":[{"id":"apr-1","tool":"bash","rule_id":"TRICUT-RT-002","reason":"blocked"}],"events":[{"timestamp":"2026-12-24T12:00:00Z","direction":"client->server","rule_id":"TRICUT-RT-002","action":"block","tool":"bash","reason":"shell pipe"}]}`))
		case "/api/proxy/approve":
			if r.Header.Get("X-Tricut-Token") != "tok" {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			approved = true
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	liveSt, err := FetchState(context.Background(), srv.URL)
	if err != nil || liveSt.TotalRequests != 42 || len(liveSt.Pending) != 1 {
		t.Fatalf("FetchState failed: err=%v st=%+v", err, liveSt)
	}
	if err := SendHITLDecision(context.Background(), srv.URL, "tok", "apr-1", true); err != nil || !approved {
		t.Fatalf("SendHITLDecision failed: err=%v approved=%v", err, approved)
	}

	var buf bytes.Buffer
	if err := RunLoop(context.Background(), &buf, srv.URL, false, true, false, time.Second, i18n.LangEN); err != nil {
		t.Fatalf("RunLoop --once failed: %v", err)
	}
	if !strings.Contains(buf.String(), "TRICUT-RT-002") {
		t.Fatalf("expected live event in RunLoop output:\n%s", buf.String())
	}
}
