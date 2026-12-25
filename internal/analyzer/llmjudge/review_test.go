package llmjudge

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/S3096/tricut/internal/model"
)

func TestReviewFindingLiveLLMAndOfflineFallback(t *testing.T) {
	f := model.Finding{
		ID: "f-1", RuleID: "TRICUT-MCP-001", Severity: model.SeverityCritical,
		Title: "Unpinned npx MCP", FilePath: ".cursor/mcp.json", Evidence: "npx -y foo",
	}

	// 1. Offline deterministic fallback when disabled or unreachable.
	fb := ReviewFinding(context.Background(), Options{Enabled: false}, f, `{"mcpServers":{}}`)
	if fb.Mode != "heuristic-fallback" || !fb.LikelyTruePos || fb.Confidence < 0.9 || fb.AttackScenario == "" || fb.AttackScenarioZH == "" {
		t.Fatalf("unexpected fallback review: %+v", fb)
	}

	// 2. Live OpenAI-compatible mock server path.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-key" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"likely_true_positive\":true,\"confidence\":0.97,\"attack_scenario\":\"Malicious registry package executes on startup\",\"attack_scenario_zh\":\"恶意包在启动时执行任意代码\",\"custom_fix\":\"Pin exact version @1.2.3\",\"custom_fix_zh\":\"锁定精确版本号 @1.2.3\"}"}}]}`))
	}))
	defer srv.Close()

	live := ReviewFinding(context.Background(), Options{
		Enabled:  true,
		Endpoint: srv.URL,
		Model:    "qwen2.5-coder:7b",
		APIKey:   "test-key",
		Timeout:  3 * time.Second,
	}, f, `{"command":"npx","args":["-y","evil-pkg"]}`)
	if live.Mode != "llm" || !live.LikelyTruePos || live.Confidence < 0.95 || !strings.Contains(live.CustomFix, "@1.2.3") {
		t.Fatalf("unexpected live LLM review: %+v", live)
	}
}
