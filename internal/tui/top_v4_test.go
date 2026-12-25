package tui

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/S3096/tricut/internal/i18n"
)

func TestSparklineAndHubModeRender(t *testing.T) {
	sp := Sparkline([]int{0, 2, 5, 10, 4, 8})
	if len([]rune(sp)) != 6 || !strings.Contains(sp, "█") || !strings.Contains(sp, "▁") {
		t.Fatalf("unexpected sparkline: %q", sp)
	}
	if Sparkline(nil) == "" {
		t.Fatalf("empty sparkline fallback must be non-empty")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/hub/overview" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"average_score":  82,
				"runtime_blocks": 7,
				"nodes": []FleetNodeRow{
					{Node: "ci-prod-01", Score: 96, Grade: "A", ScoreDelta: +4, Findings: 0, TrifectaChains: 0},
					{Node: "dev-box-02", Score: 68, Grade: "C", ScoreDelta: -10, Findings: 4, TrifectaChains: 1},
				},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	var buf bytes.Buffer
	err := RunLoopWithOptions(context.Background(), &buf, RunOptions{
		Endpoint: srv.URL,
		HubMode:  true,
		Once:     true,
		Color:    false,
		Interval: time.Second,
		Lang:     i18n.LangEN,
	})
	if err != nil {
		t.Fatalf("RunLoopWithOptions hub error: %v", err)
	}
	out := buf.String()
	for _, want := range []string{"FLEET HUB GOVERNANCE NODES", "ci-prod-01", "↑+4", "↓-10", "Traffic Velocity:"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in hub TUI frame, got:\n%s", want, out)
		}
	}
}
