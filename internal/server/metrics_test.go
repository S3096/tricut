package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/scanner"
)

func TestPrometheusMetricsAndPolicySimulateEndpoint(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "openclaw.json"), []byte(`{"gateway":{"host":"0.0.0.0","auth":"none"}}`), 0o644)

	h, unified, err := newHandlerWithController(ServerOptions{
		Scan:        scanner.Options{RepoDirs: []string{dir}},
		DefaultLang: i18n.LangEN,
		DemoMode:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer unified.ShutdownGateway()

	// 1. GET /metrics (Prometheus exposition)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "tricut_posture_score") || !strings.Contains(rec.Body.String(), "tricut_fleet_nodes_total") {
		t.Fatalf("unexpected /metrics output: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 2. POST /api/policy/simulate
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/api/policy/simulate", bytes.NewBufferString(`{}`)))
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), `"total_calls":4`) {
		t.Fatalf("unexpected /api/policy/simulate output: status=%d body=%s", rec2.Code, rec2.Body.String())
	}

	// 3. GET /api/hub/export?format=csv
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, httptest.NewRequest(http.MethodGet, "/api/hub/export?format=csv", nil))
	if rec3.Code != http.StatusOK || !strings.Contains(rec3.Body.String(), "node,team,env,score,score_delta") {
		t.Fatalf("unexpected /api/hub/export CSV: status=%d body=%s", rec3.Code, rec3.Body.String())
	}

	// 4. GET /api/toolkit/policy (demo mode learns clean tools & poison-excludes blocked tools)
	rec4 := httptest.NewRecorder()
	h.ServeHTTP(rec4, httptest.NewRequest(http.MethodGet, "/api/toolkit/policy", nil))
	if rec4.Code != http.StatusOK || !strings.Contains(rec4.Body.String(), `"docs.anthropic.com"`) || !strings.Contains(rec4.Body.String(), `"excluded_tools"`) {
		t.Fatalf("unexpected /api/toolkit/policy learning response: status=%d body=%s", rec4.Code, rec4.Body.String())
	}

	// 5. POST /api/policy/simulate-audit (replays live demo audit events with 0 safe calls broken)
	rec5 := httptest.NewRecorder()
	h.ServeHTTP(rec5, httptest.NewRequest(http.MethodPost, "/api/policy/simulate-audit", bytes.NewBufferString(`{}`)))
	if rec5.Code != http.StatusOK || !strings.Contains(rec5.Body.String(), `"newly_blocked_safe_calls":0`) || !strings.Contains(rec5.Body.String(), `"caught_historical_attacks":2`) {
		t.Fatalf("unexpected /api/policy/simulate-audit output: status=%d body=%s", rec5.Code, rec5.Body.String())
	}

	// 6. GET /api/toolkit/sandbox?target=winjob
	rec6 := httptest.NewRecorder()
	h.ServeHTTP(rec6, httptest.NewRequest(http.MethodGet, "/api/toolkit/sandbox?target=winjob", nil))
	if rec6.Code != http.StatusOK || !strings.Contains(rec6.Body.String(), "CreateJobObjectW") {
		t.Fatalf("unexpected /api/toolkit/sandbox?target=winjob output: status=%d body=%s", rec6.Code, rec6.Body.String())
	}
}
