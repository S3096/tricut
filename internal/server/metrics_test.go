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
}
