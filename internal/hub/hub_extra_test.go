package hub

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestHubSSEStream404AndMethodGuards(t *testing.T) {
	h, _, err := NewHandler(Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	// SSE stream (?once=1)
	resp, err := srv.Client().Get(srv.URL + "/api/hub/stream?once=1")
	if err != nil || resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("expected SSE 200 response, got err=%v resp=%v", err, resp)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "data:") || !strings.Contains(string(body), "average_score") {
		t.Fatalf("unexpected SSE payload: %q", string(body))
	}

	// Non-root path returns 404
	resp404, err := srv.Client().Get(srv.URL + "/api/hub/does-not-exist")
	if err != nil || resp404.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown route, got err=%v status=%v", err, resp404)
	}
	resp404.Body.Close()

	// Method guard on ingest endpoints
	for _, ep := range []string{"/api/hub/ingest/scan", "/api/hub/ingest/event"} {
		r, err := srv.Client().Get(srv.URL + ep)
		if err != nil || r.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405 on GET %s, got err=%v status=%v", ep, err, r)
		}
		r.Body.Close()
	}

	// BuildFleetReport default node name fallback
	fr := BuildFleetReport("", model.ScanResult{Targets: []string{"/tmp/my-agent-repo"}, Score: 88, Grade: "B"})
	if fr.Node != "my-agent-repo" {
		t.Fatalf("expected fallback node name my-agent-repo, got %q", fr.Node)
	}

	// PushScan + /hub HTML + auth rejection + memory store + SeedDemo
	authHandler, _, err := NewHandler(Options{DataDir: t.TempDir(), APIKey: "secret-key"})
	if err != nil {
		t.Fatal(err)
	}
	authSrv := httptest.NewServer(authHandler)
	defer authSrv.Close()

	if err := PushScan(t.Context(), authSrv.URL, "wrong-key", "n1", model.ScanResult{Score: 95, Grade: "A"}); err == nil {
		t.Fatalf("expected PushScan to reject wrong API key")
	}
	if err := PushScan(t.Context(), authSrv.URL, "secret-key", "n1", model.ScanResult{
		Score: 95, Grade: "A",
		Assets: []model.Asset{{Kind: model.AssetMCPServer, Name: "docs", Adapter: "cursor", TrustLevel: model.TrustProject, Path: "mcp.json"}},
	}); err != nil {
		t.Fatalf("PushScan valid key failed: %v", err)
	}
	hubPage, err := authSrv.Client().Get(authSrv.URL + "/hub")
	if err != nil || hubPage.StatusCode != http.StatusOK {
		t.Fatalf("GET /hub failed: err=%v resp=%v", err, hubPage)
	}
	hubPage.Body.Close()

	ms := NewMemoryStore()
	ms.SeedDemo(model.ScanResult{Score: 1, Grade: "F", ToolVersion: "1.5.0"})
	ov := ms.Overview()
	if ov.TotalNodes != 4 || ov.RuntimeBlocks < 4 || ov.UniqueMCPServers == 0 {
		t.Fatalf("unexpected SeedDemo overview: %+v", ov)
	}
}
