package server

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/scanner"
)

func TestUnifiedCommandCenterAPIs(t *testing.T) {
	vulnDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(vulnDir, "openclaw.json"), []byte(`{"gateway":{"host":"0.0.0.0","auth":"none"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	cleanDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(cleanDir, "README.md"), []byte("# Clean Repo\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	token := "unified-test-csrf-999"
	hubDir := filepath.Join(t.TempDir(), "hub")
	h, unified, err := newHandlerWithController(ServerOptions{
		Scan:        scanner.Options{RepoDirs: []string{vulnDir}},
		DefaultLang: i18n.LangEN,
		SnapshotDir: filepath.Join(t.TempDir(), "snaps"),
		CSRFToken:   token,
		HubDataDir:  hubDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer unified.ShutdownGateway()

	// 1. GET /api/compliance returns all 4 governance frameworks.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/compliance", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "cn-mlps-tc260") || !strings.Contains(rec.Body.String(), "nist-ai-rmf") {
		t.Fatalf("GET /api/compliance failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. Embedded Fleet Hub on the same port (`/api/hub/overview`, `/api/hub/stream?once=1`, `/hub`).
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/hub/overview", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"total_nodes":1`) {
		t.Fatalf("GET /api/hub/overview failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/hub/stream?once=1", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "data: ") {
		t.Fatalf("GET /api/hub/stream?once=1 failed: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/hub", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/#hub" {
		t.Fatalf("GET /hub should redirect to /#hub in unified mode, got %d Location=%q", rec.Code, rec.Header().Get("Location"))
	}

	// 3. Target Hot-Switcher enforces CSRF and live-switches to cleanDir (score 100).
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/target/switch", bytes.NewBufferString(`{"mode":"repo","path":"`+cleanDir+`"}`)))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF on /api/target/switch, got %d", rec.Code)
	}
	swBody, _ := json.Marshal(map[string]string{"mode": "repo", "path": cleanDir})
	reqSw := httptest.NewRequest(http.MethodPost, "/api/target/switch", bytes.NewReader(swBody))
	reqSw.Header.Set("X-Tricut-Token", token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqSw)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"score":100`) {
		t.Fatalf("POST /api/target/switch failed: %d %s", rec.Code, rec.Body.String())
	}

	// GET /api/target/info reflects switched target.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/target/info", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), filepath.Base(cleanDir)) {
		t.Fatalf("GET /api/target/info failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. Live 80-Scenario Red-Team Arena API.
	reqRT := httptest.NewRequest(http.MethodPost, "/api/redteam/run", nil)
	reqRT.Header.Set("X-Tricut-Token", token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqRT)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"defended":80`) {
		t.Fatalf("POST /api/redteam/run failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/redteam/last", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ran":true`) {
		t.Fatalf("GET /api/redteam/last failed: %d %s", rec.Code, rec.Body.String())
	}

	// 5. Supply-Chain & Hardening Toolkit APIs (BOM, Policy, Sandbox, Doctor, Lock).
	for _, ep := range []struct {
		url      string
		contains string
	}{
		{"/api/toolkit/bom", `"bomFormat": "CycloneDX"`},
		{"/api/toolkit/bom?download=1", `"specVersion": "1.6"`},
		{"/api/toolkit/policy", `"yaml"`},
		{"/api/toolkit/sandbox?target=seatbelt", `tricut-sandbox.sb`},
		{"/api/toolkit/sandbox?target=bwrap&allow_network=1", `bwrap`},
		{"/api/toolkit/sandbox?target=docker", `docker`},
		{"/api/toolkit/doctor", `"checks"`},
		{"/api/toolkit/lock", `"exists":false`},
	} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, ep.url, nil))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), ep.contains) {
			t.Fatalf("GET %s failed: code=%d body=%s", ep.url, rec.Code, rec.Body.String())
		}
	}

	// 6. Embedded LLM & A2A Gateway lifecycle (start -> status -> 3-vector probe -> stop).
	freeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	freePort := freeLn.Addr().(*net.TCPAddr).Port
	_ = freeLn.Close()

	startBody, _ := json.Marshal(map[string]any{
		"port":     freePort,
		"upstream": "https://api.openai.com",
		"protocol": "auto",
		"policy":   "strict",
	})
	reqStart := httptest.NewRequest(http.MethodPost, "/api/gateway/start", bytes.NewReader(startBody))
	reqStart.Header.Set("X-Tricut-Token", token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqStart)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"running":true`) {
		t.Fatalf("POST /api/gateway/start failed: %d %s", rec.Code, rec.Body.String())
	}

	reqProbe := httptest.NewRequest(http.MethodPost, "/api/gateway/test", nil)
	reqProbe.Header.Set("X-Tricut-Token", token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqProbe)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "TRICUT-LLM-RT-001") || !strings.Contains(rec.Body.String(), "TRICUT-A2A-RT-001") {
		t.Fatalf("POST /api/gateway/test failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/gateway/status", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"redacted_prompts":1`) {
		t.Fatalf("GET /api/gateway/status expected redacted_prompts=1: %d %s", rec.Code, rec.Body.String())
	}

	reqStop := httptest.NewRequest(http.MethodPost, "/api/gateway/stop", nil)
	reqStop.Header.Set("X-Tricut-Token", token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqStop)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"running":false`) {
		t.Fatalf("POST /api/gateway/stop failed: %d %s", rec.Code, rec.Body.String())
	}

	// 7. Live MCP Inspector API (`POST /api/probe/mcp` with demo://poisoned-mcp).
	reqProbeMCP := httptest.NewRequest(http.MethodPost, "/api/probe/mcp", bytes.NewBufferString(`{"url":"demo://poisoned-mcp"}`))
	reqProbeMCP.Header.Set("X-Tricut-Token", token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqProbeMCP)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "TRICUT-PROBE-001") {
		t.Fatalf("POST /api/probe/mcp failed: %d %s", rec.Code, rec.Body.String())
	}

	// 8. Switch back to vulnDir -> test AI Semantic Review (`POST /api/ai/review`) and Live Suppress (`POST /api/suppress`).
	swBack, _ := json.Marshal(map[string]string{"mode": "repo", "path": vulnDir})
	reqBack := httptest.NewRequest(http.MethodPost, "/api/target/switch", bytes.NewReader(swBack))
	reqBack.Header.Set("X-Tricut-Token", token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqBack)
	var swResp struct {
		Report struct {
			Findings []struct {
				ID       string `json:"id"`
				RuleID   string `json:"rule_id"`
				FilePath string `json:"file_path"`
			} `json:"findings"`
		} `json:"report"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &swResp); err != nil || len(swResp.Report.Findings) == 0 {
		t.Fatalf("expected findings after switching back to vulnDir: %s", rec.Body.String())
	}
	f0 := swResp.Report.Findings[0]

	aiReq := httptest.NewRequest(http.MethodPost, "/api/ai/review", bytes.NewBufferString(`{"finding_id":"`+f0.ID+`"}`))
	aiReq.Header.Set("X-Tricut-Token", token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, aiReq)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"attack_scenario"`) {
		t.Fatalf("POST /api/ai/review failed: %d %s", rec.Code, rec.Body.String())
	}

	supBody, _ := json.Marshal(map[string]string{"rule_id": f0.RuleID, "path": f0.FilePath, "reason": "Verified test suppression"})
	supReq := httptest.NewRequest(http.MethodPost, "/api/suppress", bytes.NewReader(supBody))
	supReq.Header.Set("X-Tricut-Token", token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, supReq)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"mode":"persisted"`) {
		t.Fatalf("POST /api/suppress failed: %d %s", rec.Code, rec.Body.String())
	}
}

func TestDemoModeSeedsUnifiedPortalInMemory(t *testing.T) {
	tmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, "README.md"), []byte("# Demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	token := "demo-csrf-tok"
	h, err := NewHandlerWithOptions(ServerOptions{
		Scan:        scanner.Options{RepoDirs: []string{tmp}},
		DefaultLang: i18n.LangEN,
		DemoMode:    true,
		CSRFToken:   token,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Demo mode seeds 4 fleet nodes, 4 runtime events, 1 pending HITL ticket, and 24/24 red-team in memory.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/hub/overview", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"total_nodes":4`) {
		t.Fatalf("expected 4 seeded demo nodes, got %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/proxy/events", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "apr-demo-001") {
		t.Fatalf("expected seeded demo HITL approval ticket, got %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/redteam/last", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"defended":80`) {
		t.Fatalf("expected seeded 80/80 red-team report in demo mode, got %d %s", rec.Code, rec.Body.String())
	}

	// Verify graceful error handling on malformed payloads / missing targets / missing findings.
	for _, tc := range []struct {
		path string
		body string
		want int
	}{
		{"/api/suppress", `{bad json`, http.StatusBadRequest},
		{"/api/suppress", `{"rule_id":""}`, http.StatusBadRequest},
		{"/api/probe/mcp", `{"mode":"unknown"}`, http.StatusBadRequest},
		{"/api/ai/review", `{"finding_id":"does-not-exist"}`, http.StatusNotFound},
		{"/api/target/switch", `{"repo":"/nonexistent-tricut-path-99999"}`, http.StatusBadRequest},
	} {
		req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
		req.Header.Set("X-Tricut-Token", token)
		req.Header.Set("Content-Type", "application/json")
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("POST %s body=%s: want %d got %d (%s)", tc.path, tc.body, tc.want, rec.Code, rec.Body.String())
		}
	}
}
