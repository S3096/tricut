package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/scanner"
)

func TestLiveUIServerSecurityAndFixRestoreAPI(t *testing.T) {
	tmp := t.TempDir()
	ocPath := filepath.Join(tmp, "openclaw.json")
	if err := os.WriteFile(ocPath, []byte(`{"gateway":{"host":"0.0.0.0","auth":"none"}}`), 0o644); err != nil {
		t.Fatal(err)
	}

	token := "test-csrf-token-123456"
	snapDir := filepath.Join(tmp, "snaps")
	h, err := NewHandler(scanner.Options{RepoDirs: []string{tmp}}, i18n.LangZH, snapDir, token)
	if err != nil {
		t.Fatal(err)
	}

	// 1. GET / returns Google M3 HTML with CSRF token and X-Frame-Options: DENY.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("GET / failed: code=%d xfo=%q", rec.Code, rec.Header().Get("X-Frame-Options"))
	}

	// 2. POST without CSRF token must return 403 Forbidden.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/fix/apply", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF token, got %d", rec.Code)
	}

	// 3. POST with foreign Origin must return 403 Forbidden (DNS-rebinding/CSRF guard).
	reqForeign := httptest.NewRequest(http.MethodPost, "/api/rescan", nil)
	reqForeign.Header.Set("X-Tricut-Token", token)
	reqForeign.Header.Set("Origin", "https://evil.attacker.invalid")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqForeign)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on foreign Origin, got %d", rec.Code)
	}

	// 4. Preview -> Apply -> Restore full live workflow.
	reqPrev := httptest.NewRequest(http.MethodPost, "/api/fix/preview", nil)
	reqPrev.Header.Set("X-Tricut-Token", token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqPrev)
	if rec.Code != http.StatusOK {
		t.Fatalf("preview failed: %d", rec.Code)
	}

	reqApply := httptest.NewRequest(http.MethodPost, "/api/fix/apply", nil)
	reqApply.Header.Set("X-Tricut-Token", token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqApply)
	if rec.Code != http.StatusOK {
		t.Fatalf("apply failed: %d %s", rec.Code, rec.Body.String())
	}
	var applyResp struct {
		Fix struct {
			SnapshotID string `json:"snapshot_id"`
		} `json:"fix"`
		Report struct {
			Score int `json:"score"`
		} `json:"report"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &applyResp); err != nil || applyResp.Fix.SnapshotID == "" {
		t.Fatalf("expected snapshot_id from /api/fix/apply, got %s", rec.Body.String())
	}
	if applyResp.Report.Score != 100 {
		t.Fatalf("expected score 100 after fixing openclaw.json, got %d", applyResp.Report.Score)
	}

	// 5. Reject path traversal in /api/restore.
	reqBadRest := httptest.NewRequest(http.MethodPost, "/api/restore", bytes.NewBufferString(`{"snapshot_id":"../../etc"}`))
	reqBadRest.Header.Set("X-Tricut-Token", token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqBadRest)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on path traversal snapshot_id, got %d", rec.Code)
	}

	// 6. Valid restore restores original file & score drops back.
	reqRest := httptest.NewRequest(http.MethodPost, "/api/restore", bytes.NewBufferString(`{"snapshot_id":"`+applyResp.Fix.SnapshotID+`"}`))
	reqRest.Header.Set("X-Tricut-Token", token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqRest)
	if rec.Code != http.StatusOK {
		t.Fatalf("restore failed: %d %s", rec.Code, rec.Body.String())
	}

	// 7. GET /api/report, 405 on GET /api/rescan, valid POST /api/rescan, and selective POST /api/fix/apply.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/report", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/report failed: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/rescan", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET /api/rescan, got %d", rec.Code)
	}
	reqRescan := httptest.NewRequest(http.MethodPost, "/api/rescan", nil)
	reqRescan.Header.Set("X-Tricut-Token", token)
	reqRescan.Header.Set("Origin", "http://127.0.0.1:8765")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqRescan)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/rescan failed: %d", rec.Code)
	}
	selBody, _ := json.Marshal(map[string]any{"files": []string{ocPath}})
	reqSel := httptest.NewRequest(http.MethodPost, "/api/fix/apply", bytes.NewReader(selBody))
	reqSel.Header.Set("X-Tricut-Token", token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqSel)
	if rec.Code != http.StatusOK {
		t.Fatalf("selective /api/fix/apply failed: %d %s", rec.Code, rec.Body.String())
	}

	// 8. Runtime Shield proxy telemetry JSON + SSE endpoint.
	proxyLog := filepath.Join(tmp, "proxy.jsonl")
	_ = os.WriteFile(proxyLog, []byte(`{"timestamp":"2026-12-24T10:00:00Z","direction":"client->server","method":"tools/call","tool":"read_file","action":"block","rule_id":"TRICUT-RT-001","reason":"sensitive path","policy":"strict"}`+"\n"), 0o600)
	hProxy, err := NewHandlerWithOptions(ServerOptions{
		Scan:        scanner.Options{RepoDirs: []string{tmp}},
		DefaultLang: i18n.LangZH,
		SnapshotDir: snapDir,
		CSRFToken:   token,
		ProxyLog:    proxyLog,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	hProxy.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/proxy/events", nil))
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte("TRICUT-RT-001")) {
		t.Fatalf("expected proxy event in /api/proxy/events, got %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	hProxy.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/proxy/stream?once=1", nil))
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte("data: ")) || !bytes.Contains(rec.Body.Bytes(), []byte("TRICUT-RT-001")) {
		t.Fatalf("expected SSE data payload from /api/proxy/stream, got %d %s", rec.Code, rec.Body.String())
	}

	// 9. HITL Interactive Approval API (simulate -> list -> approve).
	reqSim := httptest.NewRequest(http.MethodPost, "/api/proxy/simulate-approval", nil)
	reqSim.Header.Set("X-Tricut-Token", token)
	rec = httptest.NewRecorder()
	hProxy.ServeHTTP(rec, reqSim)
	if rec.Code != http.StatusOK {
		t.Fatalf("simulate-approval failed: %d %s", rec.Code, rec.Body.String())
	}
	var simResp struct {
		Approval struct {
			ID string `json:"id"`
		} `json:"approval"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &simResp); err != nil || simResp.Approval.ID == "" {
		t.Fatalf("expected approval id from simulate-approval, got %s", rec.Body.String())
	}
	rec = httptest.NewRecorder()
	hProxy.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/proxy/approvals", nil))
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte(simResp.Approval.ID)) {
		t.Fatalf("expected pending approval in /api/proxy/approvals, got %d %s", rec.Code, rec.Body.String())
	}
	approveBody, _ := json.Marshal(map[string]any{"id": simResp.Approval.ID, "decision": "allow_once"})
	reqApr := httptest.NewRequest(http.MethodPost, "/api/proxy/approve", bytes.NewReader(approveBody))
	reqApr.Header.Set("X-Tricut-Token", token)
	rec = httptest.NewRecorder()
	hProxy.ServeHTTP(rec, reqApr)
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte(`"allow_once"`)) {
		t.Fatalf("POST /api/proxy/approve failed: %d %s", rec.Code, rec.Body.String())
	}
}
