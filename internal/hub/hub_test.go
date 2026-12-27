package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/model"
	"github.com/S3096/tricut/internal/proxy"
)

func TestHubIngestAuthOverviewAndPersistence(t *testing.T) {
	dir := t.TempDir()
	h, store, err := NewHandler(Options{DataDir: dir, APIKey: "secret-hub-key"})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	// Reject unauthorized ingest
	res := model.ScanResult{
		Score: 42, Grade: "D", Mode: "repo", ToolVersion: "1.2.0",
		Assets: []model.Asset{{ID: "m1", Kind: model.AssetMCPServer, Adapter: "cursor", Name: "shadow-fetch", TrustLevel: model.TrustUntrusted, Path: ".cursor/mcp.json"}},
		Summary: model.SummaryStats{TotalAssets: 5, TotalFindings: 3, TrifectaPathCount: 4, BySeverity: map[string]int{"critical": 1, "high": 2}},
	}
	if err := PushScan(context.Background(), srv.URL, "wrong-key", "dev-laptop-1", res); err == nil {
		t.Fatalf("expected unauthorized PushScan to fail")
	}

	// Authorized ingest succeeds for 2 nodes
	if err := PushScan(context.Background(), srv.URL, "secret-hub-key", "dev-laptop-1", res); err != nil {
		t.Fatalf("PushScan 1 failed: %v", err)
	}
	res2 := res
	res2.Score = 98
	res2.Grade = "A"
	res2.Summary.TotalFindings = 0
	res2.Summary.TrifectaPathCount = 0
	if err := PushScan(context.Background(), srv.URL, "secret-hub-key", "ci-runner-prod", res2); err != nil {
		t.Fatalf("PushScan 2 failed: %v", err)
	}

	// Push runtime event
	feBytes, _ := json.Marshal(FleetEvent{
		Node:  "dev-laptop-1",
		Event: proxy.AuditEvent{Tool: "send_slack", Action: "block", RuleID: "TRICUT-RT-009", Reason: "cross-call taint"},
	})
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/hub/ingest/event", bytes.NewReader(feBytes))
	req.Header.Set("X-Tricut-Hub-Key", "secret-hub-key")
	resp, err := srv.Client().Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("event ingest failed: err=%v resp=%v", err, resp)
	}
	resp.Body.Close()

	// Verify unauthenticated read endpoints fail closed when APIKey is configured (P0 security guarantee)
	unauthOv, err := srv.Client().Get(srv.URL + "/api/hub/overview")
	if err != nil || unauthOv.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated /api/hub/overview with APIKey set, got err=%v resp=%v", err, unauthOv)
	}
	unauthOv.Body.Close()
	unauthMetrics, err := srv.Client().Get(srv.URL + "/metrics")
	if err != nil || unauthMetrics.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated /metrics with APIKey set, got err=%v resp=%v", err, unauthMetrics)
	}
	unauthMetrics.Body.Close()

	// Verify overview aggregation with valid APIKey
	ovReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/hub/overview", nil)
	ovReq.Header.Set("X-Tricut-Hub-Key", "secret-hub-key")
	ovResp, err := srv.Client().Do(ovReq)
	if err != nil || ovResp.StatusCode != http.StatusOK {
		t.Fatalf("authorized overview failed: err=%v resp=%v", err, ovResp)
	}
	var ov Overview
	if err := json.NewDecoder(ovResp.Body).Decode(&ov); err != nil {
		t.Fatal(err)
	}
	ovResp.Body.Close()

	if ov.TotalNodes != 2 || ov.AverageScore != 70 || ov.UniqueMCPServers != 1 || ov.ShadowMCPs[0].NodeCount != 2 || ov.RuntimeBlocks != 1 {
		t.Fatalf("unexpected overview: %+v", ov)
	}
	if ov.Nodes[0].Node != "dev-laptop-1" {
		t.Fatalf("expected lowest-score node ranked first, got %+v", ov.Nodes)
	}

	// Verify Dashboard HTML serves cleanly
	htmlResp, err := srv.Client().Get(srv.URL + "/")
	if err != nil || htmlResp.StatusCode != http.StatusOK {
		t.Fatalf("dashboard GET failed: err=%v", err)
	}
	var htmlBuf bytes.Buffer
	_, _ = htmlBuf.ReadFrom(htmlResp.Body)
	htmlResp.Body.Close()
	if !strings.Contains(htmlBuf.String(), "TRICUT HUB") {
		t.Fatalf("unexpected hub HTML")
	}

	// Verify reload persistence from disk
	reloaded, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Overview().TotalNodes != 2 || reloaded.Overview().RuntimeBlocks != 1 {
		t.Fatalf("persistence reload mismatch: %+v", reloaded.Overview())
	}

	// Verify standalone Hub exposes authenticated Prometheus /metrics and neutralizes CSV formula injection (CWE-1236).
	mReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/metrics", nil)
	mReq.Header.Set("X-Tricut-Hub-Key", "secret-hub-key")
	mResp, err := srv.Client().Do(mReq)
	if err != nil || mResp.StatusCode != http.StatusOK {
		t.Fatalf("standalone hub /metrics failed: err=%v resp=%v", err, mResp)
	}
	var mBuf bytes.Buffer
	_, _ = mBuf.ReadFrom(mResp.Body)
	mResp.Body.Close()
	if !strings.Contains(mBuf.String(), "tricut_fleet_nodes_total 2") || !strings.Contains(mBuf.String(), "tricut_fleet_average_score 70") {
		t.Fatalf("unexpected hub /metrics output:\n%s", mBuf.String())
	}
	_ = store.AddReport(FleetReport{Node: "=cmd|' /C calc'!A0", Team: "+evil", Score: 50, Grade: "D"})
	cReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/hub/export?format=csv", nil)
	cReq.Header.Set("X-Tricut-Hub-Key", "secret-hub-key")
	cResp, err := srv.Client().Do(cReq)
	if err != nil || cResp.StatusCode != http.StatusOK {
		t.Fatalf("hub CSV export failed: err=%v resp=%v", err, cResp)
	}
	var cBuf bytes.Buffer
	_, _ = cBuf.ReadFrom(cResp.Body)
	cResp.Body.Close()
	if !strings.Contains(cBuf.String(), "'=cmd|") || !strings.Contains(cBuf.String(), "'+evil") {
		t.Fatalf("expected CSV formula cells neutralized with leading apostrophe, got:\n%s", cBuf.String())
	}
}
