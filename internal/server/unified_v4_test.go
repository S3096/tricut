package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/S3096/tricut/internal/config"
	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/scanner"
)

func TestUnifiedV4APIs_WhatIfAttestPreviewAndSuppressions(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "openclaw.json"), []byte(`{"gateway":{"host":"0.0.0.0","auth":"none"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, ".tricut.yaml")
	_ = config.AddSuppression(cfgPath, config.Suppression{RuleID: "TRICUT-MCP-001", Path: "mcp.json", Reason: "old", ExpiresAt: "2020-01-01"})

	token := "v4-csrf-token"
	h, unified, err := newHandlerWithController(ServerOptions{
		Scan:        scanner.Options{RepoDirs: []string{dir}, ConfigPath: cfgPath},
		DefaultLang: i18n.LangEN,
		SnapshotDir: filepath.Join(t.TempDir(), "snaps"),
		CSRFToken:   token,
		HubDataDir:  filepath.Join(t.TempDir(), "hub"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer unified.ShutdownGateway()

	// 1. POST /api/graph/whatif
	body := bytes.NewBufferString(`{"cut_action_ids":["act-none"]}`)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/graph/whatif", body))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/graph/whatif status=%d body=%s", rec.Code, rec.Body.String())
	}
	var wi map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &wi); err != nil {
		t.Fatal(err)
	}
	if _, ok := wi["projected_score"]; !ok {
		t.Fatalf("expected projected_score in whatif response, got %+v", wi)
	}

	// 2. GET /api/attest/preview
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/api/attest/preview", nil))
	if rec2.Code != http.StatusOK {
		t.Fatalf("GET /api/attest/preview status=%d", rec2.Code)
	}
	if !bytes.Contains(rec2.Body.Bytes(), []byte("https://in-toto.io/Statement/v1")) {
		t.Fatalf("expected in-toto v1 statement in preview, got %s", rec2.Body.String())
	}

	// 3. GET /api/suppressions & DELETE prune_expired
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, httptest.NewRequest(http.MethodGet, "/api/suppressions", nil))
	if rec3.Code != http.StatusOK || !bytes.Contains(rec3.Body.Bytes(), []byte("TRICUT-MCP-001")) {
		t.Fatalf("GET /api/suppressions unexpected: status=%d body=%s", rec3.Code, rec3.Body.String())
	}

	delReq := httptest.NewRequest(http.MethodDelete, "/api/suppressions", bytes.NewBufferString(`{"prune_expired":true}`))
	delReq.Header.Set("X-Tricut-Token", token)
	rec4 := httptest.NewRecorder()
	h.ServeHTTP(rec4, delReq)
	if rec4.Code != http.StatusOK || !bytes.Contains(rec4.Body.Bytes(), []byte(`"pruned":1`)) {
		t.Fatalf("DELETE /api/suppressions prune unexpected: status=%d body=%s", rec4.Code, rec4.Body.String())
	}

	// 4. Verify ServeWithContext starts on ephemeral port and shuts down cleanly.
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	if err := ServeWithContext(ctx, 0, ServerOptions{
		Scan:        scanner.Options{RepoDirs: []string{dir}},
		DefaultLang: i18n.LangEN,
		DemoMode:    true,
	}); err != nil {
		t.Fatalf("ServeWithContext returned error: %v", err)
	}
}
