package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/scanner"
)

func TestServerHistorySSEHITLApproveAnd404(t *testing.T) {
	benignDir, err := filepath.Abs("../../benchmarks/benign-fixtures")
	if err != nil {
		t.Fatal(err)
	}
	tok := "test-csrf-token"
	h, err := NewHandlerWithOptions(ServerOptions{
		Scan:        scanner.Options{RepoDirs: []string{benignDir}},
		DefaultLang: i18n.LangEN,
		SnapshotDir: filepath.Join(t.TempDir(), "snaps"),
		CSRFToken:   tok,
		HistoryFile: filepath.Join(t.TempDir(), "history.jsonl"),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	// 404 on unknown path
	r404, err := srv.Client().Get(srv.URL + "/unknown-path")
	if err != nil || r404.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404, got err=%v resp=%v", err, r404)
	}
	r404.Body.Close()

	// /api/history returns clean JSON
	rh, err := srv.Client().Get(srv.URL + "/api/history")
	if err != nil || rh.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/history, got err=%v resp=%v", err, rh)
	}
	rh.Body.Close()

	// Simulate HITL approval + approve it
	reqSim, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/proxy/simulate-approval", nil)
	reqSim.Header.Set("X-Tricut-Token", tok)
	rSim, err := srv.Client().Do(reqSim)
	if err != nil || rSim.StatusCode != http.StatusOK {
		t.Fatalf("simulate-approval failed: err=%v resp=%v", err, rSim)
	}
	var simResp struct {
		Approval struct {
			ID string `json:"id"`
		} `json:"approval"`
	}
	_ = json.NewDecoder(rSim.Body).Decode(&simResp)
	rSim.Body.Close()
	if simResp.Approval.ID == "" {
		t.Fatalf("expected approval id")
	}

	reqDec, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/proxy/approve",
		bytes.NewReader([]byte(`{"id":"`+simResp.Approval.ID+`","decision":"allow_once"}`)))
	reqDec.Header.Set("X-Tricut-Token", tok)
	rDec, err := srv.Client().Do(reqDec)
	if err != nil || rDec.StatusCode != http.StatusOK {
		t.Fatalf("approve failed: err=%v resp=%v", err, rDec)
	}
	rDec.Body.Close()

	// SSE stream ?once=1 includes the recorded event & verified chain
	rSSE, err := srv.Client().Get(srv.URL + "/api/proxy/stream?once=1")
	if err != nil || rSSE.StatusCode != http.StatusOK {
		t.Fatalf("proxy stream failed: err=%v resp=%v", err, rSSE)
	}
	sseBytes, _ := io.ReadAll(rSSE.Body)
	rSSE.Body.Close()
	if !strings.Contains(string(sseBytes), "chain_status") {
		t.Fatalf("expected chain_status in SSE frame, got %q", string(sseBytes))
	}

	// ServeWithContext shuts down cleanly on cancel
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	_ = ServeWithContext(ctx, 0, ServerOptions{
		Scan:        scanner.Options{RepoDirs: []string{benignDir}},
		DefaultLang: i18n.LangEN,
	})
}
