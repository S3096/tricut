package supplychain

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/S3096/tricut/internal/model"
)

func TestAnalyzeLiveOSVAndFreshSlopsquattingPackage(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"results": [
				{"vulns": [{"id": "GHSA-xxxx-1234", "aliases": ["CVE-2026-99999"], "summary": "RCE in MCP helper"}]},
				{"vulns": []}
			]
		}`))
	}))
	defer osvSrv.Close()

	npmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Published only 2 days ago -> triggers TRICUT-SUPPLY-003!
		_, _ = w.Write([]byte(`{"time": {"created": "2026-12-22T12:00:00Z"}}`))
	}))
	defer npmSrv.Close()

	pypiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Old mature package -> should NOT trigger TRICUT-SUPPLY-003
		_, _ = w.Write([]byte(`{"releases": {"1.0.0": [{"upload_time_iso_8601": "2024-01-10T00:00:00Z"}]}}`))
	}))
	defer pypiSrv.Close()

	assets := []model.Asset{
		{
			ID:      "mcp:test",
			Kind:    model.AssetMCPServer,
			Adapter: "claudecode",
			Name:    "demo",
			Path:    ".mcp.json",
			Content: `{"command":"npx","args":["-y","@demo/mcp-helper@0.1.0"],"py":"uvx fastmcp==1.0.0"}`,
		},
	}

	findings := AnalyzeLiveOSV(context.Background(), OSVOptions{
		Enabled:           true,
		CheckRegistryAge:  true,
		MinPackageAgeDays: 7,
		OSVURL:            osvSrv.URL,
		NPMRegistryURL:    npmSrv.URL,
		PyPIRegistryURL:   pypiSrv.URL,
		Client:            osvSrv.Client(),
		Now:               func() time.Time { return now },
	}, assets)

	var sawCVE, sawFresh bool
	for _, f := range findings {
		if f.RuleID == "TRICUT-SUPPLY-002" && strings.Contains(f.Evidence, "GHSA-xxxx-1234") {
			sawCVE = true
		}
		if f.RuleID == "TRICUT-SUPPLY-003" && strings.Contains(f.Title, "2d old") {
			sawFresh = true
		}
	}
	if !sawCVE || !sawFresh {
		t.Fatalf("expected both TRICUT-SUPPLY-002 and TRICUT-SUPPLY-003, got %+v", findings)
	}

	// Verify disabled by default emits 0 findings
	if got := AnalyzeLiveOSV(context.Background(), OSVOptions{Enabled: false}, assets); len(got) != 0 {
		t.Fatalf("expected 0 findings when disabled, got %d", len(got))
	}
}
