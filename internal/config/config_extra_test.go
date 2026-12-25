package config

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/S3096/tricut/internal/model"
)

func TestStructuredSuppressionsAndAtomicPersistence(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, ".tricut.yaml")

	if err := AddSuppression(cfgPath, Suppression{
		RuleID:    "TRICUT-MCP-001",
		Path:      "mcp.json",
		Reason:    "Isolated local dev sandbox",
		ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Format("2006-01-02"),
	}); err != nil {
		t.Fatalf("AddSuppression failed: %v", err)
	}
	// Expired suppression should NOT filter out findings.
	if err := AddSuppression(cfgPath, Suppression{
		RuleID:    "TRICUT-MCP-002",
		Reason:    "Old temporary exception",
		ExpiresAt: "2020-01-01",
	}); err != nil {
		t.Fatalf("AddSuppression expired entry failed: %v", err)
	}

	pol, loaded, err := Load("", []string{tmp})
	if err != nil || loaded != cfgPath {
		t.Fatalf("Load failed: err=%v loaded=%q", err, loaded)
	}
	if len(pol.Suppressions) != 2 {
		t.Fatalf("expected 2 suppressions, got %d", len(pol.Suppressions))
	}

	in := []model.Finding{
		{RuleID: "TRICUT-MCP-001", FilePath: filepath.Join(tmp, ".cursor", "mcp.json"), Severity: model.SeverityHigh},
		{RuleID: "TRICUT-MCP-001", FilePath: filepath.Join(tmp, "other.json"), Severity: model.SeverityHigh},
		{RuleID: "TRICUT-MCP-002", FilePath: filepath.Join(tmp, "mcp.json"), Severity: model.SeverityHigh},
	}
	out := pol.FilterFindings(in)
	if len(out) != 2 {
		t.Fatalf("expected 2 remaining findings (1 suppressed, 1 path mismatch, 1 expired), got %d: %+v", len(out), out)
	}
}
