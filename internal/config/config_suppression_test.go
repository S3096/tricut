package config

import (
	"path/filepath"
	"testing"
	"time"
)

func TestSuppressionLifecycle_AddListRemovePrune(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), ".tricut.yaml")
	now := time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC)

	if err := AddSuppression(cfg, Suppression{RuleID: "TRICUT-MCP-001", Path: "mcp.json", Reason: "temp exception", ExpiresAt: "2026-01-01"}); err != nil {
		t.Fatal(err)
	}
	if err := AddSuppression(cfg, Suppression{RuleID: "TRICUT-OAUTH-004", Path: "oauth.json", Reason: "approved scope", ExpiresAt: "2027-01-01"}); err != nil {
		t.Fatal(err)
	}

	pol, _, err := Load(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(pol.ActiveSuppressions(now)) != 1 {
		t.Fatalf("expected 1 active suppression, got %+v", pol.ActiveSuppressions(now))
	}
	if len(pol.ExpiredSuppressions(now)) != 1 {
		t.Fatalf("expected 1 expired suppression, got %+v", pol.ExpiredSuppressions(now))
	}

	pruned, err := PruneExpiredSuppressions(cfg, now)
	if err != nil || pruned != 1 {
		t.Fatalf("expected 1 pruned suppression, got %d err=%v", pruned, err)
	}

	removed, err := RemoveSuppression(cfg, "TRICUT-OAUTH-004", "oauth.json")
	if err != nil || !removed {
		t.Fatalf("expected RemoveSuppression=true, got %v err=%v", removed, err)
	}

	pol2, _, err := Load(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(pol2.Suppressions) != 0 {
		t.Fatalf("expected 0 remaining suppressions, got %+v", pol2.Suppressions)
	}
}
