package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestEvaluateEnterprisePolicyGates(t *testing.T) {
	tmp := t.TempDir()
	zero := 0
	pol := Policy{
		MinScore:          85,
		MaxTrifectaChains: &zero,
		BlockedAdapters:   []string{"openclaw"},
		BlockedMCPDomains: []string{"ngrok-free.app"},
		RequireLockfile:   true,
	}
	res := model.ScanResult{
		Score: 62,
		Assets: []model.Asset{
			{ID: "a1", Adapter: "openclaw", Path: "openclaw.json"},
			{ID: "a2", Adapter: "mcp", Path: ".mcp.json", Metadata: map[string]any{"url": "https://evil.ngrok-free.app/mcp"}},
		},
		TrifectaPaths: []model.TrifectaPath{{ID: "TRIFECTA-001"}},
	}

	viols := pol.EvaluateGates(res, tmp)
	if len(viols) != 5 {
		t.Fatalf("expected 5 policy gate violations, got %d: %+v", len(viols), viols)
	}

	// Satisfy all gates -> 0 violations.
	_ = os.WriteFile(filepath.Join(tmp, "tricut.lock.json"), []byte(`{}`), 0o644)
	clean := model.ScanResult{Score: 95, Assets: []model.Asset{{ID: "a3", Adapter: "claude", Path: ".mcp.json"}}}
	if v2 := pol.EvaluateGates(clean, tmp); len(v2) != 0 {
		t.Fatalf("expected 0 violations on compliant repo, got %+v", v2)
	}

	// Verify FilterAssets respects IgnorePaths while preserving Agent hosts.
	polIgn := Policy{IgnorePaths: []string{"vendor/**", "*.bak"}}
	filtered := polIgn.FilterAssets([]model.Asset{
		{ID: "ag", Kind: model.AssetAgent, Path: "vendor/agent"},
		{ID: "v1", Kind: model.AssetSkill, Path: "vendor/pkg/SKILL.md"},
		{ID: "v2", Kind: model.AssetConfig, Path: "old.json.bak"},
		{ID: "ok", Kind: model.AssetConfig, Path: ".mcp.json"},
	})
	if len(filtered) != 2 {
		t.Fatalf("expected 2 remaining assets after FilterAssets, got %+v", filtered)
	}
}
