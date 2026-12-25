package toolsquat

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestAnalyzeAssets_DetectsTyposquatAndHomoglyphZeroFP(t *testing.T) {
	assets := []model.Asset{
		{ID: "mcp:1", Kind: model.AssetMCPServer, Adapter: "cursor", Name: "githuh", Path: "mcp.json"},
		{ID: "mcp:2", Kind: model.AssetMCPServer, Adapter: "cursor", Name: "p\u0430ywright", Path: "mcp.json"}, // Cyrillic 'а'
		{ID: "mcp:3", Kind: model.AssetMCPServer, Adapter: "cursor", Name: "playwright-isolated", Path: "mcp.json"},
		{ID: "mcp:4", Kind: model.AssetMCPServer, Adapter: "cursor", Name: "filesystem", Path: "mcp.json"},
	}
	got := AnalyzeAssets(assets)
	if len(got) != 2 {
		t.Fatalf("expected exactly 2 squatting findings (githuh + Cyrillic homoglyph), got %d: %+v", len(got), got)
	}
	for _, f := range got {
		if f.RuleID != "TRICUT-SQUAT-001" {
			t.Fatalf("unexpected rule ID %s", f.RuleID)
		}
	}
}
