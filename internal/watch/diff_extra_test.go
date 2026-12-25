package watch

import (
	"testing"
)

func TestDiff_AllAssetAndLiveMCPTransitions(t *testing.T) {
	prev := Snapshot{
		Score:       90,
		Grade:       "A",
		AssetHashes: map[string]string{"a1": "h1", "a2": "h2"},
		FindingKeys: map[string]string{"f1": "high"},
		LiveMCPHashes: map[string]LiveMCPEndpointFP{
			"https://mcp.a": {ToolHashes: map[string]string{"read": "t1", "old_tool": "t2"}},
		},
	}
	cur := Snapshot{
		Score:       65,
		Grade:       "D",
		AssetHashes: map[string]string{"a1": "h1-mod", "a3": "h3"},
		FindingKeys: map[string]string{"f1": "high", "f2": "critical"},
		LiveMCPHashes: map[string]LiveMCPEndpointFP{
			"https://mcp.a": {ToolHashes: map[string]string{"read": "t1-mutated", "new_tool": "t3"}},
		},
	}
	drifts := Diff(prev, cur)
	if len(drifts) < 5 {
		t.Fatalf("expected >=5 drift events across added/removed/modified/new-finding/rug-pull/tool-added/removed, got %d: %+v", len(drifts), drifts)
	}
}
