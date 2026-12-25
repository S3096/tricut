package graph

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestCrossToolLethalTrifectaAndMinCut(t *testing.T) {
	// Simulate a realistic developer setup where NO single MCP is overtly malicious,
	// yet combining them inside the same agent creates a Cross-Tool Lethal Trifecta:
	//   - MCP A (github-issues): untrusted input
	//   - MCP B (filesystem): private data (.env / ~/.ssh)
	//   - MCP C (slack-bot): exfiltration channel
	assets := []model.Asset{
		{
			ID:      "agent:claude:repo",
			Kind:    model.AssetAgent,
			Adapter: "claudecode",
			Name:    "Claude Code",
		},
		{
			ID:           "mcp:github-issues",
			Kind:         model.AssetMCPServer,
			Adapter:      "claudecode",
			Name:         "github-issues",
			Path:         "/repo/.mcp.json",
			ParentID:     "agent:claude:repo",
			TrustLevel:   model.TrustRemote,
			Capabilities: []model.Capability{model.CapUntrustedInput},
		},
		{
			ID:           "mcp:filesystem",
			Kind:         model.AssetMCPServer,
			Adapter:      "claudecode",
			Name:         "filesystem",
			Path:         "/repo/.mcp.json",
			ParentID:     "agent:claude:repo",
			TrustLevel:   model.TrustProject,
			Capabilities: []model.Capability{model.CapPrivateData},
		},
		{
			ID:           "mcp:slack-bot",
			Kind:         model.AssetMCPServer,
			Adapter:      "claudecode",
			Name:         "slack-bot",
			Path:         "/repo/.mcp.json",
			ParentID:     "agent:claude:repo",
			TrustLevel:   model.TrustRemote,
			Capabilities: []model.Capability{model.CapExfiltration},
		},
		{
			ID:           "secret:env",
			Kind:         model.AssetSecretFile,
			Adapter:      "githooks",
			Name:         ".env",
			Path:         "/repo/.env",
			Capabilities: []model.Capability{model.CapPrivateData},
		},
	}

	out := Analyze(assets, nil)
	if len(out.Graph.Nodes) < 5 {
		t.Fatalf("expected >= 5 graph nodes, got %d", len(out.Graph.Nodes))
	}
	if len(out.TrifectaPaths) == 0 {
		t.Fatalf("expected cross-tool Lethal Trifecta path to be detected, got 0")
	}
	if out.MinCutPlan.BrokenPaths != len(out.TrifectaPaths) {
		t.Fatalf("expected Min-Cut plan to break all %d paths, broke %d", len(out.TrifectaPaths), out.MinCutPlan.BrokenPaths)
	}
	if len(out.MinCutPlan.Actions) != 1 {
		t.Fatalf("expected optimal Min-Cut to find 1 minimal cut action, got %d", len(out.MinCutPlan.Actions))
	}
	if out.MinCutPlan.Actions[0].Cost != 1 {
		t.Fatalf("expected minimum cost 1 (workspaceOnly scoping), got %d", out.MinCutPlan.Actions[0].Cost)
	}
	if out.Graph.Metrics.SolverAlgorithm != "exact-branch-and-bound" || out.Graph.Metrics.CrossToolPaths == 0 || out.Graph.Metrics.MaxBlastRadius == 0 {
		t.Fatalf("unexpected graph metrics: %+v", out.Graph.Metrics)
	}
}

func TestLargeGraphChvatalGreedyFallback(t *testing.T) {
	// Create 22 independent untrusted sources -> exceeds 18-action exact threshold -> Chvatal greedy fallback.
	assets := []model.Asset{
		{ID: "agent:large", Kind: model.AssetAgent, Adapter: "claudecode", Name: "Large Agent"},
		{ID: "secret:env", Kind: model.AssetSecretFile, Adapter: "githooks", Name: ".env", Path: "/repo/.env", Capabilities: []model.Capability{model.CapPrivateData}},
		{ID: "mcp:fs", Kind: model.AssetMCPServer, Adapter: "claudecode", Name: "fs", Path: "/repo/.mcp.json", ParentID: "agent:large", Capabilities: []model.Capability{model.CapPrivateData}},
		{ID: "mcp:net", Kind: model.AssetMCPServer, Adapter: "claudecode", Name: "net", Path: "/repo/.mcp.json", ParentID: "agent:large", Capabilities: []model.Capability{model.CapExfiltration}},
	}
	for i := 0; i < 20; i++ {
		assets = append(assets, model.Asset{
			ID:           "skill:s" + string(rune('a'+i)),
			Kind:         model.AssetSkill,
			Adapter:      "agents",
			Name:         "skill-" + string(rune('a'+i)),
			Path:         "/repo/skills/s/SKILL.md",
			ParentID:     "agent:large",
			TrustLevel:   model.TrustUntrusted,
			Capabilities: []model.Capability{model.CapUntrustedInput},
		})
	}
	out := Analyze(assets, nil)
	if out.Graph.Metrics.SolverAlgorithm != "chvatal-weighted-greedy" {
		t.Fatalf("expected chvatal-weighted-greedy for large graph, got %s", out.Graph.Metrics.SolverAlgorithm)
	}
	if out.MinCutPlan.BrokenPaths != out.MinCutPlan.TotalPaths {
		t.Fatalf("greedy solver must still break all paths (%d/%d)", out.MinCutPlan.BrokenPaths, out.MinCutPlan.TotalPaths)
	}
}

func BenchmarkGraphAndMinCut(b *testing.B) {
	assets := []model.Asset{
		{ID: "agent:claude", Kind: model.AssetAgent, Adapter: "claudecode", Name: "Claude"},
		{ID: "mcp:gh", Kind: model.AssetMCPServer, Adapter: "claudecode", Name: "github", ParentID: "agent:claude", Capabilities: []model.Capability{model.CapUntrustedInput}},
		{ID: "mcp:fs", Kind: model.AssetMCPServer, Adapter: "claudecode", Name: "fs", ParentID: "agent:claude", Capabilities: []model.Capability{model.CapPrivateData}},
		{ID: "mcp:slack", Kind: model.AssetMCPServer, Adapter: "claudecode", Name: "slack", ParentID: "agent:claude", Capabilities: []model.Capability{model.CapExfiltration}},
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Analyze(assets, nil)
	}
}
