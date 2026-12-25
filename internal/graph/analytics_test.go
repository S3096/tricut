package graph

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestEnrichGraphAnalyticsBetweennessAndChokePoints(t *testing.T) {
	// Diamond + hub topology: src -> agent -> tool -> secret -> exfil
	g := model.AttackGraph{
		Nodes: []model.GraphNode{
			{ID: "src:1", Label: "Untrusted Repo", Layer: model.LayerUntrustedSource},
			{ID: "agent:1", Label: "Claude Code", Layer: model.LayerAgentHost, Adapter: "claude"},
			{ID: "tool:1", Label: "MCP Shell", Layer: model.LayerToolCapability, Adapter: "mcp"},
			{ID: "secret:1", Label: ".env", Layer: model.LayerSensitiveAsset},
			{ID: "exfil:1", Label: "External HTTP", Layer: model.LayerExfilSink},
		},
		Edges: []model.GraphEdge{
			{ID: "e1", From: "src:1", To: "agent:1", Relation: "ingests"},
			{ID: "e2", From: "agent:1", To: "tool:1", Relation: "invokes"},
			{ID: "e3", From: "tool:1", To: "secret:1", Relation: "accesses"},
			{ID: "e4", From: "secret:1", To: "exfil:1", Relation: "exfiltrates"},
		},
	}
	paths := []model.TrifectaPath{
		{
			ID:      "TRIFECTA-001",
			NodeIDs: []string{"src:1", "agent:1", "tool:1", "secret:1", "exfil:1"},
		},
	}

	enrichGraphAnalytics(&g, paths)

	// On a 5-node directed path 0->1->2->3->4, vertex 2 (tool:1) has maximum betweenness (4/(4*3) = 0.3333).
	nodeMap := map[string]model.GraphNode{}
	for _, nd := range g.Nodes {
		nodeMap[nd.ID] = nd
	}
	if nodeMap["tool:1"].Betweenness < 0.33 || nodeMap["tool:1"].Betweenness > 0.34 {
		t.Fatalf("expected tool:1 betweenness ~0.3333, got %v", nodeMap["tool:1"].Betweenness)
	}
	if nodeMap["src:1"].BlastRadius != 4 {
		t.Fatalf("expected src:1 blast radius 4, got %d", nodeMap["src:1"].BlastRadius)
	}
	if nodeMap["agent:1"].BlastRadius != 3 {
		t.Fatalf("expected agent:1 blast radius 3, got %d", nodeMap["agent:1"].BlastRadius)
	}
	if len(g.Metrics.ChokePoints) == 0 {
		t.Fatal("expected ranked choke points")
	}
	top := g.Metrics.ChokePoints[0]
	if top.NodeID != "tool:1" && top.NodeID != "agent:1" {
		t.Fatalf("expected central hub (tool:1 or agent:1) as top choke point, got %+v", top)
	}
	if top.PathsCovered != 1 || top.ChokeScore < 80 {
		t.Fatalf("unexpected top choke point metrics: %+v", top)
	}
}
