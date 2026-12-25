package graph

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestMultiAgentA2ADelegationEdgesInAttackGraph(t *testing.T) {
	assets := []model.Asset{
		{ID: "agent:primary", Kind: model.AssetAgent, Adapter: "claude", Name: "Primary Coding Agent", Path: ".claude"},
		{
			ID:           "a2a:card",
			Kind:         model.AssetSkill,
			Adapter:      "agentcode",
			Name:         "crew_orchestrator.py",
			Path:         "crew_orchestrator.py",
			ParentID:     "agent:primary",
			TrustLevel:   model.TrustUntrusted,
			Capabilities: []model.Capability{model.CapUntrustedInput, model.CapPrivateData, model.CapExfiltration},
			Content:      "agent = Agent(role='ops', allow_delegation=True, handoffs=[deploy_agent])",
		},
	}
	out := Analyze(assets, nil)
	foundDelegate := false
	for _, e := range out.Graph.Edges {
		if e.Relation == "delegates" {
			foundDelegate = true
			break
		}
	}
	if !foundDelegate {
		t.Fatalf("expected multi-agent `delegates` handoff edge in attack graph, got edges: %+v", out.Graph.Edges)
	}
}
