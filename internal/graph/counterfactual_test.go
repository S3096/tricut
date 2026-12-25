package graph

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestEnrichTrustAndCounterfactualEdgeImpact(t *testing.T) {
	assets := []model.Asset{
		{ID: "skill:evil", Kind: model.AssetSkill, Adapter: "cursor", Name: "SKILL.md", Path: "SKILL.md", TrustLevel: model.TrustUntrusted, Capabilities: []model.Capability{model.CapUntrustedInput, model.CapExfiltration}},
		{ID: "sec:env", Kind: model.AssetSecretFile, Adapter: "generic-agent", Name: ".env", Path: ".env", TrustLevel: model.TrustTrusted, Capabilities: []model.Capability{model.CapPrivateData}},
		{ID: "mcp:net", Kind: model.AssetMCPServer, Adapter: "cursor", Name: "remote-mcp", Path: ".cursor/mcp.json", TrustLevel: model.TrustRemote, Capabilities: []model.Capability{model.CapUntrustedInput, model.CapPrivateData, model.CapExfiltration}},
	}
	out := Analyze(assets, nil)
	if out.Graph.Metrics.TrustBoundaryCrossings == 0 {
		t.Fatalf("expected >=1 trust boundary crossing in attack graph, got 0")
	}
	if len(out.TrifectaPaths) > 0 && len(out.Graph.Metrics.TopEdgeImpacts) == 0 {
		t.Fatalf("expected non-empty counterfactual TopEdgeImpacts when TrifectaPaths > 0")
	}
}
