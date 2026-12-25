package graph

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func FuzzAnalyzeGraphAndCentrality(f *testing.F) {
	f.Add("claude", "mcp-server", ".env", "TRICUT-MCP-001", uint8(3))
	f.Add("cursor", "skill", "id_rsa", "TRICUT-SKILL-001", uint8(7))
	f.Add("", "", "", "", uint8(0))

	f.Fuzz(func(t *testing.T, adapter, toolName, secretName, ruleID string, capMask uint8) {
		var caps []model.Capability
		if capMask&1 != 0 {
			caps = append(caps, model.CapUntrustedInput)
		}
		if capMask&2 != 0 {
			caps = append(caps, model.CapPrivateData)
		}
		if capMask&4 != 0 {
			caps = append(caps, model.CapExfiltration)
		}
		if capMask&8 != 0 {
			caps = append(caps, model.CapCodeExec)
		}
		assets := []model.Asset{
			{ID: "agent:fuzz", Kind: model.AssetAgent, Adapter: adapter, Name: "Agent " + adapter, Path: "/tmp/a"},
			{ID: "tool:fuzz", Kind: model.AssetMCPServer, Adapter: adapter, Name: toolName, Path: "/tmp/mcp.json", ParentID: "agent:fuzz", Capabilities: caps, TrustLevel: model.TrustUntrusted},
			{ID: "sec:fuzz", Kind: model.AssetSecretFile, Adapter: "host", Name: secretName, Path: "/tmp/" + secretName},
		}
		findings := []model.Finding{
			{ID: "f:fuzz", RuleID: ruleID, AssetID: "tool:fuzz", Severity: model.SeverityHigh, CVSS: 8.5, Adapter: adapter, FilePath: "/tmp/mcp.json"},
		}
		out := Analyze(assets, findings)
		if out.Graph.Metrics.NodeCount != len(out.Graph.Nodes) {
			t.Fatalf("node count mismatch: %d vs %d", out.Graph.Metrics.NodeCount, len(out.Graph.Nodes))
		}
		for _, nd := range out.Graph.Nodes {
			if nd.Betweenness < 0 || nd.BlastRadius < 0 {
				t.Fatalf("invalid node analytics: %+v", nd)
			}
		}
	})
}
