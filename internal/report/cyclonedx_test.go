package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestRenderCycloneDXIncludesPURLsAndDependencyGraph(t *testing.T) {
	res := model.ScanResult{
		ToolVersion: "1.1.0",
		Score:       72,
		Grade:       "C",
		Assets: []model.Asset{
			{
				ID:         "mcp:fs",
				Kind:       model.AssetMCPServer,
				Adapter:    "claudecode",
				Name:       "filesystem",
				Path:       ".mcp.json",
				TrustLevel: model.TrustUntrusted,
				RawHash:    "deadbeef",
				Content:    `{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem@1.0.0","."],"py":"uvx fastmcp==0.4.1"}`,
			},
		},
		Graph: model.AttackGraph{
			Edges: []model.GraphEdge{
				{ID: "e1", From: "agent:claude", To: "mcp:fs", Relation: "invokes"},
			},
		},
	}

	raw, err := RenderCycloneDX(res)
	if err != nil {
		t.Fatalf("RenderCycloneDX failed: %v", err)
	}
	s := string(raw)
	if !strings.Contains(s, "pkg:npm/%40modelcontextprotocol/server-filesystem@1.0.0") {
		t.Fatalf("expected scoped npm PURL in CycloneDX output:\n%s", s)
	}
	if !strings.Contains(s, "pkg:pypi/fastmcp@0.4.1") {
		t.Fatalf("expected pypi PURL in CycloneDX output:\n%s", s)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid CycloneDX JSON: %v", err)
	}
	deps, ok := doc["dependencies"].([]any)
	if !ok || len(deps) < 2 {
		t.Fatalf("expected dependencies graph with >= 2 nodes, got %+v", doc["dependencies"])
	}
}
