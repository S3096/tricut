package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestRenderCycloneDX_EnrichesManifestPURLsAndDependencyGraph(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"dependencies":{"@modelcontextprotocol/sdk":"^1.12.0","zod":"3.24.0"}}`), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("fastmcp==2.1.0\nlangchain-core>=0.3.20\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/agent\n\ngo 1.24\n\nrequire github.com/mark3labs/mcp-go v0.20.0\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte("[package]\nname = \"agent\"\n\n[dependencies]\nrmcp = \"0.2.1\"\n"), 0o644)

	res := model.ScanResult{
		ToolVersion: "4.0.0",
		Targets:     []string{dir},
		Assets: []model.Asset{
			{ID: "agent:workspace", Kind: model.AssetAgent, Adapter: "claudecode", Name: "Workspace Agent", Scope: "repo", Path: dir},
		},
	}
	res.Finalize()

	raw, err := RenderCycloneDX(res)
	if err != nil {
		t.Fatalf("RenderCycloneDX error: %v", err)
	}
	s := string(raw)
	for _, wantPURL := range []string{
		"pkg:npm/%40modelcontextprotocol/sdk@1.12.0",
		"pkg:npm/zod@3.24.0",
		"pkg:pypi/fastmcp@2.1.0",
		"pkg:golang/github.com/mark3labs/mcp-go@v0.20.0",
		"pkg:cargo/rmcp@0.2.1",
	} {
		if !strings.Contains(s, wantPURL) {
			t.Fatalf("expected PURL %s in CycloneDX output, got:\n%s", wantPURL, s)
		}
	}

	var parsed struct {
		Dependencies []struct {
			Ref       string   `json:"ref"`
			DependsOn []string `json:"dependsOn"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal BOM: %v", err)
	}
	foundAgentEdge := false
	for _, d := range parsed.Dependencies {
		if d.Ref == "agent:workspace" && len(d.DependsOn) >= 5 {
			foundAgentEdge = true
		}
	}
	if !foundAgentEdge {
		t.Fatalf("expected agent:workspace dependency edge linking manifest PURLs, got %+v", parsed.Dependencies)
	}
}
