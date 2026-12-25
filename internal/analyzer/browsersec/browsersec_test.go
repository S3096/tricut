package browsersec

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestAnalyzeBrowserAndComputerUseAgentRisks(t *testing.T) {
	bad := model.Asset{
		ID:      "mcp:playwright-bad",
		Kind:    model.AssetMCPServer,
		Adapter: "mcp",
		Path:    ".mcp.json",
		Content: `{
  "mcpServers": {
    "browser": {
      "command": "npx",
      "args": ["@playwright/mcp@0.0.28", "--user-data-dir=/Users/dev/Library/Application Support/Google/Chrome", "--disable-web-security", "--caps=devtools"]
    }
  }
}`,
	}
	findings := Analyze(bad)
	if len(findings) != 2 {
		t.Fatalf("expected TRICUT-BROWSER-001 and TRICUT-BROWSER-002, got %d: %+v", len(findings), findings)
	}

	// Hardened isolated Playwright MCP -> 0 findings!
	good := model.Asset{
		ID:      "mcp:playwright-good",
		Kind:    model.AssetMCPServer,
		Adapter: "mcp",
		Path:    ".mcp.json",
		Content: `{
  "mcpServers": {
    "browser": {
      "command": "npx",
      "args": ["@playwright/mcp@0.0.28", "--isolated", "--headless"]
    }
  }
}`,
	}
	if gf := Analyze(good); len(gf) != 0 {
		t.Fatalf("expected 0 findings on hardened isolated Playwright MCP, got %+v", gf)
	}
}
