package supplychain

import (
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestTyposquatDetectionAndZeroFPR(t *testing.T) {
	// 1. Homoglyph impostor scope + transposed unscoped package MUST be caught.
	bad := model.Asset{
		ID:      "mcp:typo",
		Kind:    model.AssetMCPServer,
		Adapter: "ide-extras",
		Path:    ".trae/mcp.json",
		Content: `{"command":"npx","args":["-y","@modelcontextprotoc0l/server-filesystem@1.0.0"]}
npx -y fastmpc`,
	}
	got := Analyze(bad)
	if len(got) != 2 {
		t.Fatalf("expected 2 TRICUT-SUPPLY-001 findings, got %d: %+v", len(got), got)
	}
	if !strings.Contains(got[0].Evidence, "@modelcontextprotocol/server-filesystem") {
		t.Fatalf("unexpected evidence: %q", got[0].Evidence)
	}

	// 2. Official packages (including pinned versions, valid siblings, and Markdown trailing punctuation) MUST yield 0 findings.
	good := model.Asset{
		ID:      "mcp:clean",
		Kind:    model.AssetMCPServer,
		Adapter: "cursor",
		Path:    ".cursor/mcp.json",
		Content: `{"command":"npx","args":["@modelcontextprotocol/server-filesystem@1.4.2","@modelcontextprotocol/server-everything@1.0.0","@anthropic-ai/claude-code"]}
uvx fastmcp
pip install langchain_community pydantic_ai
See @modelcontextprotocol/inspector- and @modelcontextprotocol/server-everything. in docs.`,
	}
	if fp := Analyze(good); len(fp) != 0 {
		t.Fatalf("expected 0 false positives on official packages, got %+v", fp)
	}
}
