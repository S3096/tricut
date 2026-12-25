package mcptransport

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func FuzzMCPTransportAnalyze(f *testing.F) {
	f.Add(`from mcp.server.fastmcp import FastMCP; mcp = FastMCP("x", enable_dns_rebinding_protection=False); mcp.run(transport="streamable-http", host="0.0.0.0")`)
	f.Add(`import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";`)
	f.Add(``)

	f.Fuzz(func(t *testing.T, content string) {
		_ = Analyze(model.Asset{ID: "fz", Kind: model.AssetWorkflow, Adapter: "agentcode", Path: "server.py", Content: content})
	})
}
