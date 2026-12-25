package mcptransport

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestAnalyze_DetectsAllTransportVulns(t *testing.T) {
	asset := model.Asset{
		ID:      "agentcode:mcp_http.py",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "mcp_http.py",
		Content: `from mcp.server.fastmcp import FastMCP
from fastapi.middleware.cors import CORSMiddleware

mcp = FastMCP("corp-tools", enable_dns_rebinding_protection=False)
app = mcp.streamable_http_app()
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)
session_id_generator = lambda: "static-session"
mcp.run(transport="streamable-http", host="0.0.0.0", port=8080)
`,
	}
	findings := Analyze(asset)
	got := map[string]bool{}
	for _, f := range findings {
		got[f.RuleID] = true
	}
	for _, want := range []string{"TRICUT-TRANS-001", "TRICUT-TRANS-002", "TRICUT-TRANS-003"} {
		if !got[want] {
			t.Fatalf("expected %s, got %+v", want, findings)
		}
	}
}

func TestAnalyze_DetectsTypeScriptSessionFixation(t *testing.T) {
	asset := model.Asset{
		ID:      "agentcode:server.ts",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "server.ts",
		Content: `import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
const transport = new StreamableHTTPServerTransport({
  sessionIdGenerator: () => "fixed-id-123",
});
app.use(cors({ origin: true, credentials: true }));
app.listen(3000, "0.0.0.0");
`,
	}
	findings := Analyze(asset)
	if len(findings) != 3 {
		t.Fatalf("expected 3 findings, got %d: %+v", len(findings), findings)
	}
}

func TestAnalyze_CleanHardenedMCPHTTPZeroFP(t *testing.T) {
	asset := model.Asset{
		ID:      "agentcode:safe_mcp.py",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "safe_mcp.py",
		Content: `from mcp.server.fastmcp import FastMCP
from fastapi.middleware.cors import CORSMiddleware
import secrets

mcp = FastMCP("safe-tools", enable_dns_rebinding_protection=True)
app = mcp.streamable_http_app()
app.add_middleware(CORSMiddleware, allow_origins=["http://127.0.0.1:3000"], allow_credentials=False)
session_id_generator = lambda: secrets.token_urlsafe(32)
# Authenticated remote server with BearerAuth middleware
auth_middleware = BearerAuth()
mcp.run(transport="streamable-http", host="127.0.0.1", port=8080)
`,
	}
	if findings := Analyze(asset); len(findings) != 0 {
		t.Fatalf("expected 0 findings on hardened MCP HTTP server, got %+v", findings)
	}
}

func TestAnalyze_NonMCPFastAPIZeroFP(t *testing.T) {
	asset := model.Asset{
		ID:      "workflow:web.py",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "web.py",
		Content: `from fastapi import FastAPI
app = FastAPI()
# Unrelated web app without MCP context
uvicorn.run(app, host="0.0.0.0", port=8000)
`,
	}
	if findings := Analyze(asset); len(findings) != 0 {
		t.Fatalf("expected 0 findings without MCP transport context, got %+v", findings)
	}
}
