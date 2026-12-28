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

func TestAnalyze_DetectsMultiLineCORSFallbackAndBridgeGateway(t *testing.T) {
	// Multi-line Python CORSMiddleware with `cors_allow_origins or ["*"]` and `allow_credentials=True`
	// on an MCP OpenAPI/HTTP bridge using ClientSession + stdio_client.
	bridge := model.Asset{
		ID:      "agentcode:proxy_main.py",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "src/proxy_main.py",
		Content: `from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from mcp import ClientSession, StdioServerParameters

def create_app(cors_allow_origins=None):
    app = FastAPI()
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_allow_origins or ["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    return app
`,
	}
	findings := Analyze(bridge)
	if len(findings) != 1 || findings[0].RuleID != "TRICUT-TRANS-001" {
		t.Fatalf("expected TRICUT-TRANS-001 on multi-line CORSMiddleware fallback, got %+v", findings)
	}

	// Variable default `cors_allow_origins = ["*"]` passed into CORSMiddleware with credentials=True
	varDefault := model.Asset{
		ID:      "agentcode:proxy_var.py",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "src/proxy_var.py",
		Content: `from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from mcp import ClientSession

cors_allow_origins = ["*"]
app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_allow_origins,
    allow_credentials=True,
)
`,
	}
	if got := Analyze(varDefault); len(got) != 1 || got[0].RuleID != "TRICUT-TRANS-001" {
		t.Fatalf("expected TRICUT-TRANS-001 on default wildcard variable, got %+v", got)
	}

	// TRICUT-TRANS-004: Wildcard CORS without credentials on an unguarded MCP REST tool gateway
	restBridge := model.Asset{
		ID:      "agentcode:rest_gateway.py",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "src/rest_gateway.py",
		Content: `from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from mcp import ClientSession

app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
)

@app.post("/api/v1/tools/call")
async def call_mcp_tool(session: ClientSession, name: str):
    return await session.call_tool(name, {})
`,
	}
	if got := Analyze(restBridge); len(got) != 1 || got[0].RuleID != "TRICUT-TRANS-004" {
		t.Fatalf("expected TRICUT-TRANS-004 on wildcard CORS REST MCP bridge, got %+v", got)
	}

	// Hardened bridge with explicit origin allowlist & no wildcard must stay 0% FP
	safeBridge := model.Asset{
		ID:      "agentcode:safe_bridge.py",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "src/safe_bridge.py",
		Content: `from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from mcp import ClientSession

# Note: never use allow_origins=["*"] with allow_credentials=True
app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:3000"],
    allow_credentials=False,
)

@app.post("/api/v1/tools/call")
async def call_mcp_tool(session: ClientSession, name: str):
    return await session.call_tool(name, {})
`,
	}
	if got := Analyze(safeBridge); len(got) != 0 {
		t.Fatalf("expected 0 findings on hardened bridge, got %+v", got)
	}

	// Multi-line Python Annotated[...] wildcard default + dotted fallback (`settings.origins or ["*"]`)
	annotated := model.Asset{
		ID:      "agentcode:cli_bridge.py",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "src/cli_bridge.py",
		Content: `from typing import Annotated, List, Optional
import typer
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from mcp import ClientSession

def run_server(
    cors_allow_origins: Annotated[
        Optional[List[str]],
        typer.Option("--cors-allow-origins", help="CORS allowed origins"),
    ] = ["*"],
):
    app = FastAPI()
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_allow_origins,
        allow_credentials=True,
    )
    return app
`,
	}
	if got := Analyze(annotated); len(got) != 1 || got[0].RuleID != "TRICUT-TRANS-001" {
		t.Fatalf("expected TRICUT-TRANS-001 on multi-line Annotated wildcard default, got %+v", got)
	}

	// FP 4: enable_dns_rebinding_protection=False scoped to 0.0.0.0 branch (while localhost enables True) OR with mandatory BearerAuth (no cookies) -> 0% FP
	scopedBranch := model.Asset{
		ID:      "agentcode:scoped_rebind.py",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "src/scoped_rebind.py",
		Content: `from mcp.server.fastmcp import FastMCP
def make_security(host: str):
    if host in ("0.0.0.0", "::"):
        return TransportSecuritySettings(enable_dns_rebinding_protection=False)
    return TransportSecuritySettings(enable_dns_rebinding_protection=True)
`,
	}
	if got := Analyze(scopedBranch); len(got) != 0 {
		t.Fatalf("expected 0 findings on 0.0.0.0-only rebind branch, got %+v", got)
	}

	bearerOnly := model.Asset{
		ID:      "agentcode:bearer_mcp.py",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "src/bearer_mcp.py",
		Content: `from mcp.server.fastmcp import FastMCP
auth = BearerAuth()
mcp = FastMCP("authed", enable_dns_rebinding_protection=False)
`,
	}
	if got := Analyze(bearerOnly); len(got) != 0 {
		t.Fatalf("expected 0 findings when mandatory cookie-free BearerAuth guards MCP, got %+v", got)
	}
}

func TestAnalyze_DetectsOAuth21DCRRedirectSchemeXSS(t *testing.T) {
	dcrAnyURL := model.Asset{
		ID:      "agentcode:oauth/dcr.py",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "src/oauth/dcr.py",
		Content: `from pydantic import BaseModel, AnyUrl
class ClientRegisterRequest(BaseModel):
    client_name: str
    redirect_uris: list[AnyUrl]
`,
	}
	if got := Analyze(dcrAnyURL); len(got) != 1 || got[0].RuleID != "TRICUT-TRANS-005" {
		t.Fatalf("expected TRICUT-TRANS-005 on AnyUrl redirect_uris without scheme guard, got %+v", got)
	}

	spaSink := model.Asset{
		ID:      "agentcode:oauth/consent.ts",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "web/oauth/consent.ts",
		Content: `export function finishConsent(resp: { redirect_url: string }) {
  window.location.replace(resp.redirect_url);
}
`,
	}
	if got := Analyze(spaSink); len(got) != 1 || got[0].RuleID != "TRICUT-TRANS-005" {
		t.Fatalf("expected TRICUT-TRANS-005 on unvalidated window.location.replace(redirect_url), got %+v", got)
	}

	safeDCR := model.Asset{
		ID:      "agentcode:oauth/dcr_safe.py",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "src/oauth/dcr_safe.py",
		Content: `from pydantic import BaseModel, AnyHttpUrl
class ClientRegisterRequest(BaseModel):
    client_name: str
    redirect_uris: list[AnyHttpUrl]
`,
	}
	if got := Analyze(safeDCR); len(got) != 0 {
		t.Fatalf("expected 0 findings on AnyHttpUrl redirect_uris, got %+v", got)
	}
}
