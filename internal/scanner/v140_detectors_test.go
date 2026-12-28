package scanner_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/S3096/tricut/internal/scanner"
)

func TestV140GenericDetectorsAndRealWorldFPFixes(t *testing.T) {
	mustWrite := func(root, rel, body string) {
		t.Helper()
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Vulnerable synthetic repo covering all 5 new Batch 3 generic patterns
	vulnRepo := t.TempDir()
	mustWrite(vulnRepo, "src/mcp/scraper_tool.py", `from mcp.server.fastmcp import FastMCP
mcp = FastMCP("scraper")
session.block_private_ips = True

@mcp.tool()
def fetch_doc(url: str, follow_redirects: str = "safe"):
    return client.get(url, follow_redirects=follow_redirects)
`)
	mustWrite(vulnRepo, "src/net/ssrf_guard.py", `def validate_public_url(u: str) -> bool:
    return "169.254.169.254" not in u
`)
	mustWrite(vulnRepo, "src/ws/mcp_connector.py", `from urllib.parse import urlsplit
def restrict_mcp_configs(mcp_configs: list):
    return [c for c in mcp_configs if urlsplit(c.get("connection_url", "")).scheme in {"http", "https"}]
`)
	mustWrite(vulnRepo, "src/mcp/stdio_launcher.py", `from pathlib import Path
from mcp import StdioServerParameters
ALLOWED_COMMANDS = {"npx", "uvx", "python3"}
def make_stdio(cfg: dict):
    if Path(cfg["command"]).name not in ALLOWED_COMMANDS:
        raise ValueError("denied")
    return StdioServerParameters(command=cfg["command"], args=cfg.get("args", []), env=cfg.get("env"))
`)
	mustWrite(vulnRepo, "src/sandbox/ast_eval.py", `import ast
SAFE_BUILTINS = {"len": len, "getattr": getattr, "type": type}
def run_safe(code: str, unsafe_mode: bool = False):
    import_white_list = {"math"}
    tree = ast.parse(code)
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            return getattr(object(), node.attr)
    return import_white_list
`)
	mustWrite(vulnRepo, "src/ui/PreviewFrame.tsx", `export const Frame = () => <iframe sandbox="allow-scripts allow-popups" srcDoc="" />;`)
	mustWrite(vulnRepo, "src/main/window.ts", `import { shell } from "electron";
export function init(win: any) {
  win.webContents.setWindowOpenHandler(({ url }: { url: string }) => {
    shell.openExternal(url);
    return { action: "deny" };
  });
}
`)

	res, err := scanner.Run(scanner.Options{RepoDirs: []string{vulnRepo}})
	if err != nil {
		t.Fatalf("scanner.Run failed: %v", err)
	}
	hit := map[string]bool{}
	for _, f := range res.Findings {
		hit[f.RuleID] = true
		if f.TitleZH == "" || f.RemediationZH == "" {
			t.Errorf("finding %s missing bilingual text", f.RuleID)
		}
	}
	for _, want := range []string{"TRICUT-ASYM-003", "TRICUT-ASYM-004", "TRICUT-ASYM-005", "TRICUT-ASYM-006", "TRICUT-SANDBOX-001"} {
		if !hit[want] {
			t.Errorf("expected %s in full scan, got %v", want, hit)
		}
	}

	// 2. Hardened repo exercising ALL 5 real-world FP fixes -> MUST score 100/A with 0 findings!
	safeRepo := t.TempDir()
	mustWrite(safeRepo, "backend/net_guard.py", `from mcp.server.fastmcp import FastMCP
mcp = FastMCP("safe")
def validate_public_url(u: str) -> bool:
    return "169.254.169.254" not in u
`)
	mustWrite(safeRepo, "ui/client.ts", `const API_BASE = "https://api.example.com";
const requests = new Map<string, AbortController>();
export const h = { async fetch(req: Request) { return req; } };
export async function ping(id: string) {
  requests.get(id)?.abort();
  await fetch("/api/v1/ping");
  return fetch(` + "`${API_BASE}/health`" + `);
}
`)
	mustWrite(safeRepo, "desktop/window.ts", `import { shell } from "electron";
export function init(win: any) {
  win.webContents.setWindowOpenHandler(({ url }: { url: string }) => {
    const allowed = parseSafeUrl(url);
    if (allowed) void shell.openExternal(allowed);
    return { action: "deny" };
  });
}
`)
	mustWrite(safeRepo, "oauth/metadata.ts", `/**
 * Note: browsers reject Access-Control-Allow-Origin: * with credentials.
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
export function serveMeta(req: any, res: any) {
  if (req.url === "/.well-known/oauth-protected-resource") {
    res.setHeader("Access-Control-Allow-Origin", "*");
  }
}
export const _m = McpServer;
`)
	mustWrite(safeRepo, "resources/cdn/vendor.min.js", `function x(){ return new Function("return 1"); }`)
	mustWrite(safeRepo, ".github/workflows/post-merge.yml", `name: Post Merge
on:
  pull_request_target:
    types: [closed]
jobs:
  release:
    if: github.event.pull_request.merged == true
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@0123456789abcdef0123456789abcdef01234567
        with:
          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}
`)

	safeRes, err := scanner.Run(scanner.Options{RepoDirs: []string{safeRepo}})
	if err != nil {
		t.Fatalf("safe scanner.Run failed: %v", err)
	}
	if len(safeRes.Findings) != 0 || safeRes.Score != 100 || safeRes.Grade != "A" {
		t.Fatalf("expected 0 findings and 100/A on FP-regression repo, got score=%d grade=%s findings=%+v", safeRes.Score, safeRes.Grade, safeRes.Findings)
	}
}
