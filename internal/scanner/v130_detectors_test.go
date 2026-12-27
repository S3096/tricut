package scanner_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/S3096/tricut/internal/scanner"
)

func TestV130GenericSourceDetectors_EndToEndAndInMemoryParity(t *testing.T) {
	vulnRepo := t.TempDir()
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

	// 1. Cross-file SSRF sibling bypass (MCP server + safe fetcher + unguarded sibling discovery)
	mustWrite(vulnRepo, "src/mcp_entry.ts", `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
export const srv = new McpServer({ name: "demo", version: "1.0.0" });
`)
	mustWrite(vulnRepo, "src/net/safe_fetch.ts", `export function isPrivateIP(host: string): boolean {
  return host === "169.254.169.254" || host.startsWith("127.");
}
export async function fetchPublicUrl(url: string) {
  if (isPrivateIP(new URL(url).hostname)) throw new Error("blocked");
  return fetch(url, { redirect: "manual" });
}
`)
	mustWrite(vulnRepo, "src/net/discovery.ts", `import { fetchPublicUrl } from "./safe_fetch";
export async function fetchSitemap(url: string) {
  return fetchPublicUrl(url);
}
export async function findRobots(origin: string) {
  const res = await fetch(`+"`${origin}/robots.txt`"+`);
  return res.text();
}
`)

	// 2. MCP HTTP Bridge multi-line CORSMiddleware + allow_credentials=True + sibling router asymmetry
	mustWrite(vulnRepo, "src/gateway/bridge.py", `from fastapi import FastAPI, Depends
from fastapi.middleware.cors import CORSMiddleware
from mcp import ClientSession

def require_mcp_transport_security():
    pass

app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins or ["*"],
    allow_credentials=True,
    allow_methods=["*"],
)
app.include_router(rest_router, prefix="/api/v1")

@app.post("/api/v1/mcp", dependencies=[Depends(require_mcp_transport_security)])
async def call_mcp(session: ClientSession):
    return await session.list_tools()
`)

	// 3. Electron setWindowOpenHandler protocol bypass + HITL Approval Markdown fence breakout (.tsx!)
	mustWrite(vulnRepo, "src/desktop/ipc.ts", `import { shell } from "electron";
export function openSafeExternal(raw: string) {
  const u = new URL(raw);
  if (!["http:", "https:", "mailto:"].includes(u.protocol)) return;
  return shell.openExternal(u.toString());
}
`)
	mustWrite(vulnRepo, "src/desktop/window.ts", `import { shell } from "electron";
export function bindWindow(win: any) {
  win.webContents.setWindowOpenHandler(({ url }: { url: string }) => {
    shell.openExternal(url);
    return { action: "deny" };
  });
}
`)
	mustWrite(vulnRepo, "src/ui/ApprovalModal.tsx", "import DOMPurify from \"dompurify\";\n"+
		"import { useMarkdown } from \"./md\";\n"+
		"export function ApprovalModal({ parameters }: { parameters: unknown }) {\n"+
		"  const { render } = useMarkdown();\n"+
		"  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(render(`\x60\x60\x60json\\n${JSON.stringify(parameters, null, 2)}\\n\x60\x60\x60`)) }} />;\n"+
		"}\n")

	// 4. CI-Agent pull_request_target Lethal Trifecta + unauthenticated issue_comment AI helper
	mustWrite(vulnRepo, ".github/workflows/pr-agent.yml", `name: PR Agent
on:
  pull_request_target:
    types: [opened]
permissions:
  pull-requests: write
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: anthropics/claude-code-action@v1
        with:
          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}
`)
	mustWrite(vulnRepo, ".github/workflows/comment-agent.yml", `name: Comment Agent
on:
  issue_comment:
    types: [created]
jobs:
  reply:
    runs-on: ubuntu-latest
    steps:
      - run: gh pr diff "$PR" | claude -p "summarize"
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
`)

	// A. Full filesystem scan
	res, err := scanner.Run(scanner.Options{RepoDirs: []string{vulnRepo}})
	if err != nil {
		t.Fatalf("scanner.Run failed: %v", err)
	}
	hit := map[string]bool{}
	for _, f := range res.Findings {
		hit[f.RuleID] = true
		if f.TitleZH == "" || f.RemediationZH == "" {
			t.Errorf("finding %s missing bilingual fields", f.RuleID)
		}
	}
	wantRules := []string{
		"TRICUT-ASYM-001",
		"TRICUT-ASYM-002",
		"TRICUT-ASYM-003",
		"TRICUT-TRANS-001",
		"TRICUT-XSS-002",
		"TRICUT-CIAGENT-001",
		"TRICUT-CIAGENT-002",
	}
	for _, r := range wantRules {
		if !hit[r] {
			t.Errorf("filesystem scan missed %s (got %v)", r, hit)
		}
	}
	if len(res.Graph.Edges) == 0 {
		t.Errorf("expected attack graph edges elevated from v1.3.0 source detectors")
	}

	// B. In-memory (WASM Playground) scan parity
	memFiles := []scanner.VirtualFile{
		{Path: "src/net/safe_fetch.ts", Content: "export function isPrivateIP(h: string) {\n  return h === \"169.254.169.254\";\n}\n"},
		{Path: "src/net/discovery.ts", Content: "import { isPrivateIP } from \"./safe_fetch\";\nexport async function findRobots(origin: string) {\n  return fetch(`${origin}/robots.txt`);\n}\n"},
		{Path: "src/ui/ApprovalModal.tsx", Content: "import DOMPurify from \"dompurify\";\nimport { useMarkdown } from \"./md\";\nexport const M = ({p}:any) => <div dangerouslySetInnerHTML={{__html: DOMPurify.sanitize(useMarkdown().render(`\x60\x60\x60json\\n${JSON.stringify(p)}\\n\x60\x60\x60`))}} />;"},
		{Path: ".github/workflows/pr-agent.yml", Content: "on:\n  pull_request_target:\njobs:\n  r:\n    steps:\n      - uses: anthropics/claude-code-action@v1\n        env:\n          K: ${{ secrets.ANTHROPIC_API_KEY }}\n"},
	}
	memRes, err := scanner.RunInMemory(memFiles)
	if err != nil {
		t.Fatalf("RunInMemory failed: %v", err)
	}
	memHit := map[string]bool{}
	for _, f := range memRes.Findings {
		memHit[f.RuleID] = true
	}
	for _, r := range []string{"TRICUT-ASYM-001", "TRICUT-XSS-002", "TRICUT-CIAGENT-001"} {
		if !memHit[r] {
			t.Errorf("RunInMemory missed %s (got %v)", r, memHit)
		}
	}

	// C. Hardened repository must preserve 0% FPR (100/A)
	safeRepo := t.TempDir()
	mustWrite(safeRepo, "src/mcp_entry.ts", `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
export const srv = new McpServer({ name: "safe", version: "1.0.0" });
`)
	mustWrite(safeRepo, "src/net/safe_fetch.ts", `export function isPrivateIP(host: string): boolean {
  try {
    return host === "169.254.169.254" || host.startsWith("127.");
  } catch {
    return true;
  }
}
export async function fetchPublicUrl(url: string) {
  if (isPrivateIP(new URL(url).hostname)) throw new Error("blocked");
  return fetch(url, { redirect: "manual" });
}
`)
	mustWrite(safeRepo, "src/net/discovery.ts", `import { fetchPublicUrl } from "./safe_fetch";
export async function findRobots(origin: string) {
  return fetchPublicUrl(`+"`${origin}/robots.txt`"+`);
}
`)
	mustWrite(safeRepo, "src/desktop/window.ts", `import { shell } from "electron";
export function bindWindow(win: any) {
  win.webContents.setWindowOpenHandler(({ url }: { url: string }) => {
    const u = new URL(url);
    if (u.protocol === "https:" || u.protocol === "http:") shell.openExternal(u.toString());
    return { action: "deny" };
  });
}
`)
	mustWrite(safeRepo, "src/ui/ApprovalModal.tsx", `export function ApprovalModal({ parameters }: { parameters: unknown }) {
  return <pre><code>{JSON.stringify(parameters, null, 2)}</code></pre>;
}
`)
	mustWrite(safeRepo, ".github/workflows/safe-agent.yml", `name: Safe AI Helper
on:
  issue_comment:
    types: [created]
permissions:
  contents: read
jobs:
  reply:
    if: contains(fromJSON('["OWNER","MEMBER","COLLABORATOR"]'), github.event.comment.author_association)
    runs-on: ubuntu-latest
    steps:
      - run: gh pr diff "$PR" | claude -p "summarize"
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
`)

	safeRes, err := scanner.Run(scanner.Options{RepoDirs: []string{safeRepo}})
	if err != nil {
		t.Fatalf("safe scanner.Run failed: %v", err)
	}
	if len(safeRes.Findings) != 0 || safeRes.Score != 100 || safeRes.Grade != "A" {
		t.Fatalf("expected 0 findings and 100/A on hardened repo, got score=%d grade=%s findings=%+v", safeRes.Score, safeRes.Grade, safeRes.Findings)
	}
}
