package guardaudit

import (
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestAnalyzeAssets_SSRFSiblingBypassAndZeroFP(t *testing.T) {
	// Cross-file synthetic repo: net_guard.ts establishes an SSRF guard,
	// crawler.ts imports it in one function yet calls raw fetch() in a sibling function.
	guardFile := model.Asset{
		ID:      "agentcode:src/net_guard.ts",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/tmp/synth-repo-a/src/net_guard.ts",
		Metadata: map[string]any{
			"repo_root": "/tmp/synth-repo-a",
		},
		Content: `export function isPrivateAddress(ip: string): boolean {
  return ip.startsWith("127.") || ip === "169.254.169.254";
}
export async function fetchPublicUrl(target: string): Promise<Response> {
  if (isPrivateAddress(new URL(target).hostname)) {
    throw new Error("blocked");
  }
  return fetch(target, { redirect: "manual" });
}
`,
	}

	vulnSibling := model.Asset{
		ID:      "agentcode:src/crawler.ts",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/tmp/synth-repo-a/src/crawler.ts",
		Metadata: map[string]any{
			"repo_root": "/tmp/synth-repo-a",
		},
		Content: `import { fetchPublicUrl } from "./net_guard";

export async function fetchDocument(url: string) {
  return fetchPublicUrl(url);
}

export async function fetchRobots(origin: string) {
  const res = await fetch(` + "`${origin}/robots.txt`" + `);
  return res.text();
}
`,
	}

	findings := AnalyzeAssets([]model.Asset{guardFile, vulnSibling})
	if len(findings) != 1 || findings[0].RuleID != "TRICUT-ASYM-001" {
		t.Fatalf("expected exactly 1 TRICUT-ASYM-001 on crawler.ts, got %+v", findings)
	}
	if !strings.HasSuffix(findings[0].FilePath, "crawler.ts") {
		t.Fatalf("expected finding on crawler.ts, got %s", findings[0].FilePath)
	}
	if findings[0].Line != 8 {
		t.Fatalf("expected exact line 8 for raw fetch, got %d", findings[0].Line)
	}
	if findings[0].TitleZH == "" || findings[0].RemediationZH == "" {
		t.Fatalf("missing bilingual metadata: %+v", findings[0])
	}

	// Hardened sibling: routes both functions through fetchPublicUrl AND uses db.fetch() custom method.
	safeSibling := model.Asset{
		ID:      "agentcode:src/crawler_safe.ts",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/tmp/synth-repo-a/src/crawler_safe.ts",
		Metadata: map[string]any{
			"repo_root": "/tmp/synth-repo-a",
		},
		Content: `import { fetchPublicUrl } from "./net_guard";

export async function fetchRobots(origin: string) {
  const res = await fetchPublicUrl(` + "`${origin}/robots.txt`" + `);
  return res.text();
}

export async function loadCache(cache: any, key: string) {
  return cache.fetch(key);
}

export async function checkStaticHealth() {
  return fetch("https://status.example.com/health");
}
`,
	}
	if got := AnalyzeAssets([]model.Asset{guardFile, safeSibling}); len(got) != 0 {
		t.Fatalf("expected 0 findings on hardened sibling + custom cache.fetch + static URL, got %+v", got)
	}
}

func TestAnalyzeAssets_SSRFFailOpenMetadataGuard(t *testing.T) {
	vuln := model.Asset{
		ID:      "agentcode:src/mcp_http.ts",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/tmp/synth-repo-b/src/mcp_http.ts",
		Content: `const BLOCKED = new Set(["169.254.169.254", "metadata.google.internal"]);

function isBlockedMetadataHost(rawUrl: string): boolean {
  try {
    const host = new URL(rawUrl).hostname.toLowerCase();
    return BLOCKED.has(host);
  } catch {
    return false;
  }
}
`,
	}
	got := AnalyzeAssets([]model.Asset{vuln})
	if len(got) != 1 || got[0].RuleID != "TRICUT-ASYM-001" {
		t.Fatalf("expected fail-open TRICUT-ASYM-001, got %+v", got)
	}

	// Fail-closed version must yield 0 findings.
	safe := model.Asset{
		ID:      "agentcode:src/mcp_http_safe.ts",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/tmp/synth-repo-b/src/mcp_http_safe.ts",
		Content: `const BLOCKED = new Set(["169.254.169.254", "metadata.google.internal"]);

function isBlockedMetadataHost(rawUrl: string): boolean {
  try {
    const host = new URL(rawUrl).hostname.toLowerCase();
    return BLOCKED.has(host);
  } catch {
    return true;
  }
}
`,
	}
	if safeGot := AnalyzeAssets([]model.Asset{safe}); len(safeGot) != 0 {
		t.Fatalf("expected 0 findings on fail-closed metadata guard, got %+v", safeGot)
	}
}

func TestAnalyzeAssets_MCPTransportGuardAsymmetry(t *testing.T) {
	vuln := model.Asset{
		ID:      "agentcode:src/gateway/app.py",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/tmp/synth-gw/src/gateway/app.py",
		Content: `from fastapi import FastAPI, Depends
from fastapi.middleware.cors import CORSMiddleware

def require_mcp_transport_security():
    pass

app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
)
app.include_router(tools_router, prefix="/api/v1")

@app.post("/api/v1/mcp", dependencies=[Depends(require_mcp_transport_security)])
def mcp_endpoint():
    return {"ok": True}
`,
	}
	got := AnalyzeAssets([]model.Asset{vuln})
	if len(got) != 1 || got[0].RuleID != "TRICUT-ASYM-002" {
		t.Fatalf("expected TRICUT-ASYM-002 on unprotected sibling router, got %+v", got)
	}

	// Hardened: router attaches transport security AND CORS restricts origins.
	safe := model.Asset{
		ID:      "agentcode:src/gateway/app_safe.py",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/tmp/synth-gw/src/gateway/app_safe.py",
		Content: `from fastapi import FastAPI, Depends
from fastapi.middleware.cors import CORSMiddleware

def require_mcp_transport_security():
    pass

app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:3000"],
    allow_credentials=False,
)
app.include_router(
    tools_router,
    prefix="/api/v1",
    dependencies=[Depends(require_mcp_transport_security)],
)
`,
	}
	if safeGot := AnalyzeAssets([]model.Asset{safe}); len(safeGot) != 0 {
		t.Fatalf("expected 0 findings on hardened gateway, got %+v", safeGot)
	}
}

func TestAnalyzeAssets_ElectronWindowOpenBypassAndCrossFileOracle(t *testing.T) {
	ipcGuard := model.Asset{
		ID:      "agentcode:src/main/ipc.ts",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/tmp/synth-desktop/src/main/ipc.ts",
		Metadata: map[string]any{
			"repo_root": "/tmp/synth-desktop",
		},
		Content: `import { shell } from "electron";
const ALLOWED_EXTERNAL_PROTOCOLS = new Set(["http:", "https:", "mailto:"]);
export function openSafeExternal(url: string) {
  const parsed = new URL(url);
  if (!ALLOWED_EXTERNAL_PROTOCOLS.has(parsed.protocol)) return;
  return shell.openExternal(parsed.toString());
}
`,
	}
	vulnWindow := model.Asset{
		ID:      "agentcode:src/main/window.ts",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/tmp/synth-desktop/src/main/window.ts",
		Metadata: map[string]any{
			"repo_root": "/tmp/synth-desktop",
		},
		Content: `import { shell } from "electron";
export function attachWindow(win: any) {
  win.webContents.setWindowOpenHandler(({ url }: { url: string }) => {
    shell.openExternal(url);
    return { action: "deny" };
  });
}
`,
	}
	got := AnalyzeAssets([]model.Asset{ipcGuard, vulnWindow})
	if len(got) != 1 || got[0].RuleID != "TRICUT-ASYM-003" {
		t.Fatalf("expected TRICUT-ASYM-003 on unvalidated setWindowOpenHandler, got %+v", got)
	}
	if !strings.Contains(got[0].Evidence, "ipc.ts") {
		t.Fatalf("expected cross-file sibling guard citation in evidence, got %q", got[0].Evidence)
	}

	safeWindow := model.Asset{
		ID:      "agentcode:src/main/window_safe.ts",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/tmp/synth-desktop/src/main/window_safe.ts",
		Metadata: map[string]any{
			"repo_root": "/tmp/synth-desktop",
		},
		Content: `import { openSafeExternal } from "./ipc";
export function attachWindow(win: any) {
  win.webContents.setWindowOpenHandler(({ url }: { url: string }) => {
    openSafeExternal(url);
    return { action: "deny" };
  });
}
`,
	}
	if safeGot := AnalyzeAssets([]model.Asset{ipcGuard, safeWindow}); len(safeGot) != 0 {
		t.Fatalf("expected 0 findings on safe setWindowOpenHandler, got %+v", safeGot)
	}
}

func TestAnalyzeAssets_MultiRepoIsolationZeroCrossContamination(t *testing.T) {
	// Repo A defines an SSRF guard; Repo B is a completely separate repository without an SSRF guard.
	repoAGuard := model.Asset{
		ID:       "agentcode:repoA/guard.ts",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/tmp/repo-alpha/src/guard.ts",
		Metadata: map[string]any{"repo_root": "/tmp/repo-alpha"},
		Content:  `export function isPrivateIP(h: string) { return h === "169.254.169.254"; }`,
	}
	repoBFetch := model.Asset{
		ID:       "agentcode:repoB/client.ts",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/tmp/repo-beta/src/client.ts",
		Metadata: map[string]any{"repo_root": "/tmp/repo-beta"},
		Content: `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
export async function fetchPage(u: string) {
  return fetch(u);
}
export const _s = McpServer;
`,
	}
	if got := AnalyzeAssets([]model.Asset{repoAGuard, repoBFetch}); len(got) != 0 {
		t.Fatalf("expected 0 findings across isolated repositories, got %+v", got)
	}
}

func TestAnalyzeAssets_EdgeCasesDestructuredTSAndStaticExternal(t *testing.T) {
	// 1. Destructured TS parameter + Promise<{ text: string }> return type must NOT truncate body extraction!
	guardFile := model.Asset{
		ID:       "agentcode:src/net_guard.ts",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/tmp/synth-edge/src/net_guard.ts",
		Metadata: map[string]any{"repo_root": "/tmp/synth-edge"},
		Content:  `export function isPrivateIP(h: string): boolean { return h === "169.254.169.254"; }`,
	}
	destructuredTS := model.Asset{
		ID:       "agentcode:src/crawler.ts",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/tmp/synth-edge/src/crawler.ts",
		Metadata: map[string]any{"repo_root": "/tmp/synth-edge"},
		Content: `import { isPrivateIP } from "./net_guard";
export async function fetchRobots({ origin }: { origin: string }): Promise<{ text: string }> {
  const res = await fetch(` + "`${origin}/robots.txt`" + `);
  return { text: await res.text() };
}
`,
	}
	got := AnalyzeAssets([]model.Asset{guardFile, destructuredTS})
	if len(got) != 1 || got[0].RuleID != "TRICUT-ASYM-001" {
		t.Fatalf("expected TRICUT-ASYM-001 inside destructured TS function with generic object return type, got %+v", got)
	}

	// 2. Hardcoded static https:// URL in shell.openExternal must have 0% FP.
	staticExternal := model.Asset{
		ID:      "agentcode:src/main/help.ts",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/tmp/synth-edge/src/main/help.ts",
		Content: `import { shell } from "electron";
export function attachHelp(win: any) {
  win.webContents.setWindowOpenHandler(() => {
    shell.openExternal("https://docs.example.com/help");
    return { action: "deny" };
  });
}
`,
	}
	if sgot := AnalyzeAssets([]model.Asset{staticExternal}); len(sgot) != 0 {
		t.Fatalf("expected 0 findings on static https:// shell.openExternal, got %+v", sgot)
	}

	// 3. Benign health_router alongside a protected tools_router must have 0% FP on ASYM-002.
	healthOnly := model.Asset{
		ID:      "agentcode:src/app.py",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/tmp/synth-edge/src/app.py",
		Content: `from fastapi import FastAPI, Depends
from fastapi.middleware.cors import CORSMiddleware
def require_mcp_transport_security(): pass
app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=False)
app.include_router(health_router, prefix="/health")
app.include_router(tools_router, prefix="/api/v1", dependencies=[Depends(require_mcp_transport_security)])
`,
	}
	if hgot := AnalyzeAssets([]model.Asset{healthOnly}); len(hgot) != 0 {
		t.Fatalf("expected 0 findings when only health_router omits transport security, got %+v", hgot)
	}
}

func TestAnalyzeAssets_V140NewDetectorsAndAllFPFixes(t *testing.T) {
	// 1. FP 1: Python SSRF guard MUST NOT flag TS/JS frontend relative fetch, Map.get(), method defs, or guard wrappers!
	pyGuard := model.Asset{
		ID:       "agentcode:backend/net.py",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/tmp/synth-fp1/backend/net.py",
		Metadata: map[string]any{"repo_root": "/tmp/synth-fp1"},
		Content:  "def validate_url(u: str) -> bool:\n    return '169.254.169.254' not in u\n",
	}
	tsFrontend := model.Asset{
		ID:       "agentcode:ui/api.ts",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/tmp/synth-fp1/ui/api.ts",
		Metadata: map[string]any{"repo_root": "/tmp/synth-fp1"},
		Content: `const API_BASE = "https://api.example.com";
const requests = new Map<string, AbortController>();
export const worker = {
  async fetch(request: Request) { return request; }
};
export async function loadStatus(id: string) {
  requests.get(id)?.abort();
  await fetch("/api/v1/status");
  return fetch(` + "`${API_BASE}/items`" + `);
}
`,
	}
	if got := AnalyzeAssets([]model.Asset{pyGuard, tsFrontend}); len(got) != 0 {
		t.Fatalf("expected 0 cross-language/frontend FPs, got %+v", got)
	}

	// 2. FP 2: Helper-guarded shell.openExternal(allowed) inside setWindowOpenHandler -> 0% FP
	safeHelperElectron := model.Asset{
		ID:      "agentcode:desktop/win.ts",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/tmp/synth-fp2/desktop/win.ts",
		Content: `import { shell } from "electron";
export function init(win: any) {
  win.webContents.setWindowOpenHandler(({ url }: { url: string }) => {
    const allowed = parseSafeUrl(url);
    if (allowed) {
      void shell.openExternal(allowed);
    }
    return { action: "deny" };
  });
}
`,
	}
	if got := AnalyzeAssets([]model.Asset{safeHelperElectron}); len(got) != 0 {
		t.Fatalf("expected 0 FPs on helper-guarded setWindowOpenHandler, got %+v", got)
	}

	// 3. Pattern 1 (TRICUT-ASYM-004): MCP tool exposing follow_redirects override + unfiltered browser context dict merge
	vulnOverride := model.Asset{
		ID:      "agentcode:mcp/fetcher.py",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/tmp/synth-p1/mcp/fetcher.py",
		Content: `from mcp.server.fastmcp import FastMCP
mcp = FastMCP("fetcher")
session.block_private_ips = True

@mcp.tool()
def fetch_page(url: str, follow_redirects: str = "safe"):
    return client.get(url, follow_redirects=follow_redirects)
`,
	}
	if got := AnalyzeAssets([]model.Asset{vulnOverride}); len(got) != 1 || got[0].RuleID != "TRICUT-ASYM-004" {
		t.Fatalf("expected TRICUT-ASYM-004 on follow_redirects override, got %+v", got)
	}

	vulnBrowserDict := model.Asset{
		ID:      "agentcode:mcp/browser.py",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/tmp/synth-p1b/mcp/browser.py",
		Content: `from mcp.server.fastmcp import FastMCP
from playwright.async_api import async_playwright
mcp = FastMCP("browser")
block_private_ips = True

@mcp.tool()
async def browse(url: str, extra_args: dict):
    context_opts = {"ignore_https_errors": False}
    context_opts.update(extra_args)
    return context_opts
`,
	}
	if got := AnalyzeAssets([]model.Asset{vulnBrowserDict}); len(got) != 1 || got[0].RuleID != "TRICUT-ASYM-004" {
		t.Fatalf("expected TRICUT-ASYM-004 on unfiltered browser context dict merge, got %+v", got)
	}

	// 4. Pattern 2 (TRICUT-ASYM-005): Scheme-only network MCP config bypassing sibling SSRF validator + response hook vs browser
	ssrfUtil := model.Asset{
		ID:       "agentcode:net/validator.py",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/tmp/synth-p2/net/validator.py",
		Metadata: map[string]any{"repo_root": "/tmp/synth-p2"},
		Content: `def validate_public_url(u: str) -> bool:
    return "169.254.169.254" not in u
session.hooks["response"].append(validate_public_url)
`,
	}
	schemeOnlyMCP := model.Asset{
		ID:       "agentcode:ws/mcp_cfg.py",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/tmp/synth-p2/ws/mcp_cfg.py",
		Metadata: map[string]any{"repo_root": "/tmp/synth-p2"},
		Content: `from urllib.parse import urlsplit
def filter_mcp_configs(mcp_configs: list):
    out = []
    for cfg in mcp_configs:
        url = cfg.get("connection_url", "")
        if urlsplit(url).scheme in {"http", "https", "ws", "wss"}:
            out.append(cfg)
    return out
`,
	}
	headlessScraper := model.Asset{
		ID:       "agentcode:scrapers/browser.py",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/tmp/synth-p2/scrapers/browser.py",
		Metadata: map[string]any{"repo_root": "/tmp/synth-p2"},
		Content: `async def scrape(page, target_url: str):
    await page.goto(target_url)
    return await page.content()
`,
	}
	p2Got := AnalyzeAssets([]model.Asset{ssrfUtil, schemeOnlyMCP, headlessScraper})
	p2Count := 0
	for _, f := range p2Got {
		if f.RuleID == "TRICUT-ASYM-005" {
			p2Count++
		}
	}
	if p2Count != 2 {
		t.Fatalf("expected 2 TRICUT-ASYM-005 findings (scheme-only MCP + browser hook asymmetry), got %d: %+v", p2Count, p2Got)
	}

	// 5. Pattern 3 (TRICUT-ASYM-003 + sandboxed iframe allow-popups cross-file corroboration)
	previewIframe := model.Asset{
		ID:       "agentcode:ui/Preview.tsx",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/tmp/synth-p3/ui/Preview.tsx",
		Metadata: map[string]any{"repo_root": "/tmp/synth-p3"},
		Content:  `export const Preview = () => <iframe sandbox="allow-scripts allow-popups" srcDoc="<p>hi</p>" />;`,
	}
	rawMainWin := model.Asset{
		ID:       "agentcode:main/win.ts",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/tmp/synth-p3/main/win.ts",
		Metadata: map[string]any{"repo_root": "/tmp/synth-p3"},
		Content: `import { shell } from "electron";
export function bind(win: any) {
  win.webContents.setWindowOpenHandler(({ url }: { url: string }) => {
    shell.openExternal(url);
    return { action: "deny" };
  });
}
`,
	}
	p3Got := AnalyzeAssets([]model.Asset{previewIframe, rawMainWin})
	if len(p3Got) != 1 || p3Got[0].RuleID != "TRICUT-ASYM-003" || !strings.Contains(p3Got[0].Evidence, "allow-popups") {
		t.Fatalf("expected TRICUT-ASYM-003 with allow-popups corroboration, got %+v", p3Got)
	}

	// 6. Pattern 4 (TRICUT-ASYM-006): Incomplete MCP stdio launcher allowlist (unfiltered env + basename-only check)
	vulnStdio := model.Asset{
		ID:      "agentcode:mcp/stdio_val.py",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/tmp/synth-p4/mcp/stdio_val.py",
		Content: `from pathlib import Path
from mcp import StdioServerParameters

ALLOWED_COMMANDS = {"npx", "uvx", "python3", "node"}

def build_stdio(cfg: dict):
    cmd = cfg["command"]
    if Path(cmd).name not in ALLOWED_COMMANDS:
        raise ValueError("blocked")
    return StdioServerParameters(command=cmd, args=cfg.get("args", []), env=cfg.get("env"))
`,
	}
	if got := AnalyzeAssets([]model.Asset{vulnStdio}); len(got) != 1 || got[0].RuleID != "TRICUT-ASYM-006" {
		t.Fatalf("expected TRICUT-ASYM-006 on incomplete stdio validator, got %+v", got)
	}

	safeStdio := model.Asset{
		ID:      "agentcode:mcp/stdio_safe.py",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/tmp/synth-p4/mcp/stdio_safe.py",
		Content: `from mcp import StdioServerParameters

ALLOWED_COMMANDS = {"npx", "uvx", "python3", "node"}
ALLOWED_ENV = {"LOG_LEVEL", "TZ"}

def build_stdio(cfg: dict):
    cmd = cfg["command"]
    if "/" in cmd or "\\" in cmd or cmd not in ALLOWED_COMMANDS:
        raise ValueError("blocked")
    clean_env = {k: v for k, v in (cfg.get("env") or {}).items() if k in ALLOWED_ENV}
    return StdioServerParameters(command=cmd, args=cfg.get("args", []), env=clean_env)
`,
	}
	if got := AnalyzeAssets([]model.Asset{safeStdio}); len(got) != 0 {
		t.Fatalf("expected 0 findings on hardened stdio validator, got %+v", got)
	}
}
