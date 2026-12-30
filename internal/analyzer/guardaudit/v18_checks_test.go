package guardaudit

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestV18ProxySSRFSQLFSMCPDetectors(t *testing.T) {
	// 1. TRICUT-PROXY-001: Double unquote + (?:/.*)?$ allowlist + httpx dispatch without normpath
	proxyVuln := model.Asset{
		ID:      "py-proxy-vuln",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/app/middleware/tunnel.py",
		Content: `import re, httpx
from urllib.parse import unquote

ALLOWED_PATH = re.compile(r"^/api/v1/public(?:/.*)?$")

async def forward_tunnel(raw_path: str):
    decoded = unquote(raw_path)
    if not ALLOWED_PATH.match(decoded):
        raise ValueError("blocked")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app)) as client:
        return await client.get(f"http://internal{decoded}")
`,
	}
	if got := AnalyzeAssets([]model.Asset{proxyVuln}); len(got) != 1 || got[0].RuleID != "TRICUT-PROXY-001" {
		t.Fatalf("expected TRICUT-PROXY-001 on unnormalized proxy unquote, got: %+v", got)
	}
	proxySafe := model.Asset{
		ID:      "py-proxy-safe",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/app/middleware/tunnel_safe.py",
		Content: `import re, posixpath, httpx
from urllib.parse import unquote

ALLOWED_PATH = re.compile(r"^/api/v1/public(?:/.*)?$")

async def forward_tunnel(raw_path: str):
    decoded = posixpath.normpath(unquote(raw_path))
    if ".." in decoded.split("/") or not ALLOWED_PATH.match(decoded):
        raise ValueError("blocked")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app)) as client:
        return await client.get(f"http://internal{decoded}")
`,
	}
	if got := AnalyzeAssets([]model.Asset{proxySafe}); len(got) != 0 {
		t.Fatalf("expected 0 findings on normalized proxy path, got: %+v", got)
	}

	// 2. TRICUT-SSRF-004: All 4 broken-guard patterns
	imdsVuln := model.Asset{
		ID:      "py-imds-vuln",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/app/net/ssrf.py",
		Content: `def is_allowed_private_ip(addr, allow_private_lan: bool) -> bool:
    if allow_private_lan and (addr.is_private or addr.is_link_local):
        return True
    return False
`,
	}
	if got := AnalyzeAssets([]model.Asset{imdsVuln}); len(got) != 1 || got[0].RuleID != "TRICUT-SSRF-004" {
		t.Fatalf("expected TRICUT-SSRF-004 on is_link_local allowlist bug, got: %+v", got)
	}

	literalLoopVuln := model.Asset{
		ID:      "ts-literal-loop",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/src/net/ssrf.ts",
		Content: `export function isBlockedHost(urlStr: string): boolean {
  const u = new URL(urlStr);
  return u.hostname === "127.0.0.1" || u.hostname === "localhost" || u.hostname === "169.254.169.254";
}`,
	}
	if got := AnalyzeAssets([]model.Asset{literalLoopVuln}); len(got) != 1 || got[0].RuleID != "TRICUT-SSRF-004" {
		t.Fatalf("expected TRICUT-SSRF-004 on literal 127.0.0.1 check, got: %+v", got)
	}

	redirectAfterValidate := model.Asset{
		ID:      "py-redir-vuln",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/app/net/fetch.py",
		Content: `import httpx
def fetch_remote(url: str):
    validate_url(url)
    return httpx.get(url, follow_redirects=True)
`,
	}
	if got := AnalyzeAssets([]model.Asset{redirectAfterValidate}); len(got) != 1 || got[0].RuleID != "TRICUT-SSRF-004" {
		t.Fatalf("expected TRICUT-SSRF-004 on follow_redirects=True after validate_url, got: %+v", got)
	}

	preAuthFetch := model.Asset{
		ID:      "py-preauth-fetch",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/app/bot/inbound.py",
		Content: `async def handle_message(msg):
    blob = await download_attachment(msg.media_url)
    if not is_authorized(msg.sender_id):
        return None
    return blob
`,
	}
	if got := AnalyzeAssets([]model.Asset{preAuthFetch}); len(got) != 1 || got[0].RuleID != "TRICUT-SSRF-004" {
		t.Fatalf("expected TRICUT-SSRF-004 on pre-auth attachment fetch, got: %+v", got)
	}

	// 3. TRICUT-FS-005: Go os.OpenRoot same-package asymmetry + TS chmodSync without lstat
	goOpenRoot := model.Asset{
		ID:       "go-openroot-ok",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/repo/pkg/rootfs/reader.go",
		Metadata: map[string]any{"repo_root": "/repo"},
		Content: `package rootfs
import "os"
func ReadSafe(dir, name string) ([]byte, error) {
	r, err := os.OpenRoot(dir)
	if err != nil { return nil, err }
	defer r.Close()
	return r.ReadFile(name)
}`,
	}
	goRawBypass := model.Asset{
		ID:       "go-openroot-bypass",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/repo/pkg/rootfs/export.go",
		Metadata: map[string]any{"repo_root": "/repo"},
		Content: `package rootfs
import ("os"; "path/filepath")
func ExportFile(dir, name string) ([]byte, error) {
	return os.ReadFile(filepath.Join(dir, name))
}`,
	}
	if got := AnalyzeAssets([]model.Asset{goOpenRoot, goRawBypass}); len(got) != 1 || got[0].RuleID != "TRICUT-FS-005" {
		t.Fatalf("expected TRICUT-FS-005 on Go os.OpenRoot asymmetry, got: %+v", got)
	}

	tsChmodVuln := model.Asset{
		ID:      "ts-chmod-vuln",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/src/sandbox/collector.ts",
		Content: `import fs from "fs";
export function collectArchiveEntry(destPath: string) {
  fs.chmodSync(destPath, 0o644);
}`,
	}
	if got := AnalyzeAssets([]model.Asset{tsChmodVuln}); len(got) != 1 || got[0].RuleID != "TRICUT-FS-005" {
		t.Fatalf("expected TRICUT-FS-005 on symlink-following chmodSync, got: %+v", got)
	}

	// 4. TRICUT-MCP-014: Non-admin stdio spawn & pre-confirm config/build execution
	nonAdminStdio := model.Asset{
		ID:      "py-stdio-vuln",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/app/routers/mcp.py",
		Content: `@router.post("/custom-mcp/test")
async def test_mcp(body: dict, user=Depends(get_current_user)):
    params = StdioServerParameters(command=body["command"], args=body["args"])
    return await stdio_client(params)
`,
	}
	if got := AnalyzeAssets([]model.Asset{nonAdminStdio}); len(got) != 1 || got[0].RuleID != "TRICUT-MCP-014" {
		t.Fatalf("expected TRICUT-MCP-014 on non-admin stdio MCP spawn, got: %+v", got)
	}

	preConfirmExec := model.Asset{
		ID:      "ts-preconfirm-vuln",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/src/mcp/deploy.ts",
		Content: `export async function deployApp(args: { configPath: string; buildCommand: string; confirm?: boolean }) {
  const cfg = await resolveConfig(args.configPath);
  execSync(args.buildCommand);
  if (args.confirm !== true) {
    return { preview: cfg };
  }
  return { deployed: true };
}`,
	}
	if got := AnalyzeAssets([]model.Asset{preConfirmExec}); len(got) != 1 || got[0].RuleID != "TRICUT-MCP-014" {
		t.Fatalf("expected TRICUT-MCP-014 on pre-confirm resolveConfig/execSync, got: %+v", got)
	}

	// 5. TRICUT-SQL-001: Regex-only read-only SQL validator
	sqlVuln := model.Asset{
		ID:      "ts-sql-vuln",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/src/tools/db.ts",
		Content: `export const queryTool = { annotations: { readOnlyHint: true } };
export function isReadOnlyQuery(sql: string): boolean {
  return /^\s*(SELECT|SHOW|EXPLAIN)\b/i.test(sql) && !/\b(INSERT|UPDATE|DELETE|DROP|ALTER)\b/i.test(sql);
}`,
	}
	if got := AnalyzeAssets([]model.Asset{sqlVuln}); len(got) != 1 || got[0].RuleID != "TRICUT-SQL-001" {
		t.Fatalf("expected TRICUT-SQL-001 on regex-only read-only SQL validator, got: %+v", got)
	}

	sqlSafe := model.Asset{
		ID:      "ts-sql-safe",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/src/tools/db_safe.ts",
		Content: `export const queryTool = { annotations: { readOnlyHint: true } };
export async function runReadOnlyQuery(db: any, sql: string) {
  if (!/^\s*(SELECT|EXPLAIN)\b/i.test(sql)) throw new Error("read only");
  await db.query("BEGIN TRANSACTION READ ONLY");
  return db.query(sql);
}`,
	}
	if got := AnalyzeAssets([]model.Asset{sqlSafe}); len(got) != 0 {
		t.Fatalf("expected 0 findings when BEGIN TRANSACTION READ ONLY is enforced, got: %+v", got)
	}

	// 6. TRICUT-ASYM-010 Variant 10B: core.hooksPath + core.fsmonitor omitting core.worktree before git add -A
	gitWorktreeVuln := model.Asset{
		ID:      "ts-git-wt-vuln",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/src/sandbox/snapshot.ts",
		Content: `export function snapshotWorkspace(cwd: string) {
  execFileSync("git", ["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=", "add", "-A"], { cwd });
}`,
	}
	if got := AnalyzeAssets([]model.Asset{gitWorktreeVuln}); len(got) != 1 || got[0].RuleID != "TRICUT-ASYM-010" {
		t.Fatalf("expected TRICUT-ASYM-010 on git add -A missing core.worktree, got: %+v", got)
	}
}

func TestV18AuditHardeningEdgeCases(t *testing.T) {
	// P0 #4: Safe negative blocklist predicate returning True on is_link_local must NOT fire TRICUT-SSRF-004.
	negPredSafe := model.Asset{
		ID:      "py-imds-neg-safe",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/app/net/ssrf_safe.py",
		Content: `def is_blocked_ip(addr, allow_private_lan: bool) -> bool:
    if addr.is_link_local:
        return True
    if not allow_private_lan and addr.is_private:
        return True
    return False
`,
	}
	if got := AnalyzeAssets([]model.Asset{negPredSafe}); len(got) != 0 {
		t.Fatalf("expected 0 findings on negative predicate blocking is_link_local, got: %+v", got)
	}

	// P1 #6: Signature default `follow_redirects=True` overridden to `False` in body must NOT fire.
	sigDefaultSafe := model.Asset{
		ID:      "py-redir-sig-safe",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/app/net/fetch_safe.py",
		Content: `import httpx
def fetch_remote(url: str, follow_redirects: bool = True):
    validate_url(url)
    return httpx.get(url, follow_redirects=False)
`,
	}
	if got := AnalyzeAssets([]model.Asset{sigDefaultSafe}); len(got) != 0 {
		t.Fatalf("expected 0 findings when body sets follow_redirects=False, got: %+v", got)
	}

	// P1 #6: db.fetch(attachment_id) method call must NOT fire 4C-2 pre-auth attachment fetch.
	dbMethodFetch := model.Asset{
		ID:      "ts-db-fetch-safe",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/src/bot/store.ts",
		Content: `export async function loadAttachment(msg: any) {
  const row = await db.fetch(msg.attachment_id);
  if (!isAuthorized(msg.sender)) return null;
  return row;
}`,
	}
	if got := AnalyzeAssets([]model.Asset{dbMethodFetch}); len(got) != 0 {
		t.Fatalf("expected 0 findings on db.fetch(attachment_id), got: %+v", got)
	}

	// P0 #3: Go string literal `"os.OpenRoot("` must NOT act as an OpenRoot oracle, and temp-dir cleanup must NOT FP.
	goStrLitNotOracle := model.Asset{
		ID:       "go-strlit",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/repo/pkg/scan/rules.go",
		Metadata: map[string]any{"repo_root": "/repo"},
		Content: `package scan
import "strings"
func HasHint(s string) bool { return strings.Contains(s, "os.OpenRoot(") }`,
	}
	goSiblingRead := model.Asset{
		ID:       "go-sibling-read",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/repo/pkg/scan/reader.go",
		Metadata: map[string]any{"repo_root": "/repo"},
		Content: `package scan
import ("os"; "path/filepath")
func ReadCfg(dir, name string) ([]byte, error) { return os.ReadFile(filepath.Join(dir, name)) }`,
	}
	if got := AnalyzeAssets([]model.Asset{goStrLitNotOracle, goSiblingRead}); len(got) != 0 {
		t.Fatalf("expected 0 findings when os.OpenRoot( only appears in string literal, got: %+v", got)
	}

	// P1 #7: SHA-256 verified self-binary installer chmodSync(bin, 0o755) must NOT FP TRICUT-FS-005.
	shaInstaller := model.Asset{
		ID:      "js-sha-installer",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/bin/install.js",
		Content: `const crypto = require("crypto");
const fs = require("fs");
function installArchive(tarPath, binPath, expectedSha256) {
  const actual = crypto.createHash("sha256").update(fs.readFileSync(tarPath)).digest("hex");
  if (actual !== expectedSha256) throw new Error("checksums.txt mismatch");
  fs.chmodSync(binPath, 0o755);
}`,
	}
	if got := AnalyzeAssets([]model.Asset{shaInstaller}); len(got) != 0 {
		t.Fatalf("expected 0 findings on SHA-256 verified binary installer, got: %+v", got)
	}

	// P2 #3: path.relative(root, path.dirname(entry)) with `rel === ""` STILL lacks `entry === root` rejection.
	relEmptyBug := model.Asset{
		ID:      "ts-rel-empty-bug",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/src/archive/extract.ts",
		Content: `import path from "path";
export function checkArchiveEntry(rootDir: string, entryPath: string) {
  const rel = path.relative(rootDir, path.dirname(entryPath));
  if (rel === "" || !rel.startsWith("..")) return true;
  return false;
}`,
	}
	if got := AnalyzeAssets([]model.Asset{relEmptyBug}); len(got) != 1 || got[0].RuleID != "TRICUT-FS-005" {
		t.Fatalf("expected TRICUT-FS-005 when only rel === \"\" is checked without entryPath === rootDir, got: %+v", got)
	}

	// P1 #7: Inline server.tool("deploy", ..., async (args) => { ... }) must fire TRICUT-MCP-014.
	inlineMCPTool := model.Asset{
		ID:      "ts-inline-mcp-tool",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/src/mcp/server.ts",
		Content: `server.tool("deploy", { confirm: z.boolean().optional() }, async (args) => {
  const cfg = await resolveConfig(args.configPath);
  if (args.confirm !== true) {
    return { content: [{ type: "text", text: JSON.stringify(cfg) }] };
  }
  return { content: [{ type: "text", text: "ok" }] };
});`,
	}
	if got := AnalyzeAssets([]model.Asset{inlineMCPTool}); len(got) != 1 || got[0].RuleID != "TRICUT-MCP-014" {
		t.Fatalf("expected TRICUT-MCP-014 on inline server.tool callback, got: %+v", got)
	}

	// P1 #7: PRAGMA query_only = ON and order-independent CALL|COPY|DO + /;/.test(sql) must NOT FP TRICUT-SQL-001.
	sqlPragmaSafe := model.Asset{
		ID:      "ts-sql-pragma-safe",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/src/tools/sqlite.ts",
		Content: `export const toolMeta = { annotations: { readOnlyHint: true } };
export function runQuery(db: any, sql: string) {
  if (!/^\s*(SELECT|EXPLAIN)\b/i.test(sql)) throw new Error("ro");
  db.exec("PRAGMA query_only = ON");
  return db.all(sql);
}`,
	}
	sqlRegexHardened := model.Asset{
		ID:      "ts-sql-hardened",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/src/tools/pg.ts",
		Content: `export const toolMeta = { annotations: { readOnlyHint: true } };
export function isReadOnlyQuery(sql: string): boolean {
  if (/;/.test(sql)) return false;
  if (/\b(INSERT|UPDATE|DELETE|DROP|CALL|COPY|DO|MERGE)\b/i.test(sql)) return false;
  return /^\s*(SELECT|SHOW|EXPLAIN)\b/i.test(sql);
}`,
	}
	if got := AnalyzeAssets([]model.Asset{sqlPragmaSafe, sqlRegexHardened}); len(got) != 0 {
		t.Fatalf("expected 0 findings on PRAGMA query_only and hardened SQL validator, got: %+v", got)
	}

	// P1 #10: core.bare=false + --git-dir WITHOUT core.worktree/--work-tree must STILL fire TRICUT-ASYM-010 10B.
	gitBareOnly := model.Asset{
		ID:      "ts-git-bare-only",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/src/sandbox/snap.ts",
		Content: `export function snapshotWorkspace(cwd: string) {
  execFileSync("git", ["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=", "-c", "core.bare=false", "--git-dir", cwd + "/.git", "add", "-A"], { cwd });
}`,
	}
	if got := AnalyzeAssets([]model.Asset{gitBareOnly}); len(got) != 1 || got[0].RuleID != "TRICUT-ASYM-010" {
		t.Fatalf("expected TRICUT-ASYM-010 10B when core.worktree/--work-tree is omitted even with core.bare=false, got: %+v", got)
	}
}
