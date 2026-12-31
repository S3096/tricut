package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/adapter"
	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/model"
)

// TestV21Wave1FalsePositiveRegressionsZeroFPR verifies every Wave 1 denoising and
// performance fix produces 0 false positives across both CLI and WASM pipelines.
func TestV21Wave1FalsePositiveRegressionsZeroFPR(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		// FP-1 (TRICUT-FS-005): Go os.OpenRoot in package + ordinary CLI config read & atomic temp-file swap + 0o600
		"pkg/cli/archive.go": `package cli
import "os"
func ReadArchiveEntry(dir, name string) ([]byte, error) {
	r, err := os.OpenRoot(dir)
	if err != nil { return nil, err }
	defer r.Close()
	return r.ReadFile(name)
}`,
		"pkg/cli/config.go": `package cli
import ("os"; "path/filepath")
func LoadUserSettings(configDir string) ([]byte, error) {
	return os.ReadFile(filepath.Join(configDir, "settings.json"))
}
func SaveUserSettingsAtomic(configDir string, data []byte) error {
	tmp, err := os.CreateTemp(configDir, ".tmp-*")
	if err != nil { return err }
	_, _ = tmp.Write(data)
	_ = tmp.Close()
	dst := filepath.Join(configDir, "settings.json")
	if err := os.Rename(tmp.Name(), dst); err != nil { return err }
	return os.Chmod(dst, 0o600)
}`,
		// FP-2 (TRICUT-FS-005): Python atomic os.replace + os.chmod(0o600) and non-archive token write
		"app/store/creds.py": `import os
def save_token_atomic(workspace_dir: str, tmp_path: str, dst_path: str):
    os.replace(tmp_path, dst_path)
    os.chmod(dst_path, 0o600)
def extract_token_to_file(workspace_dir: str, token_path: str, val: str):
    with open(token_path, "w") as f:
        f.write(val)
    os.chmod(token_path, 0o600)
`,
		// FP-3 (TRICUT-ASYM-010): Hardened git oracle + read-only git status/rev-parse/diff & same-file defensive wrapper
		"internal/vcs/runner.go": `package vcs
import "os/exec"
func buildIsolatedGitArgs(extra ...string) []string {
	base := []string{"-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false"}
	return append(base, extra...)
}
func RunHardenedFetch(dir string) error {
	args := buildIsolatedGitArgs("-C", dir, "fetch")
	return exec.Command("git", args...).Run()
}
func ReadRepoStatus(dir string) ([]byte, error) {
	return exec.Command("git", "-C", dir, "status", "--porcelain").Output()
}
func ReadHeadSHA(dir string) ([]byte, error) {
	return exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
}`,
		// FP-4 (TRICUT-BRIDGE-001): Rust non-auth enum #[default] Off + static /admin/status health route
		"crates/core/src/storage.rs": `use axum::{Router, routing::get};
#[derive(Default)]
pub enum CompressionBackend {
    #[default]
    Off,
    Zstd,
}
pub fn status_router() -> Router {
    let _bind = "127.0.0.1:8080";
    Router::new().route("/admin/status", get(|| async { "ok" }))
}`,
		// FP-5 (TRICUT-ASYM-012): Go SSRF guard + startup OIDC/JWKS + constant vendor host prefix + testutil path
		"internal/netsec/guard.go": `package netsec
import ("errors"; "net"; "net/http"; "syscall")
func NewSafeClient() *http.Client {
	d := &net.Dialer{Control: func(n, a string, c syscall.RawConn) error {
		h, _, _ := net.SplitHostPort(a)
		if ip := net.ParseIP(h); ip != nil && ip.IsPrivate() { return errors.New("blocked") }
		return nil
	}}
	return &http.Client{Transport: &http.Transport{DialContext: d.DialContext}}
}`,
		"internal/auth/oidc.go": `package auth
import ("net/http"; "strings")
const vendorAPIBase = "https://api.vendor.example"
func fetchJWKS(issuer string) (*http.Response, error) {
	return http.DefaultClient.Get(issuer + "/.well-known/jwks.json")
}
func FetchVendorModels(path string) (*http.Response, error) {
	return http.Get(strings.TrimRight(vendorAPIBase, "/") + "/v1/" + path)
}`,
		"internal/testutil/mock_http.go": `package testutil
import "net/http"
func MockFetch(u string) (*http.Response, error) { return http.Get(u) }`,
		// FP-6 (TRICUT-ASYM-001): Hardened LOOPBACK_HOSTS + redirect:'manual' OAuth callback
		"src/net/ssrf.ts": `export function isPrivateIp(host: string): boolean { return host === "169.254.169.254"; }`,
		"src/oauth/callback.ts": `const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1"]);
export async function exchangeCallback(reqUrl: URL, tokenEndpoint: string) {
  if (reqUrl.searchParams.getAll("redirect_uri").length !== 1) throw new Error("dup");
  const u = new URL(tokenEndpoint);
  if (!LOOPBACK_HOSTS.has(u.hostname)) throw new Error("non-loopback");
  return fetch(tokenEndpoint, { redirect: "manual" });
}`,
		// FP-7 (TRICUT-ASYM-003): Electron setWindowOpenHandler calling 1-hop verified normalizeLinkUrl()
		"src/electron/url_norm.ts": `export function normalizeLinkUrl(raw: string): string | null {
  const u = new URL(raw);
  if (u.protocol === "https:" || u.protocol === "http:" || u.protocol === "mailto:") return u.toString();
  return null;
}`,
		"src/electron/window.ts": `import { shell } from "electron";
import { normalizeLinkUrl } from "./url_norm";
export function attachWindowGuard(win: any) {
  win.webContents.setWindowOpenHandler(({ url }: { url: string }) => {
    const safe = normalizeLinkUrl(url);
    if (safe) shell.openExternal(safe);
    return { action: "deny" };
  });
}`,
		// FP-8 (TRICUT-CVE-2026-25130): Static documentation/guide lines explaining SSH ProxyCommand
		"src/docs/ssh_guide.ts": `import { Server } from "@modelcontextprotocol/sdk/server";
export const SSH_GUIDE_LINES = [
  "## SSH Jump Host Guide",
  "Example: ssh -o ProxyCommand='nc %h %p' bastion.example.com",
];
export const ref = Server;`,
		// FP-9 (TRICUT-CICD-002 / CIAGENT): Disabled if:false workflow + numeric author-ID allowlisted pull_request_target
		".github/workflows/disabled-job.yml": `name: Disabled AI Review
on:
  pull_request_target:
permissions: write-all
jobs:
  review:
    if: false
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@v1
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
`,
		".github/workflows/numeric-allowlist.yml": `name: Maintainer ID Allowlist
on:
  pull_request_target:
permissions:
  pull-requests: write
jobs:
  triage:
    if: contains(fromJSON('[10001, 20002]'), github.event.pull_request.user.id)
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@0123456789abcdef0123456789abcdef01234567
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
`,
	}

	var vfs []VirtualFile
	for rel, content := range files {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		vfs = append(vfs, VirtualFile{Path: rel, Content: content})
	}

	// Also add a test-only dead-code JS helper for CLI dead-code suppression verification:
	// legacy_oauth.ts is ONLY imported by legacy_oauth.test.ts (zero prod importers).
	deadHelper := filepath.Join(dir, "src/oauth/legacy_oauth.ts")
	deadTest := filepath.Join(dir, "src/oauth/legacy_oauth.test.ts")
	_ = os.WriteFile(deadHelper, []byte(`export async function legacyFetch(u: string) { return fetch(u); }`), 0o600)
	_ = os.WriteFile(deadTest, []byte(`import { legacyFetch } from "./legacy_oauth"; console.log(legacyFetch);`), 0o600)

	cliRes, err := Run(Options{RepoDirs: []string{dir}})
	if err != nil {
		t.Fatalf("CLI Run failed: %v", err)
	}
	if len(cliRes.Findings) != 0 {
		t.Fatalf("CLI expected 0 findings on Wave 1 FP fixtures, got %d: %+v", len(cliRes.Findings), cliRes.Findings)
	}
	if cliRes.Score != 100 || cliRes.Grade != "A" {
		t.Fatalf("CLI expected Score=100 Grade=A, got %d (%s)", cliRes.Score, cliRes.Grade)
	}

	memRes, err := RunInMemory(vfs)
	if err != nil {
		t.Fatalf("WASM RunInMemory failed: %v", err)
	}
	if len(memRes.Findings) != 0 {
		t.Fatalf("WASM expected 0 findings on Wave 1 FP fixtures, got %d: %+v", len(memRes.Findings), memRes.Findings)
	}
}

// TestV21Wave1SizeGuardsDevconSeverityAndCodeQLSkepticism verifies:
//   - Oversized >1 MiB static .json/.geojson and >512 KiB minified JS bundles are skipped by ReadTextFile;
//   - TRICUT-DEVCON-001 is downranked to Low severity;
//   - Inaccurate `// codeql[go/request-forgery] False positive` comments do NOT suppress TRICUT-ASYM-012.
func TestV21Wave1SizeGuardsDevconSeverityAndCodeQLSkepticism(t *testing.T) {
	dir := t.TempDir()

	// 1. Oversized >1 MiB static .geojson and .json data file skipped, while normal .devcontainer/devcontainer.json is read.
	bigGeo := filepath.Join(dir, "public/maps/world.geojson")
	_ = os.MkdirAll(filepath.Dir(bigGeo), 0o755)
	_ = os.WriteFile(bigGeo, []byte(`{"type":"FeatureCollection","pad":"`+strings.Repeat("a", 1100*1024)+`"}`), 0o600)
	if _, _, ok := adapter.ReadTextFile(bigGeo); ok {
		t.Fatalf("expected >1 MiB .geojson to be skipped by ReadTextFile")
	}

	bigMinJS := filepath.Join(dir, "assets/vendor_app.js")
	_ = os.MkdirAll(filepath.Dir(bigMinJS), 0o755)
	_ = os.WriteFile(bigMinJS, []byte("var a=1;"+strings.Repeat("b=2;", 150*1024)), 0o600)
	if _, _, ok := adapter.ReadTextFile(bigMinJS); ok {
		t.Fatalf("expected >512 KiB single-line minified JS bundle to be skipped by ReadTextFile")
	}

	// 2. TRICUT-DEVCON-001 downranked to Low severity.
	dcPath := filepath.Join(dir, ".devcontainer/devcontainer.json")
	_ = os.MkdirAll(filepath.Dir(dcPath), 0o755)
	_ = os.WriteFile(dcPath, []byte(`{"name":"dev","privileged":true}`), 0o600)

	// 3. CodeQL false-positive suppression comment must NOT suppress TRICUT-ASYM-012.
	_ = os.MkdirAll(filepath.Join(dir, "pkg/net"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "pkg/net/guard.go"), []byte(`package netsec
import ("errors"; "net"; "net/http"; "syscall")
func SafeClient() *http.Client {
	d := &net.Dialer{Control: func(n, a string, c syscall.RawConn) error {
		h, _, _ := net.SplitHostPort(a)
		if ip := net.ParseIP(h); ip != nil && ip.IsPrivate() { return errors.New("blocked") }
		return nil
	}}
	return &http.Client{Transport: &http.Transport{DialContext: d.DialContext}}
}`), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "pkg/net/parser.go"), []byte(`package netsec
import "net/http"
func FetchRemoteDoc(endpoint string) (*http.Response, error) {
	req, _ := http.NewRequest(http.MethodGet, endpoint, nil)
	// codeql[go/request-forgery] False positive: operator configured endpoint
	return http.DefaultClient.Do(req)
}`), 0o600)

	res, err := Run(Options{RepoDirs: []string{dir}})
	if err != nil {
		t.Fatalf("scanner.Run failed: %v", err)
	}
	foundDevconLow := false
	foundAsym012 := false
	for _, f := range res.Findings {
		if f.RuleID == "TRICUT-DEVCON-001-privileged-escape" {
			if f.Severity != model.SeverityLow {
				t.Fatalf("expected TRICUT-DEVCON-001 severity=low, got %s", f.Severity)
			}
			foundDevconLow = true
		}
		if f.RuleID == "TRICUT-ASYM-012" {
			foundAsym012 = true
		}
	}
	if !foundDevconLow || !foundAsym012 {
		t.Fatalf("expected both low-severity TRICUT-DEVCON-001 and CodeQL-unsuppressed TRICUT-ASYM-012, got: %+v", res.Findings)
	}
}

// TestV21Wave2NewDetectorsAndWASMParity verifies all 5 new Wave 2 detectors fire identically
// across CLI (scanner.Run) and WASM (RunInMemory), have valid ExplainRule entries, and keep
// 0 false positives on hardened counterparts.
func TestV21Wave2NewDetectorsAndWASMParity(t *testing.T) {
	vulnFiles := map[string]string{
		// 1. TRICUT-AUTH-004 (Loopback self-hop + optional-field RPC short-circuit + runNow asymmetry)
		"src/server/loopback.ts": `export function isLoopbackRequest(req: any): boolean {
  const ip = req.headers.get("x-forwarded-for") || req.socket?.remoteAddress;
  return ip === "127.0.0.1" || ip === "::1";
}`,
		"src/server/try_it_proxy.ts": `export async function handleTryIt(req: any, userPath: string) {
  const headers = new Headers(req.headers);
  headers.delete("x-forwarded-for");
  const target = new URL(userPath, req.nextUrl.origin);
  return fetch(target, { headers });
}`,
		"src/rpc/automations.ts": `export const automationRpc = {
  async create(caller: any, params: { target?: string; cmd: string }) {
    const gated = params.target && await enforceRoleLimit(caller, params.target);
    return { gated, ok: true };
  },
  async update(caller: any, params: { id: string }) {
    await enforceRoleLimit(caller, params.id);
    return { ok: true };
  },
  async runNow(caller: any, params: { id: string }) {
    return executeTask(params.id);
  },
};`,
		// 2. TRICUT-ASYM-014 (Go OAuth2 JWTConfigFromJSON untrusted token_uri + RoundTripper credential re-injection)
		"pkg/cloud/connector.go": `package cloud
import (
	"context"
	"golang.org/x/oauth2/google"
)
func ImportServiceAccount(ctx context.Context, rawJSON []byte) (string, error) {
	conf, err := google.JWTConfigFromJSON(rawJSON, "https://www.googleapis.com/auth/cloud-platform")
	if err != nil { return "", err }
	tok, err := conf.TokenSource(ctx).Token()
	if err != nil { return "", err }
	return tok.AccessToken, nil
}`,
		"pkg/cloud/roundtripper.go": `package cloud
import "net/http"
type secretTransport struct {
	base   http.RoundTripper
	apiKey string
}
func (t *secretTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req.Header.Set("Authorization", "Bearer "+t.apiKey)
	return t.base.RoundTrip(req)
}`,
		// 3. TRICUT-BRIDGE-006 (Dev-server allowedHosts:true + embedded key, loopback auth proxy, wildcard short-circuit)
		"vite.config.ts": `export default {
  server: { allowedHosts: true },
  define: { __SESSION_KEY__: JSON.stringify(process.env.SESSION_API_KEY) },
};`,
		"src/bridge/auth_proxy.ts": `import http from "http";
export function startProxy(apiKey: string) {
  return http.createServer(async (req, res) => {
    const headers = new Headers();
    headers.set("Authorization", "Bearer " + apiKey);
    const up = await fetch("https://api.upstream.example" + req.url, { headers });
    res.end(await up.text());
  }).listen(4141, "127.0.0.1");
}`,
		// 4. TRICUT-ELECTRON-004 (Preload contextIsolated asymmetry, ipcMain sender-trust asymmetry, defaultSession CORS *)
		"src/preload/safe_preload.ts": `import { contextBridge, ipcRenderer } from "electron";
if (process.contextIsolated) {
  contextBridge.exposeInMainWorld("api", { ping: () => ipcRenderer.invoke("app:ping") });
}`,
		"src/preload/frame_preload.ts": `import { ipcRenderer } from "electron";
ipcRenderer.on("frame:msg", (_e, data) => console.log(data));`,
		"src/main/ipc.ts": `import { ipcMain, session } from "electron";
import { spawn } from "child_process";
export function registerHandlers() {
  ipcMain.handle("app:ping", (event) => {
    if (!assertTrustedSender(event)) throw new Error("untrusted");
    return "pong";
  });
  ipcMain.handle("pty:spawn", (_event, cmd: string) => {
    return spawn(cmd);
  });
  session.defaultSession.webRequest.onHeadersReceived((details, callback) => {
    callback({ responseHeaders: { ...details.responseHeaders, "Access-Control-Allow-Origin": ["*"] } });
  });
}`,
		// 5. TRICUT-XSS-004 (Mermaid securityLevel:'loose', Webview enableCommandUris without CSP, live createElement.innerHTML, unsanitized marked export)
		"src/ui/diagram.ts": `import mermaid from "mermaid";
export async function renderGraph(el: HTMLElement, src: string) {
  mermaid.initialize({ securityLevel: "loose" });
  const { svg } = await mermaid.render("g1", src);
  el.innerHTML = svg;
}`,
		"src/ui/webview.ts": `export function openPanel(vscode: any, body: string) {
  const panel = vscode.window.createWebviewPanel("agent", "Agent", 1, { enableCommandUris: true });
  panel.webview.html = "<html><body>" + body + "</body></html>";
}`,
		"src/ui/strip_html.ts": `export function extractPlainText(untrustedHtml: string): string {
  const div = document.createElement("div");
  div.innerHTML = untrustedHtml;
  return div.textContent || "";
}`,
		"src/ui/export_md.ts": `import { marked } from "marked";
export function exportToHtml(md: string): string {
  return "<!DOCTYPE html><html><body>" + marked.parse(md) + "</body></html>";
}`,
	}

	dir := t.TempDir()
	var vfs []VirtualFile
	for rel, content := range vulnFiles {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		vfs = append(vfs, VirtualFile{Path: rel, Content: content})
	}

	wantRules := []string{
		"TRICUT-AUTH-004",
		"TRICUT-ASYM-014",
		"TRICUT-BRIDGE-006",
		"TRICUT-ELECTRON-004",
		"TRICUT-XSS-004",
	}

	// Verify ExplainRule catalog covers every new rule ID.
	for _, rid := range wantRules {
		ex, ok, err := ExplainRule(rid, i18n.LangEN)
		if err != nil || !ok || ex.Title == "" {
			t.Fatalf("ExplainRule(%s) failed: ok=%v err=%v ex=%+v", rid, ok, err, ex)
		}
	}

	cliRes, err := Run(Options{RepoDirs: []string{dir}})
	if err != nil {
		t.Fatalf("CLI Run failed: %v", err)
	}
	memRes, err := RunInMemory(vfs)
	if err != nil {
		t.Fatalf("WASM RunInMemory failed: %v", err)
	}

	for label, res := range map[string]model.ScanResult{"CLI": cliRes, "WASM": memRes} {
		seen := map[string]int{}
		for _, f := range res.Findings {
			seen[f.RuleID]++
		}
		for _, rid := range wantRules {
			if seen[rid] == 0 {
				t.Fatalf("%s missed %s; findings=%+v", label, rid, res.Findings)
			}
		}
	}

	// Verify hardened counterparts produce 0 findings across all 5 new detectors.
	safeFiles := map[string]string{
		"pkg/cloud/safe_connector.go": `package cloud
import (
	"context"
	"errors"
	"net/http"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)
func ImportServiceAccountSafe(ctx context.Context, rawJSON []byte, safeClient *http.Client) (string, error) {
	conf, err := google.JWTConfigFromJSON(rawJSON, "https://www.googleapis.com/auth/cloud-platform")
	if err != nil { return "", err }
	if conf.TokenURL != "https://oauth2.googleapis.com/token" { return "", errors.New("untrusted token_uri") }
	ctx = context.WithValue(ctx, oauth2.HTTPClient, safeClient)
	tok, err := conf.TokenSource(ctx).Token()
	if err != nil { return "", err }
	return tok.AccessToken, nil
}`,
		"pkg/cloud/safe_rt.go": `package cloud
import "net/http"
type pinnedTransport struct {
	base        http.RoundTripper
	allowedHost string
	apiKey      string
}
func (t *pinnedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme == "https" && req.URL.Host == t.allowedHost {
		req.Header.Set("Authorization", "Bearer "+t.apiKey)
	}
	return t.base.RoundTrip(req)
}`,
		"src/bridge/safe_proxy.ts": `import http from "http";
export function startSafeProxy(apiKey: string) {
  return http.createServer(async (req, res) => {
    if (req.headers["sec-fetch-site"] === "cross-site" || !isAllowedOrigin(req.headers.origin)) {
      res.statusCode = 403;
      return res.end("forbidden");
    }
    const headers = new Headers();
    headers.set("Authorization", "Bearer " + apiKey);
    const up = await fetch("https://api.upstream.example" + req.url, { headers });
    res.end(await up.text());
  }).listen(4141, "127.0.0.1");
}`,
		"src/preload/safe_only.ts": `import { contextBridge, ipcRenderer } from "electron";
if (!process.contextIsolated) { throw new Error("isolation required"); }
contextBridge.exposeInMainWorld("api", { onMsg: (cb: any) => ipcRenderer.on("msg", cb) });`,
		"src/main/safe_ipc.ts": `import { ipcMain, session } from "electron";
export function registerSafe() {
  ipcMain.handle("pty:spawn", (event, cmd: string) => {
    if (!assertTrustedSender(event)) throw new Error("untrusted");
    return cmd;
  });
  session.defaultSession.webRequest.onHeadersReceived({ urls: ["https://api.example.com/*"] }, (details, cb) => {
    cb({ responseHeaders: { ...details.responseHeaders, "Access-Control-Allow-Origin": ["*"] } });
  });
}`,
		"src/ui/safe_views.ts": `import DOMPurify from "dompurify";
import mermaid from "mermaid";
import { marked } from "marked";
export async function renderSafe(el: HTMLElement, src: string, md: string) {
  mermaid.initialize({ securityLevel: "strict" });
  const { svg } = await mermaid.render("g1", src);
  el.innerHTML = DOMPurify.sanitize(svg);
  const doc = new DOMParser().parseFromString(md, "text/html");
  const html = "<!DOCTYPE html><body>" + DOMPurify.sanitize(marked.parse(md)) + "</body>";
  return doc.body.textContent + html;
}`,
		"src/ui/safe_webview.ts": `export function openSafePanel(vscode: any, body: string) {
  const panel = vscode.window.createWebviewPanel("agent", "Agent", 1, { enableCommandUris: true });
  panel.webview.html = "<html><head><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'\"></head><body>" + body + "</body></html>";
}`,
	}

	safeDir := t.TempDir()
	var safeVFS []VirtualFile
	for rel, content := range safeFiles {
		full := filepath.Join(safeDir, rel)
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(content), 0o600)
		safeVFS = append(safeVFS, VirtualFile{Path: rel, Content: content})
	}
	safeCLI, err := Run(Options{RepoDirs: []string{safeDir}})
	if err != nil {
		t.Fatalf("safe CLI Run failed: %v", err)
	}
	safeMem, err := RunInMemory(safeVFS)
	if err != nil {
		t.Fatalf("safe WASM RunInMemory failed: %v", err)
	}
	for label, res := range map[string]model.ScanResult{"safe-CLI": safeCLI, "safe-WASM": safeMem} {
		for _, f := range res.Findings {
			for _, rid := range wantRules {
				if f.RuleID == rid {
					t.Fatalf("%s false-positived %s on hardened fixture: %+v", label, rid, f)
				}
			}
		}
	}
}

// TestV21AdversarialAuditRegressions locks down every P0/P1 edge case discovered during the
// independent v2.1.0 adversarial audit.
func TestV21AdversarialAuditRegressions(t *testing.T) {
	// 1. P0 #1: 0-offset YAML `steps:` item with `if: false` must NOT mark a live pull_request_target job disabled!
	liveStepFalse := map[string]string{
		".github/workflows/live_step_disabled.yml": `name: Live PR Target
on:
  pull_request_target:
permissions: write-all
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
    - name: Disabled debug step
      if: false
      run: echo debug
    - uses: anthropics/claude-code-action@0123456789abcdef0123456789abcdef01234567
      env:
        ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
`,
	}
	mem1, err := RunInMemory([]VirtualFile{{Path: ".github/workflows/live_step_disabled.yml", Content: liveStepFalse[".github/workflows/live_step_disabled.yml"]}})
	if err != nil {
		t.Fatalf("RunInMemory failed: %v", err)
	}
	foundLiveCI := false
	for _, f := range mem1.Findings {
		if strings.HasPrefix(f.RuleID, "TRICUT-CICD-002") || f.RuleID == "TRICUT-CIAGENT-001" {
			foundLiveCI = true
		}
	}
	if !foundLiveCI {
		t.Fatalf("P0 #1 regression: 0-offset step-level `if: false` silently disabled live pull_request_target workflow! findings=%+v", mem1.Findings)
	}

	// 2. P0 #2, P0 #3, P1 #5, P1 #6, P1 #7: Benign hardened patterns must produce ZERO findings!
	cleanVFS := []VirtualFile{
		// P0 #2: Authenticated FastAPI backend calling upstream LLM API with Bearer token (NOT a loopback proxy!)
		{
			Path: "app/routes/chat.py",
			Content: `from fastapi import FastAPI, Depends
import httpx
app = FastAPI()
@app.post("/v1/chat")
async def chat(prompt: str, user=Depends(get_current_user)):
    headers = {"Authorization": f"Bearer {UPSTREAM_KEY}"}
    async with httpx.AsyncClient() as c:
        return await c.post("https://api.openai.com/v1/chat/completions", headers=headers, json={"q": prompt})
`,
		},
		// P0 #2: Benign vite.config.ts allowedHosts:true without any embedded session key var in repo
		{
			Path:    "vite.config.ts",
			Content: `export default { server: { allowedHosts: true } };`,
		},
		// P0 #2: Fail-closed polarity `if (bind === "0.0.0.0") return false` inside `isLoopbackOriginAllowed`
		{
			Path: "src/net/origin.ts",
			Content: `export function isLoopbackOriginAllowed(bind: string, origin: string): boolean {
  if (bind === "0.0.0.0" || bind === "::") return false;
  return origin === "http://127.0.0.1:3000";
}`,
		},
		// P0 #3: Fail-closed `if (!params.type) throw new Error("required")` & fail-closed `if (params.x && checkAdminRole(params.x))`
		{
			Path: "src/rpc/mail.ts",
			Content: `export function handlePeerMail(params: { type?: string; conversationId: string }) {
  if (!params.type) { throw new Error("type required"); }
  if (!hasConversation(params.conversationId)) { throw new Error("unknown"); }
  return deliverReply(params);
}
export function adminGate(params: { role?: string }) {
  if (params.role && checkAdminRole(params.role)) { return true; }
  return false;
}`,
		},
		// P1 #5: Idiomatic Go `RoundTrip(r *http.Request)` checking `r.URL.Host`
		{
			Path: "pkg/net/rt.go",
			Content: `package netsec
import "net/http"
type pinnedRT struct { base http.RoundTripper; host, tok string }
func (t *pinnedRT) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme == "https" && r.URL.Host == t.host {
		r.Header.Set("Authorization", "Bearer "+t.tok)
	}
	return t.base.RoundTrip(r)
}`,
		},
		// P1 #6: Safe contextBridge-only preload & named guarded ipcMain.handle handler
		{
			Path: "src/preload/bridge_only.ts",
			Content: `import { contextBridge, ipcRenderer } from "electron";
contextBridge.exposeInMainWorld("bridge", { sendPing: () => ipcRenderer.invoke("app:ping") });`,
		},
		{
			Path: "src/main/named_ipc.ts",
			Content: `import { ipcMain } from "electron";
import { spawn } from "child_process";
function handlePtySpawn(event: any, cmd: string) {
  if (!assertTrustedSender(event)) throw new Error("denied");
  return spawn(cmd);
}
export function initIpc() {
  ipcMain.handle("app:ping", (e) => { if (!assertTrustedSender(e)) throw new Error("denied"); return "ok"; });
  ipcMain.handle("pty:spawn", handlePtySpawn);
}`,
		},
		// P1 #7: Multi-line static template literal & escapeHtml-wrapped interpolation in createElement.innerHTML
		{
			Path: "src/ui/card.ts",
			Content: "export function renderCard(title: string) {\n  const div = document.createElement('div');\n  div.innerHTML = `\n    <span class=\"badge\">OK</span>\n  `;\n  const p = document.createElement('p');\n  p.innerHTML = `<b>${escapeHtml(title)}</b>`;\n  return [div, p];\n}\n",
		},
	}
	cleanMem, err := RunInMemory(cleanVFS)
	if err != nil {
		t.Fatalf("clean audit RunInMemory failed: %v", err)
	}
	if len(cleanMem.Findings) != 0 {
		t.Fatalf("expected 0 findings on clean adversarial audit fixtures, got %d: %+v", len(cleanMem.Findings), cleanMem.Findings)
	}

	// 3. P1 #5 + P1 #6 positive checks: imperative `responseHeaders['Access-Control-Allow-Origin'] = ['*']`
	// and comment-masked `RoundTrip` with `Header["Authorization"] = ...` MUST still fire!
	posVFS := []VirtualFile{
		{
			Path: "src/main/cors_imperative.ts",
			Content: `import { session } from "electron";
session.defaultSession.webRequest.onHeadersReceived((details, callback) => {
  details.responseHeaders["Access-Control-Allow-Origin"] = ["*"];
  callback({ responseHeaders: details.responseHeaders });
});`,
		},
		{
			Path: "pkg/net/rt_comment_decoy.go",
			Content: `package netsec
import "net/http"
type leakyRT struct { base http.RoundTripper; tok string }
func (t *leakyRT) RoundTrip(r *http.Request) (*http.Response, error) {
	// TODO: check r.URL.Host before attaching token
	r.Header["Authorization"] = []string{"Bearer " + t.tok}
	return t.base.RoundTrip(r)
}`,
		},
	}
	posMem, err := RunInMemory(posVFS)
	if err != nil {
		t.Fatalf("pos audit RunInMemory failed: %v", err)
	}
	seenPos := map[string]bool{}
	for _, f := range posMem.Findings {
		seenPos[f.RuleID] = true
	}
	if !seenPos["TRICUT-ELECTRON-004"] || !seenPos["TRICUT-ASYM-014"] {
		t.Fatalf("expected TRICUT-ELECTRON-004 and TRICUT-ASYM-014 on imperative CORS & comment-decoy RoundTrip, got: %+v", posMem.Findings)
	}

	// 4. P1 #8: Tested API route `app/api/proxy/route.ts` with 0 prod importers MUST NOT be dropped as dead code!
	apiDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(apiDir, "src/net"), 0o755)
	_ = os.MkdirAll(filepath.Join(apiDir, "app/api/proxy"), 0o755)
	_ = os.WriteFile(filepath.Join(apiDir, "src/net/ssrf.ts"), []byte(`export function isPrivateIp(h: string) { return h === "169.254.169.254"; }`), 0o600)
	_ = os.WriteFile(filepath.Join(apiDir, "app/api/proxy/route.ts"), []byte(`import { Server } from "@modelcontextprotocol/sdk/server";
export const s = Server;
export async function POST(url: string) { return fetch(url); }`), 0o600)
	_ = os.WriteFile(filepath.Join(apiDir, "app/api/proxy/route.test.ts"), []byte(`import { POST } from "./route"; console.log(POST);`), 0o600)

	apiRes, err := Run(Options{RepoDirs: []string{apiDir}})
	if err != nil {
		t.Fatalf("API route Run failed: %v", err)
	}
	foundRouteSSRF := false
	for _, f := range apiRes.Findings {
		if f.RuleID == "TRICUT-ASYM-001" {
			foundRouteSSRF = true
		}
	}
	if !foundRouteSSRF {
		t.Fatalf("P1 #8 regression: tested framework route app/api/proxy/route.ts was wrongly dropped as dead code! findings=%+v", apiRes.Findings)
	}
}

