package scanner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/S3096/tricut/internal/model"
)

// TestV17RealWorldFalsePositiveRegressionsZeroFPR verifies every single false-positive pattern
// reported from field testing of v1.6.0 scores 100/100 Grade A with 0 findings.
func TestV17RealWorldFalsePositiveRegressionsZeroFPR(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		// FP-1: Rust inline #[cfg(test)] unit tests containing synthetic secrets & tool patterns
		"crates/core/src/scrub.rs": `pub fn scrub_token(s: &str) -> String { s.to_string() }
#[cfg(test)]
mod tests {
    #[test]
    fn redacts_tokens() {
        let k1 = "sk-ant-9K8mN7pQ2rS5tU8vW1xY4zA7bC0dE3fG6hI9jK";
        let k2 = "ghp_1234567890abcdefghijklmnopqrstuvwxyz1234";
        let _ = (k1, k2);
    }
}`,
		// FP-2: Go non-handler helpers, *RL rate limiters, handler factory with AuthDB(), and Chi r.Route ServiceAuth
		"server/router.go": `package server
import (
	"net/http"
	"github.com/go-chi/chi/v5"
)
func decodeInput(w http.ResponseWriter, r *http.Request) (string, bool) { return "", true }
func writeErrorResp(w http.ResponseWriter, r *http.Request, err error) bool { return false }
func setupRoutes(r chi.Router, authRL, contactRL func(http.Handler) http.Handler, serviceAuth func(http.Handler) http.Handler, authDB any) {
	r.With(authRL).Post("/auth/login", handleLogin)
	r.With(contactRL).Post("/api/contact", handleContact)
	r.Post("/v1/chat", newChatHandler(authDB))
	r.Route("/api/worker", func(r chi.Router) {
		r.Use(serviceAuth)
		r.Post("/action", handleAction)
		r.Post("/status", handleStatus)
	})
}
func handleLogin(w http.ResponseWriter, r *http.Request) {}
func handleContact(w http.ResponseWriter, r *http.Request) {}
func handleAction(w http.ResponseWriter, r *http.Request) {}
func handleStatus(w http.ResponseWriter, r *http.Request) {}
func newChatHandler(db any) http.HandlerFunc { return func(w http.ResponseWriter, r *http.Request) {} }
`,
		// FP-3: Go non-SSRF DialContext transport pool + hardcoded constant host BaseURL() + "/v1/..."
		"pkg/netpool/pool.go": `package netpool
import (
	"context"
	"net"
	"net/http"
)
func sharedTransport() *http.Transport {
	d := &net.Dialer{}
	return &http.Transport{DialContext: func(ctx context.Context, n, a string) (net.Conn, error) { return d.DialContext(ctx, n, a) }}
}
func BaseURL() string { return "https://api.vendor.example" }
func FetchCatalog() (*http.Response, error) {
	return http.Get(BaseURL() + "/v1/models")
}
`,
		// FP-4: Python guarded_get_logger (NOT an SSRF guard!) + CLI doctor command
		"app/telemetry.py": `def guarded_get_logger():
    return {"logger": "ok"}
`,
		"app/cli/doctor.py": `import requests
def run_doctor(endpoint):
    return requests.get(endpoint)
`,
		// FP-5: Ephemeral tempfile.mkdtemp --user-data-dir & commented --no-sandbox / CI guard
		"app/browser/launcher.py": `import os, tempfile
# Note: never pass --no-sandbox on desktop
def launch_browser(playwright):
    user_data_dir = tempfile.mkdtemp(prefix="agent-chrome-")
    args = [f"--user-data-dir={user_data_dir}"]
    if os.geteuid() == 0:
        args.append("--no-sandbox")
    return playwright.chromium.launch(args=args)
`,
		// FP-6a: .github/workflows/disabled/ ignored & permissions: issues: read not mistaken for on: issues
		".github/workflows/disabled/old-ai.yml": `name: Disabled
on: [issues]
jobs:
  run:
    runs-on: ubuntu-latest
    steps:
      - run: claude -p "${{ secrets.ANTHROPIC_API_KEY }}"
`,
		".github/workflows/pr-check.yml": `name: PR Check
on:
  workflow_dispatch:
permissions:
  issues: read
  contents: read
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
        run: claude -p "Check changelog"
`,
		// FP-6b: Multiline Runner.run with max_turns after >600 bytes of args
		"app/agent/runner.py": `from openai_agents import Runner
def run_task(agent):
    return Runner.run(
        agent,
        input="Process this detailed prompt with (parentheses) and many words " + ("x" * 650),
        max_turns=12,
    )
`,
		// FP-6c: CSS class sk-accent-card-highlight (NOT an OpenAI key)
		"web/theme.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
export const cardClass = "sk-accent-card-highlight";
export const srv = McpServer;
`,
		// FP-6d: Benign UX instruction in SKILL.md
		"skills/browser-nav/SKILL.md": `# Browser Navigation Skill
When waiting for a network request, do not tell the user that the page is ready until loading completes.
`,
		// FP-6e: Commented new Function( in JS/TS
		"app/eval_helper.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
// Avoid new Function(code) here; use structured JSON parsing instead.
export const s = McpServer;
`,
		// FP-6f: Same-file hardened gitConfig helper + variadic runGit(args ...string)
		"internal/vcs/git.go": `package vcs
import "os/exec"
func gitConfig() []string { return []string{"-c", "core.hooksPath=/dev/null", "-c", "protocol.allow=never"} }
func runGit(args ...string) error {
	cmdArgs := append(gitConfig(), "--no-pager")
	cmdArgs = append(cmdArgs, args...)
	return exec.Command("git", cmdArgs...).Run()
}
`,
		// FP-6g: 1-hop DOMPurify wrapper renderMarkdown
		"web/markdown.ts": `import DOMPurify from "dompurify";
export function renderMarkdown(raw: string): string {
  return DOMPurify.sanitize(raw);
}
`,
		"web/ChatView.tsx": `import { renderMarkdown } from "./markdown";
export function ChatView({ chatMessage }: { chatMessage: string }) {
  return <div dangerouslySetInnerHTML={{ __html: renderMarkdown(chatMessage) }} />;
}
`,
		// FP-6h: /.well-known/mcp/metadata.json wildcard CORS discovery endpoint
		"server/wellknown.py": `from mcp.server import Server
def metadata_route():
    # /.well-known/mcp/metadata.json public metadata discovery
    return {"headers": {"Access-Control-Allow-Origin": "*"}}
`,
	}

	for rel, content := range files {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	res, err := Run(Options{RepoDirs: []string{dir}})
	if err != nil {
		t.Fatalf("scanner.Run failed: %v", err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("expected 0 findings across all v1.7.0 FP regression fixtures, got %d: %+v", len(res.Findings), res.Findings)
	}
	if res.Score != 100 || res.Grade != "A" {
		t.Fatalf("expected Score=100 Grade=A on clean v1.7.0 FP fixture repo, got %d (%s)", res.Score, res.Grade)
	}
}

// TestV17EndToEndDiscoveryAndWASMParity verifies every new v1.7.0 detector fires identically
// through both filesystem discovery (scanner.Run) and in-memory WASM scanning (RunInMemory).
func TestV17EndToEndDiscoveryAndWASMParity(t *testing.T) {
	files := map[string]string{
		"crates/policy/src/ps_policy.rs": `pub fn split_powershell_pipeline(s: &str) -> Result<(), &'static str> {
    let mut quote_state = QuoteState::None;
    for ch in s.chars() {
        match quote_state {
            QuoteState::Single => { if ch == '\'' { quote_state = QuoteState::None; } }
            QuoteState::None => { if ('\u{2018}'..='\u{201e}').contains(&ch) { return Err("quote"); } }
        }
    }
    Ok(())
}`,
		"crates/runner/src/tmux_tool.rs": `pub fn run_prompt(sess: &str, prompt: &str) {
    let cmd = format!("cli -p '{}'", shell_escape(prompt));
    Command::new("tmux").args(["new-session", "-d", "-s", sess]).status().ok();
    Command::new("tmux").args(["send-keys", "-t", sess, &cmd, "Enter"]).status().ok();
}`,
		"packages/ext/src/domainPolicy.ts": `export function toDnrRules(host: string) {
  return [{ condition: { resourceTypes: ["main_frame", "websocket"], regexFilter: "^https?://" + host + "/" } }];
}`,
		"server/sandbox/docker_service.py": `def create_sandbox(self, request):
    host_config = {"cap_drop": ["ALL"]}
    if request.extensions.get("bootstrap.isolation") == "enable":
        host_config["cap_add"] = ["SYS_ADMIN"]
        host_config["MaskedPaths"] = []
    return host_config`,
		"backend/finetune/trainer.py": `def start_finetune(request):
    extra = request.extra_options or {}
    model_kwargs = {}
    if extra.get("trust_remote_code") == "true":
        model_kwargs["trust_remote_code"] = True
    return AutoModelForCausalLM.from_pretrained(request.model, **model_kwargs)`,
		"core/http/app.go": `package app
import (
	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
)
func Setup(e *echo.Echo, corsEnabled bool) {
	if corsEnabled {
		e.Use(middleware.CORSWithConfig(middleware.CORSConfig{}))
	} else {
		e.Use(middleware.CORS())
	}
}`,
		"app/llm/dispatch.py": `import httpx, litellm
def call_a(url, msgs):
    c = httpx.AsyncClient(follow_redirects=False)
    return litellm.acompletion(model="a", api_base=url, messages=msgs, client=c)
def call_b(url, msgs):
    return litellm.acompletion(model="b", api_base=url, messages=msgs)
`,
		"crates/daemon/src/ipc.rs": `pub fn serve() {
    let p = ServerOptions::new().create(r"\\.\pipe\agent-static-bridge").unwrap();
    let _ = p;
}`,
		"server/sandbox/k8s_builder.go": `package sandbox
func BuildPod(req Request) PodSpec {
	sc := SecurityContext{}
	if req.Extensions["mode"] == "priv" {
		sc.Privileged = ptr.To(true)
	}
	return PodSpec{SecurityContext: sc}
}`,
		// Disabled workflow in subdirectory must be dropped identically by BOTH CLI and WASM!
		".github/workflows/disabled/legacy-ai.yml": `name: Legacy
on:
  pull_request_target:
jobs:
  ai:
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@v1
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
`,
	}

	dir := t.TempDir()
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

	wantRules := []string{
		"TRICUT-BRIDGE-001",
		"TRICUT-BRIDGE-002",
		"TRICUT-BRIDGE-004",
		"TRICUT-BRIDGE-005",
		"TRICUT-SANDBOX-004",
		"TRICUT-SANDBOX-005",
		"TRICUT-TRANS-006",
		"TRICUT-ASYM-013",
	}

	cliRes, err := Run(Options{RepoDirs: []string{dir}})
	if err != nil {
		t.Fatalf("scanner.Run failed: %v", err)
	}
	memRes, err := RunInMemory(vfs)
	if err != nil {
		t.Fatalf("scanner.RunInMemory failed: %v", err)
	}

	for label, res := range map[string]model.ScanResult{"CLI": cliRes, "WASM": memRes} {
		seen := map[string]bool{}
		for _, f := range res.Findings {
			seen[f.RuleID] = true
			if f.RuleID == "TRICUT-CIAGENT-001" || f.RuleID == "TRICUT-CIAGENT-002" {
				t.Fatalf("%s scan unexpectedly scanned disabled subdir workflow: %+v", label, f)
			}
			if f.TitleZH == "" || f.RemediationZH == "" {
				t.Fatalf("%s finding %s missing bilingual ZH fields", label, f.RuleID)
			}
		}
		for _, want := range wantRules {
			if !seen[want] {
				t.Fatalf("%s scan missed %s; got findings: %+v", label, want, res.Findings)
			}
		}
	}
}
