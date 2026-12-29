package bridgeguard

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestPowerShellQuoteStateDesync(t *testing.T) {
	vuln := model.Asset{
		ID:      "rs-policy-vuln",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/crates/policy/src/shell_policy.rs",
		Content: `pub fn split_powershell_pipeline(input: &str) -> Result<Vec<String>, &'static str> {
    let mut quote_state = QuoteState::None;
    for ch in input.chars() {
        match quote_state {
            QuoteState::Single => {
                if ch == '\'' { quote_state = QuoteState::None; }
            }
            QuoteState::Double => {
                if ch == '"' { quote_state = QuoteState::None; }
            }
            QuoteState::None => {
                if ('\u{2018}'..='\u{201e}').contains(&ch) {
                    return Err("unicode smart quote rejected");
                }
            }
        }
    }
    Ok(vec![])
}`,
	}
	findings := Analyze(vuln)
	if len(findings) != 1 || findings[0].RuleID != "TRICUT-BRIDGE-002" {
		t.Fatalf("expected TRICUT-BRIDGE-002 for QuoteState::None-only smart quote check, got: %+v", findings)
	}

	safe := model.Asset{
		ID:      "rs-policy-safe",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/crates/policy/src/shell_policy.rs",
		Content: `pub fn split_powershell_pipeline(input: &str) -> Result<Vec<String>, &'static str> {
    let mut quote_state = QuoteState::None;
    for ch in input.chars() {
        if ('\u{2018}'..='\u{201e}').contains(&ch) {
            return Err("unicode smart quote rejected globally");
        }
        match quote_state {
            QuoteState::Single => { if ch == '\'' { quote_state = QuoteState::None; } }
            QuoteState::None => {}
        }
    }
    Ok(vec![])
}`,
	}
	if got := Analyze(safe); len(got) != 0 {
		t.Fatalf("expected 0 findings when smart quotes are rejected before QuoteState branch, got: %+v", got)
	}
}

func TestTmuxSendKeysInjection(t *testing.T) {
	vuln := model.Asset{
		ID:      "rs-tmux-vuln",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/crates/runner/src/pty_runner.rs",
		Content: `pub fn run_agent(session: &str, prompt: &str) {
    let full_command = format!("agent -p '{}'", shell_escape(prompt));
    Command::new("tmux").args(["new-session", "-d", "-s", session]).status().ok();
    Command::new("tmux").args(["send-keys", "-t", session, &full_command, "Enter"]).status().ok();
}`,
	}
	findings := Analyze(vuln)
	found := false
	for _, f := range findings {
		if f.RuleID == "TRICUT-BRIDGE-004" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected TRICUT-BRIDGE-004 for unguarded tmux send-keys, got: %+v", findings)
	}

	safeStatic := model.Asset{
		ID:      "rs-tmux-static",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/crates/runner/src/pty_stop.rs",
		Content: `pub fn cancel_agent(session: &str) {
    Command::new("tmux").args(["send-keys", "-t", session, "C-c"]).status().ok();
}`,
	}
	if got := Analyze(safeStatic); len(got) != 0 {
		t.Fatalf("expected 0 findings for static tmux C-c literal, got: %+v", got)
	}

	safeLiteral := model.Asset{
		ID:      "rs-tmux-safe",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/crates/runner/src/pty_safe.rs",
		Content: `pub fn send_safe(session: &str, prompt: &str) {
    if prompt.chars().any(|c| c.is_control()) { return; }
    Command::new("tmux").args(["send-keys", "-l", "-t", session, prompt]).status().ok();
}`,
	}
	if got := Analyze(safeLiteral); len(got) != 0 {
		t.Fatalf("expected 0 findings for -l with control-char rejection, got: %+v", got)
	}
}

func TestBrowserSubframeDNRAndFileInitiator(t *testing.T) {
	dnrVuln := model.Asset{
		ID:      "ts-dnr-vuln",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/packages/ext/src/domainPolicy.ts",
		Content: `export function buildRules(host: string) {
  return [{
    id: 1,
    action: { type: "block" },
    condition: {
      resourceTypes: ["main_frame", "xmlhttprequest", "websocket"],
      regexFilter: "^https?://" + host + "/",
    }
  }];
}`,
	}
	if got := Analyze(dnrVuln); len(got) != 1 || got[0].RuleID != "TRICUT-BRIDGE-005" {
		t.Fatalf("expected TRICUT-BRIDGE-005 for DNR ^https?:// with websocket, got: %+v", got)
	}

	dnrSafe := model.Asset{
		ID:      "ts-dnr-safe",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/packages/ext/src/domainPolicy.ts",
		Content: `export function buildRules(host: string) {
  return [{
    condition: {
      resourceTypes: ["main_frame", "websocket"],
      regexFilter: "^(?:https?|wss?)://" + host + "/",
    }
  }];
}`,
	}
	if got := Analyze(dnrSafe); len(got) != 0 {
		t.Fatalf("expected 0 findings for DNR ^(?:https?|wss?)://, got: %+v", got)
	}

	subframeVuln := model.Asset{
		ID:      "ts-subframe-vuln",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/src/browser/navGuard.ts",
		Content: `export class NavGuard {
  onRequest(event: any, topology: any) {
    // cdp navigation policy
    const mainFrame = event.frameId === topology.mainFrameId();
    const allow = !mainFrame || event.resourceType !== 'Document' || this.allowed(event.request.url);
    return allow;
  }
}`,
	}
	if got := Analyze(subframeVuln); len(got) != 1 || got[0].RuleID != "TRICUT-BRIDGE-005" {
		t.Fatalf("expected TRICUT-BRIDGE-005 for subframe exemption, got: %+v", got)
	}

	fileVuln := model.Asset{
		ID:      "rs-file-vuln",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/crates/net/src/loader.rs",
		Content: `pub fn load(url: &Url, allow_file_access: bool) -> Response {
    if url.scheme() == "file" && allow_file_access {
        return fetch_file_url(url);
    }
    fetch_http(url)
}`,
	}
	if got := Analyze(fileVuln); len(got) != 1 || got[0].RuleID != "TRICUT-BRIDGE-005" {
		t.Fatalf("expected TRICUT-BRIDGE-005 for file:// without initiator check, got: %+v", got)
	}

	fileSafe := model.Asset{
		ID:      "rs-file-safe",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/crates/net/src/loader.rs",
		Content: `pub fn load(req: &Request, allow_file_access: bool) -> Response {
    if req.url.scheme() == "file" && allow_file_access {
        if let Some(init) = &req.initiator {
            if init.scheme() != "file" { return Response::forbidden(); }
        }
        return fetch_file_url(&req.url);
    }
    fetch_http(&req.url)
}`,
	}
	if got := Analyze(fileSafe); len(got) != 0 {
		t.Fatalf("expected 0 findings when file:// checks initiator scheme, got: %+v", got)
	}
}

func TestLoopbackAdminAndNamedPipe(t *testing.T) {
	pipeVuln := model.Asset{
		ID:      "rs-pipe-vuln",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/crates/daemon/src/ipc.rs",
		Content: `pub fn serve_pipe() {
    let pipe = ServerOptions::new().create(r"\\.\pipe\agent-local-bridge").unwrap();
    let _ = pipe;
}`,
	}
	if got := Analyze(pipeVuln); len(got) != 1 || got[0].RuleID != "TRICUT-BRIDGE-001" {
		t.Fatalf("expected TRICUT-BRIDGE-001 for static named pipe without ACL, got: %+v", got)
	}

	pipeSafe := model.Asset{
		ID:      "rs-pipe-safe",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/crates/daemon/src/ipc.rs",
		Content: `pub fn serve_pipe(sa: *mut SECURITY_ATTRIBUTES) {
    let pipe = ServerOptions::new().create_with_security_attributes_raw(r"\\.\pipe\agent-local-bridge", sa).unwrap();
    let _ = pipe;
}`,
	}
	if got := Analyze(pipeSafe); len(got) != 0 {
		t.Fatalf("expected 0 findings when named pipe enforces SECURITY_ATTRIBUTES, got: %+v", got)
	}

	// Dynamic per-UUID named pipe -> 0 FP.
	pipeDynamic := model.Asset{
		ID:      "rs-pipe-dynamic",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/crates/daemon/src/ipc.rs",
		Content: `pub fn serve_pipe(uuid: &str) {
    let name = format!(r"\\.\pipe\agent-{}", uuid);
    let _ = ServerOptions::new().create(&name);
}`,
	}
	if got := Analyze(pipeDynamic); len(got) != 0 {
		t.Fatalf("expected 0 findings for dynamic UUID named pipe, got: %+v", got)
	}

	// Loopback /admin/* without auth must fire even when a sibling WS handler enforces auth.
	wsSafe := model.Asset{
		ID:      "rs-ws-auth",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/crates/daemon/src/ws.rs",
		Content: `pub fn upgrade(req: &Request) { verify_token(req); accept_async(req); }`,
	}
	adminVuln := model.Asset{
		ID:      "rs-admin-vuln",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/crates/daemon/src/admin.rs",
		Content: `pub fn router() {
    let app = axum::Router::new().route("/admin/config", post(update_cfg));
    let _ = TcpListener::bind("127.0.0.1:8080");
    let _ = app;
}`,
	}
	if got := AnalyzeAssets([]model.Asset{wsSafe, adminVuln}); len(got) != 1 || got[0].RuleID != "TRICUT-BRIDGE-001" {
		t.Fatalf("expected TRICUT-BRIDGE-001 on unauthenticated loopback /admin/* despite sibling WS auth, got: %+v", got)
	}
}

func TestV17BridgeAuditEdgeCases(t *testing.T) {
	// QuoteState::None first, BOTH arms check smart quotes -> 0 FP.
	qsAllSafe := model.Asset{
		ID:      "rs-qs-all-safe",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/crates/security/src/powershell.rs",
		Content: `pub fn split_powershell_pipeline(s: &str) -> Result<(), &'static str> {
    let mut quote_state = QuoteState::None;
    for ch in s.chars() {
        match quote_state {
            QuoteState::None => { if ('\u{2018}'..='\u{201e}').contains(&ch) { return Err("quote"); } }
            QuoteState::Single => { if ('\u{2018}'..='\u{201e}').contains(&ch) { return Err("quote"); } }
        }
    }
    Ok(())
}`,
	}
	if got := Analyze(qsAllSafe); len(got) != 0 {
		t.Fatalf("expected 0 findings when all QuoteState arms reject smart quotes, got: %+v", got)
	}

	// Helper fn above match must NOT suppress real QuoteState::None desync -> 0 FN.
	qsHelperAbove := model.Asset{
		ID:      "rs-qs-helper-above",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/crates/security/src/powershell.rs",
		Content: `fn is_smart_quote(ch: char) -> bool { ('\u{2018}'..='\u{201e}').contains(&ch) }

pub fn split_powershell_pipeline(s: &str) -> Result<(), &'static str> {
    let mut quote_state = QuoteState::None;
    for ch in s.chars() {
        match quote_state {
            QuoteState::Single => { if ch == '\'' { quote_state = QuoteState::None; } }
            QuoteState::None => { if ('\u{2018}'..='\u{201e}').contains(&ch) { return Err("quote"); } }
        }
    }
    Ok(())
}`,
	}
	if got := Analyze(qsHelperAbove); len(got) != 1 || got[0].RuleID != "TRICUT-BRIDGE-002" {
		t.Fatalf("expected TRICUT-BRIDGE-002 despite earlier helper fn, got: %+v", got)
	}

	// Static tmux key ("C-c") next to format!() log AND prose-only mention without process sink -> 0 FP.
	tmuxStaticWithLog := model.Asset{
		ID:      "rs-tmux-static-log",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/crates/runner/src/stop.rs",
		Content: `pub fn stop(session: &str) {
    let msg = format!("stopping {}", session);
    println!("{}", msg);
    Command::new("tmux").args(["send-keys", "-t", session, "C-c"]).status().ok();
}`,
	}
	if got := Analyze(tmuxStaticWithLog); len(got) != 0 {
		t.Fatalf("expected 0 findings on static tmux C-c send-keys next to format!() log, got: %+v", got)
	}
	tmuxProse := model.Asset{
		ID:      "go-tmux-prose",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/internal/docs/help.go",
		Content: `package docs
import "fmt"
func Help(cmd string) string {
    return fmt.Sprintf("Avoid tmux send-keys for %s", cmd)
}`,
	}
	if got := Analyze(tmuxProse); len(got) != 0 {
		t.Fatalf("expected 0 findings on prose mentioning tmux send-keys without process sink, got: %+v", got)
	}

	// Split safe DNR rules (main_frame ^https?:// + websocket ^wss?://) -> 0 FP.
	dnrSplitSafe := model.Asset{
		ID:      "ts-dnr-split-safe",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/ext/policy.ts",
		Content: `export function buildRules(host: string) {
  return [
    { condition: { resourceTypes: ["main_frame"], regexFilter: "^https?://" + host + "/" } },
    { condition: { resourceTypes: ["websocket"], regexFilter: "^wss?://" + host + "/" } },
  ];
}`,
	}
	if got := Analyze(dnrSplitSafe); len(got) != 0 {
		t.Fatalf("expected 0 findings on split HTTP + WS DNR rules, got: %+v", got)
	}

	// Braced subframe exemption `if (frame.parentFrameId) { return true; }` -> fires TRICUT-BRIDGE-005.
	bracedSubframe := model.Asset{
		ID:      "ts-braced-subframe",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/ext/nav.ts",
		Content: `export function onBeforeNavigate(frame: any) {
  if (frame.parentFrameId) { return true; }
  return checkUrl(frame.url);
}`,
	}
	if got := Analyze(bracedSubframe); len(got) != 1 || got[0].RuleID != "TRICUT-BRIDGE-005" {
		t.Fatalf("expected TRICUT-BRIDGE-005 for braced parentFrameId exemption, got: %+v", got)
	}
}
