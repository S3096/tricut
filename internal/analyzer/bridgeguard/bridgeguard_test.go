package bridgeguard

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func makeAsset(path, content string) model.Asset {
	return model.Asset{
		ID:       "agentcode:" + path,
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     path,
		Content:  content,
		Metadata: map[string]any{"repo_root": "/repo"},
	}
}

func hasRule(findings []model.Finding, ruleID string) bool {
	for _, f := range findings {
		if f.RuleID == ruleID {
			return true
		}
	}
	return false
}

func TestBridge001_RustPermissiveLocalAuthMode_PositiveAndNegative(t *testing.T) {
	vulnConfig := makeAsset("/repo/src/auth.rs", `
pub enum LocalAuthMode {
    Enforce,
    Warn,
}

impl Default for LocalAuthMode {
    fn default() -> Self {
        Self::Warn
    }
}
`)
	vulnServer := makeAsset("/repo/src/server.rs", `
use tokio_tungstenite::accept_async;
use std::process::Command;

pub async fn start_bridge(stream: TcpStream) {
    let _ws = accept_async(stream).await;
    let _ = Command::new("firefox").arg("--remote-debugging-port=9222").spawn();
}
`)
	got := AnalyzeAssets([]model.Asset{vulnConfig, vulnServer})
	if !hasRule(got, "TRICUT-BRIDGE-001") {
		t.Fatalf("expected TRICUT-BRIDGE-001 for permissive LocalAuthMode::Warn default, got %+v", got)
	}

	// Safe: Enforce by default + Warn arm explicitly returns Err (or only Enforce used) + token verification
	safeConfig := makeAsset("/repo/src/auth.rs", `
pub enum LocalAuthMode {
    Enforce,
    Warn,
}

impl Default for LocalAuthMode {
    fn default() -> Self {
        Self::Enforce
    }
}

pub fn check_auth<'a>(mode: LocalAuthMode, token: &'a str, expected: &'a str) -> Result<(), &'static str> {
    if token != expected {
        return Err("unauthorized");
    }
    Ok(())
}
`)
	safeServer := makeAsset("/repo/src/server.rs", `
use tokio_tungstenite::accept_hdr_async;
use std::process::Command;

pub async fn start_bridge(stream: TcpStream, expected: &str) {
    let _ = check_auth(LocalAuthMode::Enforce, "x", expected);
    let _ws = accept_hdr_async(stream, |req, resp| Ok(resp)).await;
    let _ = Command::new("firefox").spawn();
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_warn_mode_in_unit_test_only() {
        let _m = LocalAuthMode::Warn;
    }
}
`)
	gotSafe := AnalyzeAssets([]model.Asset{safeConfig, safeServer})
	if hasRule(gotSafe, "TRICUT-BRIDGE-001") {
		t.Fatalf("expected 0 TRICUT-BRIDGE-001 on enforced auth with cfg(test) Warn, got %+v", gotSafe)
	}
}

func TestBridge002_PowerShellUnicodeQuoteEscape_PositiveAndNegative(t *testing.T) {
	vulnRust := makeAsset("/repo/src/win_proc.rs", `
use std::process::Command;

pub fn query_lock_owner<'a>(profile_path: &'a str) -> String {
    let escaped = profile_path.replace('\'', "''");
    let script = format!("Get-CimInstance Win32_Process | Where-Object {{ $_.CommandLine -like '*{}*' }}", escaped);
    let out = Command::new("powershell")
        .args(["-NoProfile", "-Command", &script])
        .output();
    format!("{:?}", out)
}
`)
	got := Analyze(vulnRust)
	if !hasRule(got, "TRICUT-BRIDGE-002") {
		t.Fatalf("expected TRICUT-BRIDGE-002 on ASCII-only single-quote escape for PowerShell -Command, got %+v", got)
	}

	// Safe: passes parameter via environment variable `$env:TARGET_PATH`
	safeEnv := makeAsset("/repo/src/win_proc.rs", `
use std::process::Command;

pub fn query_lock_owner(profile_path: &str) {
    let _ = Command::new("powershell")
        .env("TARGET_PATH", profile_path)
        .args(["-NoProfile", "-Command", "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like $env:TARGET_PATH }"])
        .output();
}
`)
	if gotSafe := Analyze(safeEnv); hasRule(gotSafe, "TRICUT-BRIDGE-002") {
		t.Fatalf("expected 0 TRICUT-BRIDGE-002 when using $env: parameter passing, got %+v", gotSafe)
	}

	// Safe: rejects/escapes Unicode smart quotes U+2018-U+201B explicitly
	safeUnicode := makeAsset("/repo/src/win_proc.rs", `
use std::process::Command;

pub fn query_lock_owner(profile_path: &str) {
    if profile_path.chars().any(|c| matches!(c, '\u{2018}'..='\u{201b}')) {
        return;
    }
    let escaped = profile_path.replace('\'', "''");
    let script = format!("Write-Output '{}'", escaped);
    let _ = Command::new("powershell").args(["-Command", &script]).output();
}
`)
	if gotSafe := Analyze(safeUnicode); hasRule(gotSafe, "TRICUT-BRIDGE-002") {
		t.Fatalf("expected 0 TRICUT-BRIDGE-002 when Unicode smart quotes are filtered, got %+v", gotSafe)
	}

	// Safe: static literal PowerShell command with no dynamic interpolation
	safeStatic := makeAsset("/repo/src/win_info.go", `
package wininfo
import "os/exec"
func Version() {
	_ = exec.Command("powershell", "-NoProfile", "-Command", "$PSVersionTable.PSVersion").Run()
}
`)
	if gotSafe := Analyze(safeStatic); hasRule(gotSafe, "TRICUT-BRIDGE-002") {
		t.Fatalf("expected 0 TRICUT-BRIDGE-002 on constant literal PowerShell command, got %+v", gotSafe)
	}
}

func TestBridge003_ProtocolBlocklistMissingFileAndBiDiPassthrough(t *testing.T) {
	// 3A Positive: CDP_BLOCKED_PROTOCOLS omits file:
	vulnBlocklist := makeAsset("/repo/src/cdp_guard.rs", `
const CDP_BLOCKED_PROTOCOLS: &[&str] = &[
    "javascript:",
    "chrome:",
    "chrome-extension:",
    "about:",
    "data:",
];

pub fn validate_tab_url(url: &str) -> bool {
    !CDP_BLOCKED_PROTOCOLS.iter().any(|p| url.starts_with(p))
}
`)
	if got := Analyze(vulnBlocklist); !hasRule(got, "TRICUT-BRIDGE-003") {
		t.Fatalf("expected TRICUT-BRIDGE-003 for CDP_BLOCKED_PROTOCOLS omitting file:, got %+v", got)
	}

	// 3A Negative: includes file:
	safeBlocklist := makeAsset("/repo/src/cdp_guard.rs", `
const CDP_BLOCKED_PROTOCOLS: &[&str] = &[
    "javascript:",
    "chrome:",
    "chrome-extension:",
    "about:",
    "data:",
    "file:",
];

pub fn validate_tab_url(url: &str) -> bool {
    !CDP_BLOCKED_PROTOCOLS.iter().any(|p| url.starts_with(p))
}
`)
	if got := Analyze(safeBlocklist); hasRule(got, "TRICUT-BRIDGE-003") {
		t.Fatalf("expected 0 TRICUT-BRIDGE-003 when file: is blocked, got %+v", got)
	}

	// 3A Negative: strict http/https allowlist
	safeAllowlist := makeAsset("/repo/src/nav_guard.ts", `
const ALLOWED_PROTOCOLS = ["http:", "https:"];
export function isSafeTabUrl(raw: string): boolean {
  const u = new URL(raw);
  return ALLOWED_PROTOCOLS.includes(u.protocol);
}
`)
	if got := Analyze(safeAllowlist); hasRule(got, "TRICUT-BRIDGE-003") {
		t.Fatalf("expected 0 TRICUT-BRIDGE-003 on strict http/https allowlist, got %+v", got)
	}

	// 3B Positive: Unfiltered handle_bidi_send forwarding raw method without allowlist
	vulnBiDi := makeAsset("/repo/src/bidi.rs", `
pub async fn handle_bidi_send(client: &BidiClient, method: &str, params: Value) -> Result<Value, Error> {
    let payload = json!({
        "id": 1,
        "method": method,
        "params": params
    });
    client.send_command(method, payload).await
}
`)
	if got := Analyze(vulnBiDi); !hasRule(got, "TRICUT-BRIDGE-003") {
		t.Fatalf("expected TRICUT-BRIDGE-003 for unfiltered handle_bidi_send, got %+v", got)
	}

	// 3B Negative: Allowlisted BiDi methods
	safeBiDi := makeAsset("/repo/src/bidi.rs", `
const ALLOWED_BIDI_METHODS: &[&str] = &["browsingContext.navigate", "browsingContext.captureScreenshot"];

pub async fn handle_bidi_send(client: &BidiClient, method: &str, params: Value) -> Result<Value, Error> {
    if !ALLOWED_BIDI_METHODS.contains(&method) {
        return Err(Error::Forbidden);
    }
    let payload = json!({ "id": 1, "method": method, "params": params });
    client.send_command(method, payload).await
}
`)
	if got := Analyze(safeBiDi); hasRule(got, "TRICUT-BRIDGE-003") {
		t.Fatalf("expected 0 TRICUT-BRIDGE-003 when BiDi method allowlist is enforced, got %+v", got)
	}
}

func TestBridgeAuditEdgeCases(t *testing.T) {
	// P0 #7: Rust #[cfg(test)] mod tests; (with semicolon) must NOT erase following production fn,
	// lifetimes <'a, 'b> must NOT break comment masking, and raw strings r#"\"# inside cfg(test) must close properly.
	rustEdge := makeAsset("/repo/src/bridge.rs", `
#[cfg(test)]
mod external_tests;

pub fn query_ps<'a, 'b>(a: &'a str, _b: &'b str) {
    // comment with $env:TARGET that must be masked
    let esc = a.replace('\'', "''");
    let script = format!("Get-Process | Where-Object {{ $_.Path -like '*{}*' }}", esc);
    let _ = Command::new("powershell").args(["-Command", &script]).output();
}

#[cfg(test)]
mod inline_tests {
    fn dummy() {
        let _raw = r#"\"#;
        let _ch = '}';
        let _m = LocalAuthMode::Warn;
    }
}
`)
	got := Analyze(rustEdge)
	if !hasRule(got, "TRICUT-BRIDGE-002") {
		t.Fatalf("expected TRICUT-BRIDGE-002 after #[cfg(test)] mod tests; and lifetimes, got %+v", got)
	}
	if hasRule(got, "TRICUT-BRIDGE-001") {
		t.Fatalf("expected 0 TRICUT-BRIDGE-001 from inline #[cfg(test)] with raw string r#\"\\\"# and '}', got %+v", got)
	}

	// P1 #12: TypeScript inline object return type Promise<{ result: any }> and file-wide dispatcher switch must NOT suppress handleBidiSend
	tsBiDi := makeAsset("/repo/src/bidi.ts", `
export function dispatch(req: { method: string }) {
  switch (req.method) {
    case "bidi.send": return handleBidiSend(req.method, {});
  }
}
export async function handleBidiSend(method: string, params: any): Promise<{ result: any }> {
  return cdp.send(method, params);
}
`)
	if gotTS := Analyze(tsBiDi); !hasRule(gotTS, "TRICUT-BRIDGE-003") {
		t.Fatalf("expected TRICUT-BRIDGE-003 on TS Promise<{ result: any }> with outer dispatcher switch, got %+v", gotTS)
	}

	// P1 #11: Unrelated "2018" year or $env:TEMP must NOT silence TRICUT-BRIDGE-002
	psWithTemp := makeAsset("/repo/src/ps.rs", `
// Copyright 2018
pub fn run(user_input: &str) {
    let script = format!("Set-Content -Path \"$env:TEMP\\out.txt\" -Value '*{}*'", user_input);
    let _ = Command::new("powershell").args(["-Command", &script]).output();
}
`)
	if gotPS := Analyze(psWithTemp); !hasRule(gotPS, "TRICUT-BRIDGE-002") {
		t.Fatalf("expected TRICUT-BRIDGE-002 even when 2018 or $env:TEMP appears, got %+v", gotPS)
	}
}
