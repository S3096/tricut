package scanner

import (
	"os"
	"path/filepath"
	"testing"
)

func TestV16EndToEndRustBridgeAndGoAstDetection(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"daemon/src/auth.rs": `pub enum LocalAuthMode { Enforce, Warn }
impl Default for LocalAuthMode {
    fn default() -> Self { Self::Warn }
}
`,
		"daemon/src/ws.rs": `use tokio_tungstenite::accept_async;
use std::process::Command;
pub async fn run_ws(stream: TcpStream) {
    let _ws = accept_async(stream).await;
    let _ = Command::new("browser").spawn();
}
`,
		"daemon/src/win.rs": `use std::process::Command;
pub fn find_lock(path: &str) {
    let esc = path.replace('\'', "''");
    let script = format!("Get-Process | Where-Object {{ $_.Path -eq '{}' }}", esc);
    let _ = Command::new("powershell").args(["-NoProfile", "-Command", &script]).output();
}
`,
		"daemon/src/cdp.rs": `const CDP_BLOCKED_PROTOCOLS: &[&str] = &["javascript:", "chrome:", "about:"];
pub async fn handle_bidi_send(client: &BidiClient, method: &str, params: Value) {
    let _ = client.send_command(method, params).await;
}
`,
		"backend/routes.go": `package backend
import "github.com/gin-gonic/gin"
func Mount(r *gin.Engine) {
	r.POST("/api/projects", authMiddleware, createProj)
	r.DELETE("/api/projects/:id", authMiddleware, deleteProj)
	r.POST("/api/agent-chat", unguardedChat)
}
func createProj(c *gin.Context) {}
func deleteProj(c *gin.Context) {}
func unguardedChat(c *gin.Context) { c.JSON(200, nil) }
`,
		"backend/egress.go": `package backend
import (
	"errors"
	"net"
	"net/http"
	"syscall"
)
func NewSafeEgressClient() *http.Client {
	d := &net.Dialer{
		Control: func(network, address string, c syscall.RawConn) error {
			host, _, _ := net.SplitHostPort(address)
			if ip := net.ParseIP(host); ip != nil && (ip.IsPrivate() || ip.IsLoopback()) {
				return errors.New("blocked private IP")
			}
			return nil
		},
	}
	return &http.Client{Transport: &http.Transport{DialContext: d.DialContext}}
}
`,
		"backend/probe.go": `package backend
import (
	"context"
	"net/http"
)
func ProbeProvider(ctx context.Context, targetURL string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL+"/models", nil)
	if err != nil {
		return nil, err
	}
	return http.DefaultClient.Do(req)
}
`,
	}

	var vfiles []VirtualFile
	for rel, content := range files {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		vfiles = append(vfiles, VirtualFile{Path: rel, Content: content})
	}

	wantRules := []string{
		"TRICUT-BRIDGE-001",
		"TRICUT-BRIDGE-002",
		"TRICUT-BRIDGE-003",
		"TRICUT-AUTH-002",
		"TRICUT-ASYM-012",
	}

	// 1. CLI / Filesystem scanner
	resFS, err := Run(Options{RepoDirs: []string{dir}})
	if err != nil {
		t.Fatalf("scanner.Run failed: %v", err)
	}
	gotFS := map[string]bool{}
	for _, f := range resFS.Findings {
		gotFS[f.RuleID] = true
	}
	for _, r := range wantRules {
		if !gotFS[r] {
			t.Errorf("CLI filesystem scan missed %s (got: %v)", r, gotFS)
		}
	}

	// 2. WASM / In-Memory scanner parity
	resMem, err := RunInMemory(vfiles)
	if err != nil {
		t.Fatalf("scanner.RunInMemory failed: %v", err)
	}
	gotMem := map[string]bool{}
	for _, f := range resMem.Findings {
		gotMem[f.RuleID] = true
	}
	for _, r := range wantRules {
		if !gotMem[r] {
			t.Errorf("WASM RunInMemory missed %s (got: %v)", r, gotMem)
		}
	}
}

func TestV16CleanRustAndGoReposZeroFPR(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"daemon/src/auth.rs": `pub enum LocalAuthMode { Enforce, Warn }
impl Default for LocalAuthMode {
    fn default() -> Self { Self::Enforce }
}
pub fn verify_token<'a>(tok: &'a str, expected: &'a str) -> Result<(), &'static str> {
    if tok != expected { return Err("denied"); }
    Ok(())
}
#[cfg(test)]
mod tests {
    #[test]
    fn allow_warn_in_tests() { let _ = super::LocalAuthMode::Warn; }
}
`,
		"daemon/src/win.rs": `use std::process::Command;
pub fn find_lock(path: &str) {
    let _ = Command::new("powershell")
        .env("LOCK_PATH", path)
        .args(["-NoProfile", "-Command", "Get-Process | Where-Object { $_.Path -eq $env:LOCK_PATH }"])
        .output();
}
`,
		"daemon/src/cdp.rs": `const CDP_BLOCKED_PROTOCOLS: &[&str] = &["javascript:", "chrome:", "about:", "file:"];
const ALLOWED_BIDI_METHODS: &[&str] = &["browsingContext.navigate"];
pub async fn handle_bidi_send(client: &BidiClient, method: &str, params: Value) -> Result<(), Error> {
    if !ALLOWED_BIDI_METHODS.contains(&method) { return Err(Error::Denied); }
    client.send_command(method, params).await
}
`,
		"backend/routes.go": `package backend
import "github.com/gin-gonic/gin"
func Mount(r *gin.Engine) {
	r.GET("/health", func(c *gin.Context) { c.String(200, "ok") })
	api := r.Group("/api")
	api.Use(authMiddleware)
	api.POST("/projects", createProj)
	api.DELETE("/projects/:id", deleteProj)
	api.POST("/agent-chat", safeChat)
}
func createProj(c *gin.Context) {}
func deleteProj(c *gin.Context) {}
func safeChat(c *gin.Context) { c.JSON(200, nil) }
`,
		"backend/egress.go": `package backend
import (
	"context"
	"errors"
	"net"
	"net/http"
	"syscall"
)
func NewSafeEgressClient() *http.Client {
	d := &net.Dialer{
		Control: func(network, address string, c syscall.RawConn) error {
			host, _, _ := net.SplitHostPort(address)
			if ip := net.ParseIP(host); ip != nil && (ip.IsPrivate() || ip.IsLoopback()) {
				return errors.New("blocked private IP")
			}
			return nil
		},
	}
	return &http.Client{Transport: &http.Transport{DialContext: d.DialContext}}
}
func ProbeProvider(ctx context.Context, targetURL string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL+"/models", nil)
	if err != nil { return nil, err }
	return NewSafeEgressClient().Do(req)
}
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
		t.Fatalf("expected 0 findings on hardened v1.6.0 Rust+Go repo, got %d: %+v", len(res.Findings), res.Findings)
	}
	if res.Score != 100 || res.Grade != "A" {
		t.Fatalf("expected Score=100 Grade=A on clean repo, got %d (%s)", res.Score, res.Grade)
	}
}
