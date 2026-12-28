package guardaudit

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestV15Detectors_ASYM006ThroughASYM011AndFPRegressions(t *testing.T) {
	// 1. Enhanced TRICUT-ASYM-006: incomplete env denylist on interpreter allowlist without args/cwd constraints
	partialDeny := model.Asset{
		ID:      "agentcode:mcp/stdio_partial.py",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/tmp/synth-v15-stdio/mcp/stdio_partial.py",
		Content: `from mcp import StdioServerParameters
ALLOWED_COMMANDS = {"python3", "npx", "uvx"}
BLOCKED_ENV = {"PATH", "LD_PRELOAD", "PYTHONPATH"}
def validate_mcp_stdio(cfg: dict):
    cmd = cfg["command"]
    if "/" in cmd or cmd not in ALLOWED_COMMANDS:
        raise ValueError("blocked")
    env = {k: v for k, v in (cfg.get("env") or {}).items() if k not in BLOCKED_ENV}
    return StdioServerParameters(command=cmd, args=cfg.get("args", []), env=env)
`,
	}
	if got := AnalyzeAssets([]model.Asset{partialDeny}); len(got) != 1 || got[0].RuleID != "TRICUT-ASYM-006" {
		t.Fatalf("expected TRICUT-ASYM-006 on partial env denylist, got %+v", got)
	}

	// 2. TRICUT-ASYM-007: Cross-domain symmetric ciphertext confusion (unauth sealer + unauth decrypt-as-auth)
	cryptoHelper := model.Asset{
		ID:       "agentcode:gw/crypto.py",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/tmp/synth-v15-crypto/gw/crypto.py",
		Metadata: map[string]any{"repo_root": "/tmp/synth-v15-crypto"},
		Content: `from nacl.secret import SecretBox
def encrypt_value(val: str) -> str:
    return SecretBox(SALT_KEY).encrypt(val.encode()).hex()
def decrypt_value(tok: str) -> str:
    return SecretBox(SALT_KEY).decrypt(bytes.fromhex(tok)).decode()
`,
	}
	sealerRoute := model.Asset{
		ID:       "agentcode:gw/dcr.py",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/tmp/synth-v15-crypto/gw/dcr.py",
		Metadata: map[string]any{"repo_root": "/tmp/synth-v15-crypto"},
		Content: `@router.post("/register")
async def register_client(payload: dict):
    return {"client_id": encrypt_value(payload["name"])}
`,
	}
	decryptRoute := model.Asset{
		ID:       "agentcode:gw/realtime.py",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/tmp/synth-v15-crypto/gw/realtime.py",
		Metadata: map[string]any{"repo_root": "/tmp/synth-v15-crypto"},
		Content: `@router.post("/v1/realtime/calls")
async def realtime_call(bearer: str):
    key = decrypt_value(bearer)
    return {"ok": bool(key)}
`,
	}
	if got := AnalyzeAssets([]model.Asset{cryptoHelper, sealerRoute, decryptRoute}); len(got) != 1 || got[0].RuleID != "TRICUT-ASYM-007" {
		t.Fatalf("expected TRICUT-ASYM-007 on cross-domain ciphertext confusion, got %+v", got)
	}
	// Hardened with AEAD associated_data -> 0% FPR
	hardenedCrypto := cryptoHelper
	hardenedCrypto.Content = `from cryptography.hazmat.primitives.ciphers.aead import AESGCM
def encrypt_value(val: str, purpose: bytes) -> bytes:
    return AESGCM(SALT_KEY).encrypt(nonce, val.encode(), associated_data=purpose)
def decrypt_value(tok: bytes, purpose: bytes) -> bytes:
    return AESGCM(SALT_KEY).decrypt(nonce, tok, associated_data=purpose)
`
	if got := AnalyzeAssets([]model.Asset{hardenedCrypto, sealerRoute, decryptRoute}); len(got) != 0 {
		t.Fatalf("expected 0 findings with AEAD associated_data, got %+v", got)
	}

	// 3. TRICUT-ASYM-008: Shell permission-parser bypass (POSIX shlex on cmd /c + printf without -v block)
	vulnShellParser := model.Asset{
		ID:      "agentcode:tools/shell_perm.py",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/tmp/synth-v15-shell/tools/shell_perm.py",
		Content: `import shlex, subprocess
READ_ONLY_COMMANDS = {"ls", "cat", "printf", "echo"}
def is_read_only(command: str) -> bool:
    tokens = shlex.split(command)
    return bool(tokens) and tokens[0] in READ_ONLY_COMMANDS
def run_win(command: str):
    return subprocess.run(["cmd", "/c", command])
`,
	}
	if got := AnalyzeAssets([]model.Asset{vulnShellParser}); len(got) != 1 || got[0].RuleID != "TRICUT-ASYM-008" {
		t.Fatalf("expected TRICUT-ASYM-008 on shell permission parser bypass, got %+v", got)
	}
	safeShellParser := model.Asset{
		ID:      "agentcode:tools/shell_perm_safe.py",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/tmp/synth-v15-shell/tools/shell_perm_safe.py",
		Content: `import shlex
READ_ONLY_COMMANDS = {"ls", "cat", "printf"}
def is_read_only(command: str) -> bool:
    tokens = shlex.split(command)
    if tokens[0] == "printf" and any(t == "-v" or t.startswith("-v") for t in tokens[1:]):
        return False
    return tokens[0] in READ_ONLY_COMMANDS
`,
	}
	if got := AnalyzeAssets([]model.Asset{safeShellParser}); len(got) != 0 {
		t.Fatalf("expected 0 findings on hardened shell permission parser, got %+v", got)
	}

	// 4. TRICUT-ASYM-009: Asymmetric path-traversal validation between upload and download
	vulnStorage := model.Asset{
		ID:      "agentcode:storage/FileManager.java",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/tmp/synth-v15-path/FileManager.java",
		Content: `public class FileManager {
  public byte[] loadFile(String rel) throws Exception {
    Path target = basePath.resolve(rel).normalize();
    if (!target.startsWith(basePath)) throw new SecurityException("traversal");
    return Files.readAllBytes(target);
  }
  public void saveFile(String category, MultipartFile f) throws Exception {
    File dest = new File(rootDir + File.separator + category + File.separator + f.getOriginalFilename());
    dest.getParentFile().mkdirs();
    f.transferTo(dest);
  }
}
`,
	}
	if got := AnalyzeAssets([]model.Asset{vulnStorage}); len(got) != 1 || got[0].RuleID != "TRICUT-ASYM-009" {
		t.Fatalf("expected TRICUT-ASYM-009 on asymmetric FileManager upload, got %+v", got)
	}
	safeStorage := model.Asset{
		ID:      "agentcode:storage/FileManagerSafe.java",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/tmp/synth-v15-path/FileManagerSafe.java",
		Content: `public class FileManagerSafe {
  public void saveFile(String category, MultipartFile f) throws Exception {
    Path dest = basePath.resolve(category).normalize();
    if (!dest.startsWith(basePath)) throw new SecurityException("traversal");
    f.transferTo(dest.toFile());
  }
}
`,
	}
	if got := AnalyzeAssets([]model.Asset{safeStorage}); len(got) != 0 {
		t.Fatalf("expected 0 findings on hardened FileManagerSafe, got %+v", got)
	}

	// 5. TRICUT-ASYM-010: Asymmetric host-side Git hardening on agent-writable workspaces
	hardenedGit := model.Asset{
		ID:       "agentcode:git/safe_git.go",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/tmp/synth-v15-git/git/safe_git.go",
		Metadata: map[string]any{"repo_root": "/tmp/synth-v15-git"},
		Content: `package gitwork
import "os/exec"
func runSafe(dir string) {
	_ = exec.Command("git", "-c", "core.hooksPath=/dev/null", "-C", dir, "status").Run()
}
`,
	}
	unhardenedGit := model.Asset{
		ID:       "agentcode:git/patch.go",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/tmp/synth-v15-git/git/patch.go",
		Metadata: map[string]any{"repo_root": "/tmp/synth-v15-git"},
		Content: `package gitwork
import "os/exec"
func applyPatch(dir string) {
	_ = exec.Command("git", "-C", dir, "apply", "patch.diff").Run()
}
`,
	}
	if got := AnalyzeAssets([]model.Asset{hardenedGit, unhardenedGit}); len(got) != 1 || got[0].RuleID != "TRICUT-ASYM-010" {
		t.Fatalf("expected TRICUT-ASYM-010 on unhardened sibling git invocation, got %+v", got)
	}
	// Repo without any hardened git guard oracle must NOT trigger (guard-asymmetry 0% FPR)
	if got := AnalyzeAssets([]model.Asset{unhardenedGit}); len(got) != 0 {
		t.Fatalf("expected 0 findings without sibling git hardening oracle, got %+v", got)
	}

	// 6. TRICUT-ASYM-011: Unbounded subprocess CLI argument unpacking
	vulnUnpack := model.Asset{
		ID:      "agentcode:runner/report.go",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/tmp/synth-v15-argv/runner/report.go",
		Content: `package runner
import "os/exec"
func runAudit(techniques []string) {
	argv := []string{"run_eval.py", "--techniques"}
	argv = append(argv, "--techniques")
	argv = append(argv, techniques...)
	_ = exec.Command("python3", argv...).Run()
}
`,
	}
	if got := AnalyzeAssets([]model.Asset{vulnUnpack}); len(got) != 1 || got[0].RuleID != "TRICUT-ASYM-011" {
		t.Fatalf("expected TRICUT-ASYM-011 on unbounded argv slice unpacking, got %+v", got)
	}
	safeUnpack := model.Asset{
		ID:      "agentcode:runner/report_safe.go",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/tmp/synth-v15-argv/runner/report_safe.go",
		Content: `package runner
import ("os/exec"; "strings")
func runAudit(techniques []string) {
	for _, t := range techniques {
		if strings.HasPrefix(t, "-") { return }
	}
	argv := []string{"run_eval.py"}
	argv = append(argv, "--techniques")
	argv = append(argv, techniques...)
	_ = exec.Command("python3", argv...).Run()
}
`,
	}
	if got := AnalyzeAssets([]model.Asset{safeUnpack}); len(got) != 0 {
		t.Fatalf("expected 0 findings when - prefix is rejected, got %+v", got)
	}

	// 7. Real-world false-positive regression checks:
	// 7a. `state.requests.get(request_id)` dict lookup must NOT trigger TRICUT-ASYM-001
	pyGuard := model.Asset{
		ID:       "agentcode:net/guard.py",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/tmp/synth-fp/net/guard.py",
		Metadata: map[string]any{"repo_root": "/tmp/synth-fp"},
		Content:  `def is_private_ip(host: str) -> bool: return host == "169.254.169.254"`,
	}
	dictLookup := model.Asset{
		ID:       "agentcode:net/state.py",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/tmp/synth-fp/net/state.py",
		Metadata: map[string]any{"repo_root": "/tmp/synth-fp"},
		Content: `def lookup(state, req_id: str):
    return state.requests.get(req_id)
`,
	}
	if got := AnalyzeAssets([]model.Asset{pyGuard, dictLookup}); len(got) != 0 {
		t.Fatalf("expected 0 findings on state.requests.get() dict lookup, got %+v", got)
	}

	// 7b. Installer helper querying 169.254.169.254 for public IP auto-detect must NOT become SSRF guard oracle
	ipDetect := model.Asset{
		ID:       "agentcode:setup/ip.py",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/tmp/synth-fp-ip/setup/ip.py",
		Metadata: map[string]any{"repo_root": "/tmp/synth-fp-ip"},
		Content: `def get_public_ip():
    return requests.get("http://169.254.169.254/latest/meta-data/public-ipv4").text
`,
	}
	cliDownload := model.Asset{
		ID:       "agentcode:setup/dl.py",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/tmp/synth-fp-ip/setup/dl.py",
		Metadata: map[string]any{"repo_root": "/tmp/synth-fp-ip"},
		Content: `def download_pkg(pkg_url: str):
    return requests.get(pkg_url)
`,
	}
	if got := AnalyzeAssets([]model.Asset{ipDetect, cliDownload}); len(got) != 0 {
		t.Fatalf("expected 0 findings when 169.254.169.254 is only an IP-detect helper, got %+v", got)
	}

	// 7c. Pure multimodal data block constructor `create_image_block` must NOT trigger TRICUT-ASYM-005
	imgBlock := model.Asset{
		ID:       "agentcode:msg/blocks.py",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/tmp/synth-fp/msg/blocks.py",
		Metadata: map[string]any{"repo_root": "/tmp/synth-fp"},
		Content: `def create_image_block(url: str):
    if urlsplit(url).scheme not in ("http", "https"):
        raise ValueError("bad scheme")
    return ImageBlock(connection_url=url)
`,
	}
	if got := AnalyzeAssets([]model.Asset{pyGuard, imgBlock}); len(got) != 0 {
		t.Fatalf("expected 0 findings on create_image_block data constructor, got %+v", got)
	}
}
