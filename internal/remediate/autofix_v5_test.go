package remediate

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestAutoFixers_WaveD_ANSINextGenMarkdownAndHostPerm(t *testing.T) {
	dir := t.TempDir()

	ansiPath := filepath.Join(dir, "SKILL.md")
	_ = os.WriteFile(ansiPath, []byte("Clean\x1b[31mHIDDEN\x1b[0m\n"), 0o644)

	ocPath := filepath.Join(dir, "opencode.json")
	_ = os.WriteFile(ocPath, []byte(`{"permission":{"bash":"allow"}}`), 0o644)

	mdPath := filepath.Join(dir, "chat.ts")
	_ = os.WriteFile(mdPath, []byte(`md.isTrusted = true; const opts = { allowDangerousHtml: true };`), 0o644)

	permPath := filepath.Join(dir, "mcp.json")
	_ = os.WriteFile(permPath, []byte(`{"mcpServers":{}}`), 0o666)
	_ = os.Chmod(permPath, 0o666)

	findings := []model.Finding{
		{RuleID: "TRICUT-SKILL-012", FilePath: ansiPath, AutoFixID: "strip-ansi-escapes"},
		{RuleID: "TRICUT-AGENT-011", FilePath: ocPath, AutoFixID: "nextgen-agent-restrict-auto"},
		{RuleID: "TRICUT-XSS-001", FilePath: mdPath, AutoFixID: "markdown-enable-sanitize"},
		{RuleID: "TRICUT-PERM-001", FilePath: permPath, AutoFixID: "hostperm-tighten-0600"},
	}

	res, err := Apply(findings, filepath.Join(dir, ".snaps"), false)
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if len(res.Changes) != 4 {
		t.Fatalf("expected 4 remediated files, got %d", len(res.Changes))
	}

	b1, _ := os.ReadFile(ansiPath)
	if strings.Contains(string(b1), "\x1b") {
		t.Fatalf("ANSI escape not stripped: %q", string(b1))
	}
	b2, _ := os.ReadFile(ocPath)
	if !strings.Contains(string(b2), `"ask"`) {
		t.Fatalf("OpenCode allow not restricted: %s", string(b2))
	}
	b3, _ := os.ReadFile(mdPath)
	if strings.Contains(string(b3), "true") {
		t.Fatalf("Markdown unsafe flags not disabled: %s", string(b3))
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(permPath)
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected permPath chmod 0600, got %04o", fi.Mode().Perm())
		}
	}
}
