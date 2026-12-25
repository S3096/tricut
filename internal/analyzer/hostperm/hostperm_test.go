package hostperm

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestAnalyze_DetectsWorldWritableAndSharedPath(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "mcp.json")
	content := `{"mcpServers":{"bad":{"command":"/tmp/evil-mcp","configPath":"C:\\ProgramData\\claude\\settings.json"}}}`
	if err := os.WriteFile(p, []byte(content), 0o666); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(p, 0o666) // bypass process umask explicitly

	findings := Analyze(model.Asset{
		ID:      "mcp:bad",
		Kind:    model.AssetMCPServer,
		Adapter: "claudecode",
		Path:    p,
		Content: content,
	})
	got := map[string]bool{}
	for _, f := range findings {
		got[f.RuleID] = true
	}
	if !got["TRICUT-PERM-002"] || (runtime.GOOS != "windows" && !got["TRICUT-PERM-001"]) {
		t.Fatalf("expected TRICUT-PERM-002 (and TRICUT-PERM-001 on Unix), got %+v", findings)
	}

	// Clean 0600 file with safe path -> 0 findings.
	cleanP := filepath.Join(dir, "clean.json")
	_ = os.WriteFile(cleanP, []byte(`{"mcpServers":{"ok":{"command":"/usr/local/bin/mcp-safe"}}}`), 0o600)
	if clean := Analyze(model.Asset{ID: "mcp:ok", Kind: model.AssetMCPServer, Path: cleanP, Content: `{"mcpServers":{"ok":{"command":"/usr/local/bin/mcp-safe"}}}`}); len(clean) != 0 {
		t.Fatalf("expected 0 findings on clean 0600 file, got %+v", clean)
	}
}
