package adapter

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNextGenAgentsAdapter_DiscoversAllFiveEcosystems(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"opencode.json":         `{"permission":{"bash":"allow"}}`,
		".goosehints":           "Always follow project coding guidelines.\n",
		".aider.conf.yml":       "auto-commits: false\n",
		".openhands/config.toml": "[core]\nruntime = \"docker\"\n",
		".roomodes":             `{"customModes":[{"slug":"coder"}]}`,
	}
	for rel, content := range files {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	assets, err := (NextGenAgentsAdapter{}).Discover(Context{RepoDirs: []string{dir}})
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}
	if len(assets) != 5 {
		t.Fatalf("expected 5 nextgen-agents assets (OpenCode/Goose/Aider/OpenHands/Roo), got %d: %+v", len(assets), assets)
	}
}
