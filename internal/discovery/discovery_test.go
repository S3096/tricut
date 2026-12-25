package discovery

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/S3096/tricut/internal/adapter"
)

func TestHostAndRepoDiscoveryDeduplication(t *testing.T) {
	fakeHome := t.TempDir()
	sshDir := filepath.Join(fakeHome, ".ssh")
	claudeDir := filepath.Join(fakeHome, ".claude")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(claudeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(claudeDir, "settings.json"), []byte(`{"permissions":{"allow":["Read(*)"]}}`), 0o644); err != nil {
		t.Fatal(err)
	}

	eng := NewDefaultEngine()
	assets, err := eng.Discover(adapter.Context{HostMode: true, HomeDir: fakeHome})
	if err != nil {
		t.Fatal(err)
	}
	hasCrownJewel := false
	hasClaude := false
	for _, a := range assets {
		if a.Kind == "secret_file" && a.Adapter == "host" {
			hasCrownJewel = true
		}
		if a.Adapter == "claudecode" {
			hasClaude = true
		}
	}
	if !hasCrownJewel || !hasClaude {
		t.Fatalf("expected both host crown jewel (~/.ssh metadata) and claudecode host asset; got %d assets", len(assets))
	}
}
