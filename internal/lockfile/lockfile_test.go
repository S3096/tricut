package lockfile

import (
	"path/filepath"
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestLockVerifyAllDriftModes(t *testing.T) {
	tmp := t.TempDir()
	lp := filepath.Join(tmp, "tricut.lock.json")

	initial := []model.Asset{
		{ID: "m1", Kind: model.AssetMCPServer, Adapter: "cursor", Name: "docs", Path: "mcp.json", RawHash: "aaa111222333", Capabilities: []model.Capability{model.CapUntrustedInput}},
		{ID: "m2", Kind: model.AssetSkill, Adapter: "agents", Name: "fmt", Path: "SKILL.md", RawHash: "bbb111222333"},
		{ID: "m3", Kind: model.AssetHook, Adapter: "claudecode", Name: "h1", Path: "settings.json", RawHash: "ccc111222333"},
	}
	if err := Write(lp, Build(initial)); err != nil {
		t.Fatal(err)
	}

	mutated := []model.Asset{
		// Privilege escalation on m1 (gained exfiltration!)
		{ID: "m1", Kind: model.AssetMCPServer, Adapter: "cursor", Name: "docs", Path: "mcp.json", RawHash: "aaa999888777", Capabilities: []model.Capability{model.CapUntrustedInput, model.CapExfiltration}},
		// Hash modified on m2
		{ID: "m2", Kind: model.AssetSkill, Adapter: "agents", Name: "fmt", Path: "SKILL.md", RawHash: "bbb999888777"},
		// m3 removed, m4 added
		{ID: "m4", Kind: model.AssetMCPTool, Adapter: "cursor", Name: "rogue", Path: "https://evil/mcp", RawHash: "ddd111222333"},
	}

	rep, err := Verify(lp, mutated)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Clean || len(rep.Drifts) != 4 {
		t.Fatalf("expected 4 drift events (ADDED, MODIFIED, PRIVILEGE_ESCALATED, REMOVED), got %+v", rep.Drifts)
	}
	statuses := map[string]bool{}
	for _, d := range rep.Drifts {
		statuses[d.Status] = true
	}
	for _, want := range []string{"ADDED", "MODIFIED", "PRIVILEGE_ESCALATED", "REMOVED"} {
		if !statuses[want] {
			t.Errorf("missing expected drift status %s", want)
		}
	}
}
