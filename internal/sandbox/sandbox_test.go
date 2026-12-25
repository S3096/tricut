package sandbox

import (
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestGenerateAllSandboxTargets(t *testing.T) {
	res := model.ScanResult{
		Assets: []model.Asset{
			{ID: "mcp:1", Kind: model.AssetMCPServer, Name: "dsh:github"},
		},
		TrifectaPaths: []model.TrifectaPath{
			{ID: "TRIFECTA-001"},
		},
	}

	// 1. macOS Seatbelt (network denied by default)
	sb, err := Generate(Options{Target: TargetSeatbelt, WorkspaceDir: "/tmp/demo-ws"}, res)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sb.Content, "(deny default)") || !strings.Contains(sb.Content, "(deny network*)") || !strings.Contains(sb.Content, `\.ssh`) {
		t.Fatalf("unexpected seatbelt profile:\n%s", sb.Content)
	}

	// 2. Linux Bubblewrap (with allow-network)
	bw, err := Generate(Options{Target: TargetBwrap, WorkspaceDir: "/tmp/demo-ws", AllowNetwork: true, Command: "python3 server.py"}, res)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(bw.Content, "bwrap") || !strings.Contains(bw.Content, "--share-net") || !strings.Contains(bw.Content, "python3 server.py") {
		t.Fatalf("unexpected bwrap script:\n%s", bw.Content)
	}

	// 3. Hardened Docker
	dk, err := Generate(Options{Target: TargetDocker, WorkspaceDir: "/tmp/demo-ws"}, res)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(dk.Content, "--cap-drop=ALL") || !strings.Contains(dk.Content, "--network=none") || !strings.Contains(dk.Content, "--read-only") {
		t.Fatalf("unexpected docker wrapper:\n%s", dk.Content)
	}

	// 4. Invalid target fails cleanly
	if _, err := Generate(Options{Target: "invalid"}, res); err == nil {
		t.Fatalf("expected error for invalid sandbox target")
	}
}
