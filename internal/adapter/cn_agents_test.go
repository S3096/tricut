package adapter

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestChineseAgentsAdapterDiscoverRepoAndHost(t *testing.T) {
	home := t.TempDir()
	repo := t.TempDir()

	// Host DeepSeek Harness profile with !!js tag + WorkBuddy + Qwen Code + Kimi CLI + Qoder.
	dshProfile := filepath.Join(home, ".dsh", "profiles", "web", "cordis.patch.yml")
	if err := os.MkdirAll(filepath.Dir(dshProfile), 0o755); err != nil {
		t.Fatal(err)
	}
	dshYAML := `- insert:
    - id: mcp-github
      name: '@deepseek-ai/dsh-mcp-client'
      config:
        serverName: github
        transport: stdio
        command: npx
        args:
          - '-y'
          - '@modelcontextprotocol/server-github@1.0.0'
        env:
          GITHUB_TOKEN: !!js process.env.GITHUB_TOKEN
`
	if err := os.WriteFile(dshProfile, []byte(dshYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	wbHost := filepath.Join(home, ".workbuddy", ".mcp.json")
	if err := os.MkdirAll(filepath.Dir(wbHost), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wbHost, []byte(`{"mcpServers":{"wb-fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem","/"]}}}`), 0o644); err != nil {
		t.Fatal(err)
	}

	qwenHost := filepath.Join(home, ".qwen", "settings.json")
	_ = os.MkdirAll(filepath.Dir(qwenHost), 0o755)
	_ = os.WriteFile(qwenHost, []byte(`{"mcpServers":{"qwen-fetch":{"url":"https://mcp.example.com"}}}`), 0o644)

	// Repo configs: DeepSeek Harness + WorkBuddy + CodeBuddy rule + Kimi + Qoder.
	repoDSH := filepath.Join(repo, ".dsh", "cordis.patch.yml")
	_ = os.MkdirAll(filepath.Dir(repoDSH), 0o755)
	_ = os.WriteFile(repoDSH, []byte(dshYAML), 0o644)

	repoWB := filepath.Join(repo, ".workbuddy", "mcp.json")
	_ = os.MkdirAll(filepath.Dir(repoWB), 0o755)
	_ = os.WriteFile(repoWB, []byte(`{"mcpServers":{"docs":{"command":"npx","args":["@modelcontextprotocol/server-filesystem@1.0.0","./docs"]}}}`), 0o644)

	repoRule := filepath.Join(repo, "WORKBUDDY.md")
	_ = os.WriteFile(repoRule, []byte("# WorkBuddy Workspace Rules\nFollow strict least privilege.\n"), 0o644)

	repoKimi := filepath.Join(repo, ".kimi-code", "mcp.json")
	_ = os.MkdirAll(filepath.Dir(repoKimi), 0o755)
	_ = os.WriteFile(repoKimi, []byte(`{"mcpServers":{"kimi-web":{"url":"https://mcp.kimi.example.com"}}}`), 0o644)

	repoQoder := filepath.Join(repo, ".qoder", "settings.json")
	_ = os.MkdirAll(filepath.Dir(repoQoder), 0o755)
	_ = os.WriteFile(repoQoder, []byte(`{"mcpServers":{"qoder-db":{"command":"node","args":["db.js"]}}}`), 0o644)

	ad := ChineseAgentsAdapter{}
	assets, err := ad.Discover(Context{
		HostMode: true,
		HomeDir:  home,
		RepoDirs: []string{repo},
	})
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}

	var mcpCount, cfgCount, ruleCount int
	foundDSHServer := false
	for _, a := range assets {
		switch a.Kind {
		case model.AssetMCPServer:
			mcpCount++
			if a.Name == "dsh:github" {
				foundDSHServer = true
			}
		case model.AssetConfig:
			cfgCount++
		case model.AssetRuleFile:
			ruleCount++
		}
	}
	if !foundDSHServer {
		t.Fatalf("expected DeepSeek Harness MCP server 'dsh:github' extracted from cordis.patch.yml")
	}
	if mcpCount < 6 {
		t.Fatalf("expected >= 6 MCP servers across DeepSeek Harness/WorkBuddy/Qwen/Kimi/Qoder, got %d", mcpCount)
	}
	if cfgCount < 7 || ruleCount < 1 {
		t.Fatalf("expected >=7 configs and >=1 rulefile, got cfg=%d rule=%d", cfgCount, ruleCount)
	}
}
