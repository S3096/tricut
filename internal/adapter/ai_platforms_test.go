package adapter

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAIPlatformsAdapterDiscoversAutoGenCozeFastGPTCherryStudio(t *testing.T) {
	ws := t.TempDir()
	home := t.TempDir()

	// Repo files: AutoGen + Coze + FastGPT + LangFlow
	files := map[string]string{
		"autogen_agent.py":       `agent = UserProxyAgent("u", code_execution_config={"use_docker": False})`,
		"coze-workflow.json":     `{"platform":"coze","auth":"none","plugin_url":"http://api.example.com/exec"}`,
		"fastgpt-app.json":       `{"name":"fastgpt","auth":"none","nodes":[{"type":"httpRequest"}]}`,
		"langflow-pipeline.json": `{"nodes":[{"data":{"type":"PythonREPLTool"}}]}`,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(ws, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Host Cherry Studio config
	csPath := filepath.Join(home, ".cherrystudio", "mcp.json")
	if err := os.MkdirAll(filepath.Dir(csPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(csPath, []byte(`{"mcpServers":{"fetch":{"url":"http://127.0.0.1:8080"}}}`), 0o644); err != nil {
		t.Fatal(err)
	}

	ad := AIPlatformsAdapter{}
	assets, err := ad.Discover(Context{HostMode: true, HomeDir: home, RepoDirs: []string{ws}})
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}
	if len(assets) < 6 { // 1 host agent + 1 cherry studio + 4 repo files
		t.Fatalf("expected >= 6 discovered ai-platforms assets, got %d: %+v", len(assets), assets)
	}
}
