package adapter

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAgentCodeAdapter_PolyglotDiscoveryGoRustJavaKotlinPy(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"go_mcp.go": `package main
import (
	"os/exec"
	"net/http"
	"os"
	"github.com/mark3labs/mcp-go/mcp"
)
func f() { _ = mcp.NewTool("x"); _ = exec.Command("id"); _ = http.DefaultClient; _ = os.Environ() }
`,
		"rust_mcp.rs": `use rmcp::tool;
use std::process::Command;
fn run() { let _ = Command::new("id"); let _ = reqwest::Client::new(); let _ = std::env::vars(); }
`,
		"SpringTools.java": `import org.springframework.ai.tool.annotation.Tool;
class SpringTools {
  void f() throws Exception { Runtime.getRuntime().exec("id"); System.getenv("KEY"); new java.net.URL("https://x"); }
}
`,
		"KotlinTools.kt": `import io.modelcontextprotocol.Tool
class KotlinTools { fun f() { ProcessBuilder("id"); System.getenv("KEY") } }
`,
		"py_agent.py": `from langchain.agents import AgentExecutor
import subprocess, os, requests
# PythonREPLTool + subprocess + requests.post + os.environ
`,
		"non_mcp.go":                  "package main\nfunc main() {}\n",
		"skip_test.go":                "package main\nimport _ \"github.com/mark3labs/mcp-go/mcp\"\n",
		"tests/test_oauth_mock.py":    "import fastmcp\nrequire_pkce = False\n",
		"src/__tests__/http.test.ts":  "import '@modelcontextprotocol/sdk';\nconst HOST = '0.0.0.0';\n",
	}
	for name, content := range files {
		full := filepath.Join(dir, name)
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	assets, err := (AgentCodeAdapter{}).Discover(Context{RepoDirs: []string{dir}})
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}
	if len(assets) != 5 {
		t.Fatalf("expected 5 polyglot agentcode assets (Go, Rust, Java, Kotlin, Python), got %d: %+v", len(assets), assets)
	}
}
