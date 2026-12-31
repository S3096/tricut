package scanner

import (
	"os"
	"path/filepath"
	"testing"
)

// TestPureSyntaxDenoiserAndExactLineNumbers verifies:
//  1. Hash comments in docker-compose*.yaml / Dockerfile and C-style comments in Go/TS are masked by default.
//  2. yamlpath_* rules report the exact active YAML key line, never an earlier `# key:` comment line.
//  3. TRICUT-CICD-001 excludes `concurrency.group:` and safe `env:` pass-through while catching live `run:`/`prompt:` interpolation at exact line.
//  4. Non-production `examples/` container manifests do not trigger production findings.
func TestPureSyntaxDenoiserAndExactLineNumbers(t *testing.T) {
	cleanDir := t.TempDir()
	cleanFiles := map[string]string{
		// 1a. Commented-out docker-compose privileged & docker.sock -> 0 findings
		"docker-compose.yml": `# Example compose for ollama agent
services:
  agent:
    image: ollama/ollama:latest
    # privileged: true
    # network_mode: host
    # volumes:
    #   - /var/run/docker.sock:/var/run/docker.sock
    read_only: true
`,
		// 1b. Commented-out Go & TS dangerous patterns -> 0 findings
		"agent/runner.go": `package agent
// Avoid: new Function(prompt) or eval(query)
/*
   exec.Command("sh", "-c", userInput)
*/
func SafeRun() string { return "ok" }
`,
		"agent/helper.ts": `// Do NOT use new Function(prompt) or eval(tool_input)
/*
 * PythonREPLTool()
 */
export const safe = () => "ok";
`,
		// 2. AI workflow using concurrency.group + safe env: pass-through -> 0 TRICUT-CICD-001 findings
		".github/workflows/ai-safe-ci.yml": `name: Safe AI Triage
on:
  pull_request:
    types: [opened, synchronize]
concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.head.ref }}
  cancel-in-progress: true
jobs:
  triage:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - name: Safe env pass-through
        uses: anthropic/claude-code-action@a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2
        env:
          PR_TITLE: ${{ github.event.pull_request.title }}
          PR_BODY: ${{ github.event.pull_request.body }}
        with:
          prompt: "Summarize PR using env vars only"
`,
		// 3. Example container manifest under examples/ -> skipped
		"examples/demo/docker-compose.yml": `services:
  demo-agent:
    image: ollama/ollama:latest
    privileged: true
`,
	}

	var vClean []VirtualFile
	for rel, content := range cleanFiles {
		full := filepath.Join(cleanDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		vClean = append(vClean, VirtualFile{Path: rel, Content: content})
	}

	res, err := Run(Options{RepoDirs: []string{cleanDir}})
	if err != nil {
		t.Fatalf("clean Run failed: %v", err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("CLI expected 0 findings on comment/concurrency/env/examples clean repo, got %d: %+v", len(res.Findings), res.Findings)
	}
	memRes, err := RunInMemory(vClean)
	if err != nil {
		t.Fatalf("clean RunInMemory failed: %v", err)
	}
	if len(memRes.Findings) != 0 {
		t.Fatalf("WASM expected 0 findings on comment/concurrency/env/examples clean repo, got %d: %+v", len(memRes.Findings), memRes.Findings)
	}

	// 4. Positive exact-line verification:
	//    - docker-compose.yml has `# network_mode: host` on line 3, active `network_mode: host` on line 7 -> MUST report line 7!
	//    - ai-vuln.yml has safe `concurrency.group` on line 5 + safe `env:` on line 13, and live unsafe `run:` on line 15 -> MUST report line 15!
	vulnDir := t.TempDir()
	vulnFiles := map[string]string{
		"docker-compose.yml": "services:\n" + // L1
			"  agent:\n" + // L2
			"    # network_mode: host\n" + // L3 (comment!)
			"    # privileged: true\n" + // L4 (comment!)
			"    image: ollama/ollama:latest\n" + // L5
			"    read_only: true\n" + // L6
			"    network_mode: host\n", // L7 (real!)
		".github/workflows/ai-vuln.yml": "name: Vuln AI\n" + // L1
			"on: [pull_request]\n" + // L2
			"concurrency:\n" + // L3
			"  group: ci-${{ github.event.pull_request.head.ref }}\n" + // L4 (safe!)
			"jobs:\n" + // L5
			"  review:\n" + // L6
			"    runs-on: ubuntu-latest\n" + // L7
			"    steps:\n" + // L8
			"      - name: Safe env\n" + // L9
			"        env:\n" + // L10
			"          SAFE_TITLE: ${{ github.event.pull_request.title }}\n" + // L11 (safe!)
			"        run: echo ok\n" + // L12
			"      - name: Unsafe prompt\n" + // L13
			"        run: claude -p \"${{ github.event.pull_request.body }}\"\n", // L14 (real!)
	}
	for rel, content := range vulnFiles {
		full := filepath.Join(vulnDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	vulnRes, err := Run(Options{RepoDirs: []string{vulnDir}})
	if err != nil {
		t.Fatalf("vuln Run failed: %v", err)
	}
	var gotHostNetLine, gotCICDLine int
	for _, f := range vulnRes.Findings {
		switch f.RuleID {
		case "TRICUT-DOCKER-004-host-network-mode":
			gotHostNetLine = f.Line
		case "TRICUT-CICD-001-gha-ai-prompt-injection":
			gotCICDLine = f.Line
		case "TRICUT-DOCKER-001-socket-or-privileged":
			t.Fatalf("commented `# privileged: true` on L4 must NOT trigger TRICUT-DOCKER-001: %+v", f)
		}
	}
	if gotHostNetLine != 7 {
		t.Fatalf("expected TRICUT-DOCKER-004 at exact active line 7 (not comment line 3), got line %d (findings=%+v)", gotHostNetLine, vulnRes.Findings)
	}
	if gotCICDLine != 14 {
		t.Fatalf("expected TRICUT-CICD-001 at exact unsafe line 14 (skipping concurrency L4 & env L11), got line %d (findings=%+v)", gotCICDLine, vulnRes.Findings)
	}
}
