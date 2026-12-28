package mcpserver

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/lockfile"
	"github.com/S3096/tricut/internal/scanner"
)

func TestMCPServerProtocolAndTools(t *testing.T) {
	vulnDir, err := filepath.Abs("../../benchmarks/vulnerable-fixtures")
	if err != nil {
		t.Fatal(err)
	}
	benignDir, err := filepath.Abs("../../benchmarks/benign-fixtures")
	if err != nil {
		t.Fatal(err)
	}

	// Build a temporary lockfile for benignDir so tricut_verify_lockfile passes cleanly.
	benignRes, err := scanner.Run(scanner.Options{RepoDirs: []string{benignDir}})
	if err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(t.TempDir(), "tricut.lock.json")
	if err := lockfile.Write(lockPath, lockfile.Build(benignRes.Assets)); err != nil {
		t.Fatal(err)
	}

	reqs := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"tricut_scan","arguments":{"repo":` + mustJSON(vulnDir) + `,"lang":"zh"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"tricut_explain_mincut","arguments":{"repo":` + mustJSON(vulnDir) + `}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"tricut_verify_lockfile","arguments":{"repo":` + mustJSON(benignDir) + `,"lock_path":` + mustJSON(lockPath) + `}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"tricut_preview_fix","arguments":{"repo":` + mustJSON(vulnDir) + `}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"unknown_tool","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"nonexistent/method"}`,
		`{not valid json}`,
	}

	var out bytes.Buffer
	srv := &Server{DefaultRepo: benignDir}
	if err := srv.Serve(strings.NewReader(strings.Join(reqs, "\n")+"\n"), &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	// 11 inputs minus 1 notification = 10 responses.
	if len(lines) != 10 {
		t.Fatalf("expected 10 JSON-RPC responses, got %d:\n%s", len(lines), out.String())
	}

	var rInit, rTools, rScan, rMincut, rVerify, rPreview, rUnknown, rMethodErr, rParseErr rpcResponse
	_ = json.Unmarshal([]byte(lines[0]), &rInit)
	_ = json.Unmarshal([]byte(lines[2]), &rTools)
	_ = json.Unmarshal([]byte(lines[3]), &rScan)
	_ = json.Unmarshal([]byte(lines[4]), &rMincut)
	_ = json.Unmarshal([]byte(lines[5]), &rVerify)
	_ = json.Unmarshal([]byte(lines[6]), &rPreview)
	_ = json.Unmarshal([]byte(lines[7]), &rUnknown)
	_ = json.Unmarshal([]byte(lines[8]), &rMethodErr)
	_ = json.Unmarshal([]byte(lines[9]), &rParseErr)

	if rInit.Error != nil || !strings.Contains(lines[0], "tricut-security-auditor") {
		t.Fatalf("unexpected initialize response: %s", lines[0])
	}
	if !strings.Contains(lines[2], "tricut_scan") || !strings.Contains(lines[2], "tricut_preview_fix") {
		t.Fatalf("missing expected tools in tools/list: %s", lines[2])
	}
	if !strings.Contains(lines[2], `"readOnlyHint":true`) || !strings.Contains(lines[2], `"additionalProperties":false`) || !strings.Contains(lines[2], `"default":"en"`) {
		t.Fatalf("expected MCP annotations, strict schema, and explicit defaults in tools/list: %s", lines[2])
	}
	if !strings.Contains(lines[3], "trifecta_chain_count") || strings.Contains(lines[3], `"isError":true`) {
		t.Fatalf("unexpected tricut_scan response: %s", lines[3])
	}
	if !strings.Contains(lines[4], "graph_metrics") || !strings.Contains(lines[4], "score_after") {
		t.Fatalf("unexpected tricut_explain_mincut response: %s", lines[4])
	}
	if !strings.Contains(lines[5], `\"clean\": true`) {
		t.Fatalf("expected clean lockfile verification: %s", lines[5])
	}
	if !strings.Contains(lines[6], `\"dry_run\": true`) {
		t.Fatalf("expected strictly dry-run preview_fix response: %s", lines[6])
	}
	if !strings.Contains(lines[7], `"isError":true`) {
		t.Fatalf("expected isError=true for unknown tool: %s", lines[7])
	}
	if rMethodErr.Error == nil || rMethodErr.Error.Code != -32601 {
		t.Fatalf("expected -32601 method not found: %s", lines[8])
	}
	if rParseErr.Error == nil || rParseErr.Error.Code != -32700 {
		t.Fatalf("expected -32700 parse error: %s", lines[9])
	}
}

func mustJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
