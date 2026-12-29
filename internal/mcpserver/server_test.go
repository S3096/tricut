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
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"tricut_explain_rule","arguments":{"rule_id":"TRICUT-BRIDGE-001"}}}`,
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
	// 12 inputs minus 1 notification = 11 responses.
	if len(lines) != 11 {
		t.Fatalf("expected 11 JSON-RPC responses, got %d:\n%s", len(lines), out.String())
	}

	var rInit, rTools, rScan, rExplainRule, rMincut, rVerify, rPreview, rUnknown, rMethodErr, rParseErr rpcResponse
	_ = json.Unmarshal([]byte(lines[0]), &rInit)
	_ = json.Unmarshal([]byte(lines[2]), &rTools)
	_ = json.Unmarshal([]byte(lines[3]), &rScan)
	_ = json.Unmarshal([]byte(lines[4]), &rExplainRule)
	_ = json.Unmarshal([]byte(lines[5]), &rMincut)
	_ = json.Unmarshal([]byte(lines[6]), &rVerify)
	_ = json.Unmarshal([]byte(lines[7]), &rPreview)
	_ = json.Unmarshal([]byte(lines[8]), &rUnknown)
	_ = json.Unmarshal([]byte(lines[9]), &rMethodErr)
	_ = json.Unmarshal([]byte(lines[10]), &rParseErr)

	if rInit.Error != nil || !strings.Contains(lines[0], "tricut-security-auditor") || !strings.Contains(lines[0], `"instructions"`) || !strings.Contains(lines[0], `"2025-06-18"`) {
		t.Fatalf("unexpected initialize response: %s", lines[0])
	}
	if !strings.Contains(lines[2], "tricut_scan") || !strings.Contains(lines[2], "tricut_explain_rule") || !strings.Contains(lines[2], "tricut_preview_fix") {
		t.Fatalf("missing expected tools in tools/list: %s", lines[2])
	}
	if !strings.Contains(lines[2], `"readOnlyHint":true`) || !strings.Contains(lines[2], `"additionalProperties":false`) || !strings.Contains(lines[2], `"default":"en"`) || !strings.Contains(lines[2], `"outputSchema"`) || !strings.Contains(lines[2], `"examples"`) || !strings.Contains(lines[2], `"required":[]`) {
		t.Fatalf("expected MCP annotations, strict inputSchema, outputSchema, examples, and explicit defaults in tools/list: %s", lines[2])
	}
	if !strings.Contains(lines[3], "trifecta_chain_count") || !strings.Contains(lines[3], `"structuredContent"`) || strings.Contains(lines[3], `"isError":true`) {
		t.Fatalf("unexpected tricut_scan response: %s", lines[3])
	}
	if rExplainRule.Error != nil || !strings.Contains(lines[4], "TRICUT-BRIDGE-001") || !strings.Contains(lines[4], `"structuredContent"`) || strings.Contains(lines[4], `"isError":true`) {
		t.Fatalf("unexpected tricut_explain_rule response: %s", lines[4])
	}
	if !strings.Contains(lines[5], "graph_metrics") || !strings.Contains(lines[5], "score_after") || !strings.Contains(lines[5], `"structuredContent"`) {
		t.Fatalf("unexpected tricut_explain_mincut response: %s", lines[5])
	}
	if !strings.Contains(lines[6], `\"clean\": true`) || !strings.Contains(lines[6], `"drifts":[]`) {
		t.Fatalf("expected clean lockfile verification with non-null drifts array: %s", lines[6])
	}
	if !strings.Contains(lines[7], `\"dry_run\": true`) || !strings.Contains(lines[7], `"structuredContent"`) {
		t.Fatalf("expected strictly dry-run preview_fix response: %s", lines[7])
	}
	if !strings.Contains(lines[8], `"isError":true`) || strings.Contains(lines[8], `"structuredContent"`) {
		t.Fatalf("expected isError=true without structuredContent for unknown tool: %s", lines[8])
	}
	if rMethodErr.Error == nil || rMethodErr.Error.Code != -32601 {
		t.Fatalf("expected -32601 method not found: %s", lines[9])
	}
	if rParseErr.Error == nil || rParseErr.Error.Code != -32700 {
		t.Fatalf("expected -32700 parse error: %s", lines[10])
	}
}

func TestMCPServerValidationAndVersionNegotiation(t *testing.T) {
	missingRepo := filepath.Join(t.TempDir(), "does-not-exist")
	fileAsRepo := filepath.Join(t.TempDir(), "not-a-dir.txt")
	if err := lockfile.Write(fileAsRepo, lockfile.Lockfile{Version: lockfile.SchemaVersion}); err != nil {
		t.Fatal(err)
	}
	cleanDir := t.TempDir()

	reqs := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"tricut_scan","arguments":{"repo":` + mustJSON(missingRepo) + `}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"tricut_explain_mincut","arguments":{"repo":` + mustJSON(fileAsRepo) + `}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"tricut_preview_fix","arguments":{"repo":` + mustJSON(cleanDir) + `}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"tricut_explain_rule","arguments":{"rule_id":"TRICUT-MCP-001","lang":"zh"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"tricut_explain_rule","arguments":{"rule_id":"TRICUT-DOES-NOT-EXIST"}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"tricut_explain_rule","arguments":{}}}`,
	}

	var out bytes.Buffer
	srv := &Server{}
	if err := srv.Serve(strings.NewReader(strings.Join(reqs, "\n")+"\n"), &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 7 {
		t.Fatalf("expected 7 responses, got %d:\n%s", len(lines), out.String())
	}
	if !strings.Contains(lines[0], `"protocolVersion":"2025-03-26"`) {
		t.Fatalf("expected protocolVersion negotiation to echo 2025-03-26: %s", lines[0])
	}
	if !strings.Contains(lines[1], `"isError":true`) || strings.Contains(lines[1], `"structuredContent"`) {
		t.Fatalf("expected isError=true for missing repo: %s", lines[1])
	}
	if !strings.Contains(lines[2], `"isError":true`) || !strings.Contains(lines[2], "not a directory") {
		t.Fatalf("expected isError=true for file-as-repo: %s", lines[2])
	}
	if strings.Contains(lines[3], `"isError":true`) || !strings.Contains(lines[3], `"changes":[]`) {
		t.Fatalf("expected non-null empty changes array for clean repo preview_fix: %s", lines[3])
	}
	if strings.Contains(lines[4], `"isError":true`) || !strings.Contains(lines[4], `"structuredContent"`) || !strings.Contains(lines[4], "TRICUT-MCP-001") {
		t.Fatalf("expected YAML rule explanation structuredContent: %s", lines[4])
	}
	if !strings.Contains(lines[5], `"isError":true`) || strings.Contains(lines[5], `"structuredContent"`) {
		t.Fatalf("expected isError=true without structuredContent for unknown rule_id: %s", lines[5])
	}
	if !strings.Contains(lines[6], `"isError":true`) || strings.Contains(lines[6], `"structuredContent"`) {
		t.Fatalf("expected isError=true without structuredContent for empty rule_id: %s", lines[6])
	}
}

func mustJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
