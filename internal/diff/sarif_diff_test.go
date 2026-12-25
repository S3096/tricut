package diff

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadSARIFAndCompare(t *testing.T) {
	dir := t.TempDir()
	baseFile := filepath.Join(dir, "base.sarif")
	headFile := filepath.Join(dir, "head.sarif")

	baseJSON := `{"version":"2.1.0","runs":[{"results":[{"ruleId":"TRICUT-MCP-001","level":"error","message":{"text":"unpinned npx"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"mcp.json"},"region":{"startLine":4}}}]}]}]}`
	headJSON := `{"version":"2.1.0","runs":[{"results":[{"ruleId":"TRICUT-MCP-001","level":"error","message":{"text":"unpinned npx"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"mcp.json"},"region":{"startLine":4}}}]},{"ruleId":"TRICUT-TRANS-001","level":"error","message":{"text":"wildcard CORS"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"srv.py"},"region":{"startLine":12}}}]}]}]}`
	_ = os.WriteFile(baseFile, []byte(baseJSON), 0o644)
	_ = os.WriteFile(headFile, []byte(headJSON), 0o644)

	baseRes, err := LoadSARIF(baseFile)
	if err != nil {
		t.Fatalf("LoadSARIF base failed: %v", err)
	}
	headRes, err := LoadSARIF(headFile)
	if err != nil {
		t.Fatalf("LoadSARIF head failed: %v", err)
	}
	rep := Compare(baseFile, baseRes, headRes)
	if len(rep.NewFindings) != 1 || rep.NewFindings[0].RuleID != "TRICUT-TRANS-001" || rep.UnchangedCount != 1 {
		t.Fatalf("unexpected SARIF diff report: %+v", rep)
	}

	// Cover all SARIF severity levels & error paths.
	mixed, err := ParseSARIF([]byte(`{"version":"2.1.0","runs":[{"results":[
		{"ruleId":"R-ERR","level":"error","message":{"text":"e"}},
		{"ruleId":"R-WARN","level":"warning","message":{"text":"w"}},
		{"ruleId":"R-NOTE","level":"note","message":{"text":"n"}},
		{"ruleId":"R-INFO","level":"none","message":{"text":"i"}}
	]}]}`))
	if err != nil || len(mixed.Findings) != 4 {
		t.Fatalf("expected 4 parsed SARIF findings, err=%v len=%d", err, len(mixed.Findings))
	}
	if _, err := ParseSARIF([]byte(`{invalid`)); err == nil {
		t.Fatalf("expected parse error on invalid JSON")
	}
	if _, err := ParseSARIF([]byte(`{"runs":[]}`)); err == nil {
		t.Fatalf("expected error on zero SARIF runs")
	}
	if _, err := LoadSARIF(filepath.Join(dir, "missing.sarif")); err == nil {
		t.Fatalf("expected error on missing SARIF file")
	}
}
