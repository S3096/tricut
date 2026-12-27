package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestPolicyLoadAndFilter(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, ".tricut.yaml")
	if err := os.WriteFile(cfgPath, []byte(`
lang: zh
min_severity: high
ignore_rules:
  - TRICUT-MCP-001
ignore_paths:
  - benchmarks/vulnerable-fixtures/**
  - "*.sample"
`), 0o644); err != nil {
		t.Fatal(err)
	}

	pol, loadedPath, err := Load("", []string{tmp})
	if err != nil || loadedPath != cfgPath {
		t.Fatalf("Load failed: path=%q err=%v", loadedPath, err)
	}
	if !pol.ShouldIgnorePath(filepath.Join(tmp, "benchmarks/vulnerable-fixtures/openclaw.json")) {
		t.Fatalf("expected vulnerable-fixtures path to be ignored")
	}
	if !pol.ShouldIgnorePath("/repo/foo.sample") || pol.ShouldIgnorePath("/repo/openclaw.json") {
		t.Fatalf("unexpected glob ignore behavior")
	}

	filtered := pol.FilterFindings([]model.Finding{
		{RuleID: "TRICUT-MCP-001", Severity: model.SeverityCritical, FilePath: "/repo/a.json"},
		{RuleID: "TRICUT-MCP-002", Severity: model.SeverityMedium, FilePath: "/repo/a.json"},
		{RuleID: "TRICUT-MCP-003", Severity: model.SeverityHigh, FilePath: "/repo/benchmarks/vulnerable-fixtures/a.json"},
		{RuleID: "TRICUT-MCP-004", Severity: model.SeverityCritical, FilePath: "/repo/a.json"},
	})
	if len(filtered) != 1 || filtered[0].RuleID != "TRICUT-MCP-004" {
		t.Fatalf("expected only TRICUT-MCP-004 to survive policy filter, got %+v", filtered)
	}
}

func TestShouldIgnorePath_DoubleStarPrefix(t *testing.T) {
	pol := Policy{
		IgnorePaths: []string{
			"**/node_modules/**",
			"**/testdata/**",
		},
	}
	if !pol.ShouldIgnorePath("/repo/pkg/testdata/sample.json") {
		t.Fatalf("expected **/testdata/** to ignore nested testdata file")
	}
	if !pol.ShouldIgnorePath("/repo/web/node_modules/foo/package.json") {
		t.Fatalf("expected **/node_modules/** to ignore nested node_modules file")
	}
	if pol.ShouldIgnorePath("/repo/src/main.go") {
		t.Fatalf("did not expect src/main.go to be ignored")
	}
}
