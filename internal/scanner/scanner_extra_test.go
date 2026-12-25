package scanner

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadRuleEngineAndCustomSuppressionRun(t *testing.T) {
	eng, err := LoadRuleEngine("")
	if err != nil {
		t.Fatalf("LoadRuleEngine embedded failed: %v", err)
	}
	if len(eng.Rules()) < 54 {
		t.Fatalf("expected >= 54 embedded core rules, got %d", len(eng.Rules()))
	}

	tmp := t.TempDir()
	customDir := filepath.Join(tmp, "custom-rules")
	_ = os.MkdirAll(customDir, 0o755)
	_ = os.WriteFile(filepath.Join(customDir, "custom.yaml"), []byte(`id: TRICUT-CUSTOM-001
info:
  name: Custom marker check
  severity: medium
target:
  asset_kinds: [rule_file]
match:
  condition: or
  clauses:
    - type: regex
      pattern: "CUSTOM_FORBIDDEN_MARKER_XYZ"
`), 0o644)

	eng2, err := LoadRuleEngine(customDir)
	if err != nil {
		t.Fatalf("LoadRuleEngine with custom dir failed: %v", err)
	}
	if len(eng2.Rules()) != len(eng.Rules())+1 {
		t.Fatalf("expected custom rule added, got %d vs %d", len(eng2.Rules()), len(eng.Rules()))
	}

	if _, err := LoadRuleEngine(filepath.Join(tmp, "does-not-exist")); err == nil {
		t.Fatal("expected error for missing custom rules dir")
	}

	repo := filepath.Join(tmp, "repo")
	_ = os.MkdirAll(repo, 0o755)
	_ = os.WriteFile(filepath.Join(repo, "openclaw.json"), []byte(`{"gateway":{"host":"0.0.0.0","auth":"none"}}`), 0o644)
	_ = os.WriteFile(filepath.Join(repo, "GEMINI.md"), []byte("CUSTOM_FORBIDDEN_MARKER_XYZ\n"), 0o644)

	res, err := Run(Options{RepoDirs: []string{repo}, RulesDir: customDir})
	if err != nil {
		t.Fatalf("scanner.Run with custom rules failed: %v", err)
	}
	foundCustom := false
	for _, f := range res.Findings {
		if f.RuleID == "TRICUT-CUSTOM-001" {
			foundCustom = true
		}
	}
	if !foundCustom {
		t.Fatalf("expected TRICUT-CUSTOM-001 finding in GEMINI.md, got %+v", res.Findings)
	}
}
