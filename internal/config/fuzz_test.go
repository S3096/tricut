package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func FuzzPolicyLoadFilterAndGates(f *testing.F) {
	f.Add("min_score: 80\nignore_rules:\n  - TRICUT-MCP-001\n", "TRICUT-MCP-001", "a/b.json", "2026-01-01")
	f.Add("suppressions:\n  - rule_id: TRICUT-SKILL-001\n    path: skills/a.md\n    expires_at: 2099-12-31\n", "TRICUT-SKILL-001", "skills/a.md", "2099-12-31")
	f.Add(":::invalid_yaml:::[", "", "", "")

	f.Fuzz(func(t *testing.T, yamlBody, ruleID, filePath, exp string) {
		tmp := t.TempDir()
		cfgPath := filepath.Join(tmp, ".tricut.yaml")
		_ = os.WriteFile(cfgPath, []byte(yamlBody), 0o644)
		pol, _, err := Load(cfgPath, []string{tmp})
		if err != nil {
			return
		}
		res := model.ScanResult{
			Score: 70,
			Assets: []model.Asset{
				{ID: "a1", Adapter: "mcp", Path: filePath, Content: yamlBody},
			},
			Findings: []model.Finding{
				{ID: "f1", RuleID: ruleID, FilePath: filePath, Severity: model.SeverityHigh},
			},
		}
		_ = pol.FilterAssets(res.Assets)
		_ = pol.FilterFindings(res.Findings)
		_ = pol.EvaluateGates(res, tmp)
		_ = (Suppression{RuleID: ruleID, Path: filePath, ExpiresAt: exp}).IsExpired(res.Timestamp)
	})
}
