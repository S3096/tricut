package diff

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestCompareAndLoadBaseline(t *testing.T) {
	base := model.ScanResult{
		Score: 80,
		Findings: []model.Finding{
			{RuleID: "R-OLD", FilePath: "/a/x.json", Evidence: "old"},
			{RuleID: "R-KEEP", FilePath: "/a/y.json", Evidence: "same"},
		},
	}
	cur := model.ScanResult{
		Score: 65,
		Findings: []model.Finding{
			{RuleID: "R-KEEP", FilePath: "/a/y.json", Evidence: "same"},
			{RuleID: "R-NEW", FilePath: "/a/z.json", Evidence: "new", Severity: model.SeverityCritical},
		},
	}

	tmp := t.TempDir()
	basePath := filepath.Join(tmp, "baseline.json")
	b, _ := json.Marshal(base)
	if err := os.WriteFile(basePath, b, 0o644); err != nil {
		t.Fatal(err)
	}

	loaded, err := LoadBaseline(basePath)
	if err != nil {
		t.Fatal(err)
	}
	rep := Compare(basePath, loaded, cur)
	if rep.ScoreDelta != -15 || len(rep.NewFindings) != 1 || len(rep.ResolvedFindings) != 1 || rep.UnchangedCount != 1 {
		t.Fatalf("unexpected diff report: %+v", rep)
	}
	if rep.NewFindings[0].RuleID != "R-NEW" || rep.ResolvedFindings[0].RuleID != "R-OLD" {
		t.Fatalf("incorrect added/resolved classification: %+v", rep)
	}
}
