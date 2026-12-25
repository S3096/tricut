package diff

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/S3096/tricut/internal/model"
)

// Report compares a current scan against a historical JSON baseline for PR regression gating.
type Report struct {
	BaselinePath     string          `json:"baseline_path"`
	ScoreBefore      int             `json:"score_before"`
	ScoreAfter       int             `json:"score_after"`
	ScoreDelta       int             `json:"score_delta"`
	TrifectaBefore   int             `json:"trifecta_before"`
	TrifectaAfter    int             `json:"trifecta_after"`
	NewFindings      []model.Finding `json:"new_findings"`
	ResolvedFindings []model.Finding `json:"resolved_findings"`
	UnchangedCount   int             `json:"unchanged_count"`
}

// Compare computes new vs resolved findings between baseline and current ScanResult.
func Compare(baselinePath string, baseline, current model.ScanResult) Report {
	baseMap := make(map[string]model.Finding, len(baseline.Findings))
	for _, f := range baseline.Findings {
		baseMap[findingKey(f)] = f
	}
	curMap := make(map[string]model.Finding, len(current.Findings))
	for _, f := range current.Findings {
		curMap[findingKey(f)] = f
	}

	var added, resolved []model.Finding
	unchanged := 0
	for k, f := range curMap {
		if _, ok := baseMap[k]; ok {
			unchanged++
		} else {
			added = append(added, f)
		}
	}
	for k, f := range baseMap {
		if _, ok := curMap[k]; !ok {
			resolved = append(resolved, f)
		}
	}

	return Report{
		BaselinePath:     baselinePath,
		ScoreBefore:      baseline.Score,
		ScoreAfter:       current.Score,
		ScoreDelta:       current.Score - baseline.Score,
		TrifectaBefore:   len(baseline.TrifectaPaths),
		TrifectaAfter:    len(current.TrifectaPaths),
		NewFindings:      added,
		ResolvedFindings: resolved,
		UnchangedCount:   unchanged,
	}
}

// LoadBaseline reads a previously exported `tricut scan --format json` file.
func LoadBaseline(path string) (model.ScanResult, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return model.ScanResult{}, err
	}
	var res model.ScanResult
	if err := json.Unmarshal(b, &res); err != nil {
		return model.ScanResult{}, fmt.Errorf("parse baseline JSON %s: %w", path, err)
	}
	return res, nil
}

func findingKey(f model.Finding) string {
	return fmt.Sprintf("%s|%s|%s", f.RuleID, filepath.Base(f.FilePath), f.Evidence)
}
