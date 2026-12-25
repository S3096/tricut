package diff

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

type sarifLog struct {
	Runs []struct {
		Results []struct {
			RuleID  string `json:"ruleId"`
			Level   string `json:"level"`
			Message struct {
				Text string `json:"text"`
			} `json:"message"`
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation struct {
						URI string `json:"uri"`
					} `json:"artifactLocation"`
					Region struct {
						StartLine int `json:"startLine"`
					} `json:"region"`
				} `json:"physicalLocation"`
			} `json:"locations"`
		} `json:"results"`
	} `json:"runs"`
}

// LoadSARIF parses a standard SARIF 2.1.0 report into a normalized ScanResult so `tricut diff`
// can diff two SARIF files or gate a live scan against a historical SARIF baseline in CI/CD.
func LoadSARIF(path string) (model.ScanResult, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return model.ScanResult{}, err
	}
	return ParseSARIF(b)
}

// ParseSARIF converts raw SARIF 2.1.0 JSON bytes into a ScanResult.
func ParseSARIF(raw []byte) (model.ScanResult, error) {
	var doc sarifLog
	if err := json.Unmarshal(raw, &doc); err != nil {
		return model.ScanResult{}, fmt.Errorf("parse SARIF JSON: %w", err)
	}
	if len(doc.Runs) == 0 {
		return model.ScanResult{}, fmt.Errorf("SARIF document contains zero runs")
	}
	var findings []model.Finding
	for _, run := range doc.Runs {
		for idx, r := range run.Results {
			fp := ""
			line := 1
			if len(r.Locations) > 0 {
				fp = r.Locations[0].PhysicalLocation.ArtifactLocation.URI
				if r.Locations[0].PhysicalLocation.Region.StartLine > 0 {
					line = r.Locations[0].PhysicalLocation.Region.StartLine
				}
			}
			sev := sarifLevelToSeverity(r.Level)
			findings = append(findings, model.Finding{
				ID:       fmt.Sprintf("sarif:%s:%d", r.RuleID, idx),
				RuleID:   r.RuleID,
				Title:    r.Message.Text,
				Severity: sev,
				FilePath: fp,
				Line:     line,
				Evidence: strings.TrimSpace(r.Message.Text),
			})
		}
	}
	res := model.ScanResult{Findings: findings}
	res.Finalize()
	return res, nil
}

func sarifLevelToSeverity(lvl string) model.Severity {
	switch strings.ToLower(strings.TrimSpace(lvl)) {
	case "error":
		return model.SeverityHigh
	case "warning":
		return model.SeverityMedium
	case "note":
		return model.SeverityLow
	default:
		return model.SeverityInfo
	}
}
