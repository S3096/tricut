package report

import (
	"encoding/json"
	"fmt"

	"github.com/S3096/tricut/internal/model"
)

// RenderSARIF exports ScanResult in OASIS SARIF 2.1.0 format for native GitHub Code Scanning integration.
func RenderSARIF(res model.ScanResult) ([]byte, error) {
	ruleSeen := make(map[string]bool)
	rules := make([]map[string]any, 0)
	results := make([]map[string]any, 0, len(res.Findings))

	for _, f := range res.Findings {
		if !ruleSeen[f.RuleID] {
			ruleSeen[f.RuleID] = true
			tags := append([]string{"security", "ai-agent"}, f.OWASPASI...)
			tags = append(tags, f.CVE...)
			tags = append(tags, f.CWE...)

			secSev := fmt.Sprintf("%.1f", f.CVSS)
			if f.CVSS <= 0 {
				secSev = fmt.Sprintf("%.1f", float64(f.Severity.Rank())*1.8)
			}

			rules = append(rules, map[string]any{
				"id":               f.RuleID,
				"name":             f.RuleID,
				"shortDescription": map[string]string{"text": f.Title},
				"fullDescription":  map[string]string{"text": f.Description},
				"help":             map[string]string{"text": f.Remediation},
				"properties": map[string]any{
					"tags":              tags,
					"security-severity": secSev,
				},
			})
		}

		line := f.Line
		if line <= 0 {
			line = 1
		}
		results = append(results, map[string]any{
			"ruleId": f.RuleID,
			"level":  sarifLevel(f.Severity),
			"message": map[string]string{
				"text": fmt.Sprintf("%s — %s", f.Title, f.Evidence),
			},
			"locations": []map[string]any{
				{
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]string{"uri": f.FilePath},
						"region":           map[string]int{"startLine": line},
					},
				},
			},
		})
	}

	sarifDoc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           "Tricut",
						"version":        res.ToolVersion,
						"informationUri": "https://github.com/S3096/tricut",
						"rules":          rules,
					},
				},
				"results": results,
			},
		},
	}

	return json.MarshalIndent(sarifDoc, "", "  ")
}

func sarifLevel(s model.Severity) string {
	switch s {
	case model.SeverityCritical, model.SeverityHigh:
		return "error"
	case model.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}
