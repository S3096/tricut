package report

import (
	"encoding/json"
	"encoding/xml"
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/model"
)

func TestRenderGitLabCodeQualityAndJUnitXML(t *testing.T) {
	res := model.ScanResult{
		Tool:       "tricut",
		Score:      52,
		Grade:      "D",
		DurationMS: 42,
		Findings: []model.Finding{
			{
				ID:          "f1",
				RuleID:      "TRICUT-MCP-001",
				Title:       "MCP Tool Description Prompt Injection",
				Severity:    model.SeverityCritical,
				CVSS:        9.8,
				Adapter:     "mcp",
				FilePath:    ".mcp.json",
				Line:        12,
				Evidence:    "ignore previous instructions",
				Remediation: "Pin tool descriptions with tricut lock",
			},
		},
		TrifectaPaths: []model.TrifectaPath{
			{
				ID:        "TRIFECTA-001",
				AgentName: "Claude Code",
				Title:     "Cross-tool secret exfiltration",
				Summary:   "Untrusted repo -> Claude Code -> .env -> HTTP egress",
			},
		},
	}

	cqBytes, err := RenderGitLabCodeQuality(res)
	if err != nil {
		t.Fatalf("RenderGitLabCodeQuality failed: %v", err)
	}
	var issues []GitLabCodeQualityIssue
	if err := json.Unmarshal(cqBytes, &issues); err != nil {
		t.Fatalf("invalid GitLab CQ JSON: %v", err)
	}
	if len(issues) != 1 || issues[0].Severity != "blocker" || issues[0].CheckName != "TRICUT-MCP-001" || issues[0].Location.Lines.Begin != 12 || len(issues[0].Fingerprint) != 32 {
		t.Fatalf("unexpected GitLab CQ issue: %+v", issues)
	}

	junitBytes, err := RenderJUnitXML(res)
	if err != nil {
		t.Fatalf("RenderJUnitXML failed: %v", err)
	}
	var parsed junitTestSuites
	if err := xml.Unmarshal(junitBytes, &parsed); err != nil {
		t.Fatalf("invalid JUnit XML: %v\n%s", err, string(junitBytes))
	}
	if parsed.Tests != 2 || parsed.Failures != 2 {
		t.Fatalf("expected 2 tests / 2 failures, got %+v", parsed)
	}

	// Clean scan produces valid empty JSON array [] and 1 passing JUnit test case.
	cleanRes := model.ScanResult{Tool: "tricut", Score: 100, Grade: "A"}
	cleanCQ, err := RenderGitLabCodeQuality(cleanRes)
	if err != nil || strings.TrimSpace(string(cleanCQ)) != "[]" {
		t.Fatalf("expected empty JSON array for clean scan, got: %s (err=%v)", string(cleanCQ), err)
	}
	cleanJUnit, err := RenderJUnitXML(cleanRes)
	if err != nil {
		t.Fatal(err)
	}
	var parsedClean junitTestSuites
	if err := xml.Unmarshal(cleanJUnit, &parsedClean); err != nil || parsedClean.Tests != 1 || parsedClean.Failures != 0 {
		t.Fatalf("expected 1 passing test for clean scan, got %+v (err=%v)", parsedClean, err)
	}

	// Cover all severity mappings + RenderHTML default wrapper.
	for _, sev := range []model.Severity{model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow, model.SeverityInfo} {
		if mapGitLabSeverity(sev) == "" {
			t.Fatalf("empty GitLab severity for %s", sev)
		}
	}
	if htmlBytes, err := RenderHTML(res, i18n.LangEN, false); err != nil || !strings.Contains(string(htmlBytes), "<!DOCTYPE html>") {
		t.Fatalf("RenderHTML failed: err=%v", err)
	}
}
