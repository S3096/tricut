package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

// GitLabCodeQualityIssue adheres to the GitLab Code Quality / Code Climate JSON specification
// so findings render natively inline inside GitLab Merge Requests without Enterprise tiers.
type GitLabCodeQualityIssue struct {
	Description string                   `json:"description"`
	CheckName   string                   `json:"check_name"`
	Fingerprint string                   `json:"fingerprint"`
	Severity    string                   `json:"severity"`
	Location    GitLabCodeQualityLoc     `json:"location"`
}

// GitLabCodeQualityLoc identifies file path and line number in a GitLab MR diff.
type GitLabCodeQualityLoc struct {
	Path  string                    `json:"path"`
	Lines GitLabCodeQualityLocLines `json:"lines"`
}

// GitLabCodeQualityLocLines specifies the beginning line of a finding.
type GitLabCodeQualityLocLines struct {
	Begin int `json:"begin"`
}

// RenderGitLabCodeQuality renders a Tricut ScanResult as a GitLab Code Quality JSON array.
func RenderGitLabCodeQuality(res model.ScanResult) ([]byte, error) {
	issues := make([]GitLabCodeQualityIssue, 0, len(res.Findings))
	for _, f := range res.Findings {
		line := f.Line
		if line <= 0 {
			line = 1
		}
		path := strings.TrimSpace(f.FilePath)
		if path == "" {
			path = "."
		}
		fpRaw := fmt.Sprintf("%s|%s|%d|%s", f.RuleID, path, line, f.Title)
		sum := sha256.Sum256([]byte(fpRaw))
		desc := fmt.Sprintf("[%s] %s", f.RuleID, f.Title)
		if strings.TrimSpace(f.Remediation) != "" {
			desc += " — Fix: " + strings.TrimSpace(f.Remediation)
		}
		issues = append(issues, GitLabCodeQualityIssue{
			Description: desc,
			CheckName:   f.RuleID,
			Fingerprint: hex.EncodeToString(sum[:16]),
			Severity:    mapGitLabSeverity(f.Severity),
			Location: GitLabCodeQualityLoc{
				Path:  path,
				Lines: GitLabCodeQualityLocLines{Begin: line},
			},
		})
	}
	return json.MarshalIndent(issues, "", "  ")
}

func mapGitLabSeverity(s model.Severity) string {
	switch s {
	case model.SeverityCritical:
		return "blocker"
	case model.SeverityHigh:
		return "critical"
	case model.SeverityMedium:
		return "major"
	case model.SeverityLow:
		return "minor"
	default:
		return "info"
	}
}

type junitTestSuites struct {
	XMLName  xml.Name         `xml:"testsuites"`
	Name     string           `xml:"name,attr"`
	Tests    int              `xml:"tests,attr"`
	Failures int              `xml:"failures,attr"`
	Time     string           `xml:"time,attr"`
	Suites   []junitTestSuite `xml:"testsuite"`
}

type junitTestSuite struct {
	Name      string          `xml:"name,attr"`
	Tests     int             `xml:"tests,attr"`
	Failures  int             `xml:"failures,attr"`
	Time      string          `xml:"time,attr"`
	TestCases []junitTestCase `xml:"testcase"`
}

type junitTestCase struct {
	ClassName string        `xml:"classname,attr"`
	Name      string        `xml:"name,attr"`
	Failure   *junitFailure `xml:"failure,omitempty"`
}

type junitFailure struct {
	Type    string `xml:"type,attr"`
	Message string `xml:"message,attr"`
	Body    string `xml:",chardata"`
}

// RenderJUnitXML exports Tricut security findings and Lethal Trifecta attack paths
// as standard JUnit XML for Jenkins, GitLab CI, CircleCI, Azure DevOps, and Buildkite.
func RenderJUnitXML(res model.ScanResult) ([]byte, error) {
	cases := make([]junitTestCase, 0, len(res.Findings)+len(res.TrifectaPaths)+1)
	failures := 0

	for _, f := range res.Findings {
		failures++
		loc := f.FilePath
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.FilePath, f.Line)
		}
		body := fmt.Sprintf("Rule: %s\nSeverity: %s (CVSS %.1f)\nLocation: %s\nEvidence: %s\nRemediation: %s",
			f.RuleID, f.Severity, f.CVSS, loc, f.Evidence, f.Remediation)
		cases = append(cases, junitTestCase{
			ClassName: "tricut." + sanitizeClass(f.Adapter),
			Name:      fmt.Sprintf("%s (%s)", f.RuleID, loc),
			Failure: &junitFailure{
				Type:    string(f.Severity),
				Message: f.Title,
				Body:    body,
			},
		})
	}

	for _, p := range res.TrifectaPaths {
		failures++
		cases = append(cases, junitTestCase{
			ClassName: "tricut.trifecta",
			Name:      fmt.Sprintf("%s (%s)", p.ID, p.AgentName),
			Failure: &junitFailure{
				Type:    "lethal_trifecta",
				Message: p.Title,
				Body:    p.Summary,
			},
		})
	}

	if len(cases) == 0 {
		cases = append(cases, junitTestCase{
			ClassName: "tricut.posture",
			Name:      fmt.Sprintf("Security Posture Gate (Score %d/100, Grade %s)", res.Score, res.Grade),
		})
	}

	sec := fmt.Sprintf("%.3f", float64(res.DurationMS)/1000.0)
	suites := junitTestSuites{
		Name:     "Tricut AI Agent Security Audit",
		Tests:    len(cases),
		Failures: failures,
		Time:     sec,
		Suites: []junitTestSuite{
			{
				Name:      "tricut",
				Tests:     len(cases),
				Failures:  failures,
				Time:      sec,
				TestCases: cases,
			},
		},
	}
	out, err := xml.MarshalIndent(suites, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), append(out, '\n')...), nil
}

func sanitizeClass(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return "generic"
	}
	return strings.ReplaceAll(s, " ", "_")
}
