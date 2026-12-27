package ruleengine

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/S3096/tricut/internal/i18n"
)

// ValidationIssue describes a schema, regex, OWASP mapping, or i18n problem in a YAML rule file.
type ValidationIssue struct {
	File     string `json:"file"`
	RuleID   string `json:"rule_id,omitempty"`
	Level    string `json:"level"` // "error" or "warning"
	Message  string `json:"message"`
}

// ValidatePath validates a single YAML rule file or an entire directory of rules.
func ValidatePath(target string) ([]ValidationIssue, int, error) {
	info, err := os.Stat(target)
	if err != nil {
		return nil, 0, err
	}

	validASI := make(map[string]bool, len(i18n.OWASPASITop10))
	for _, m := range i18n.OWASPASITop10 {
		validASI[m.ID] = true
	}

	var issues []ValidationIssue
	seenIDs := make(map[string]string)
	checked := 0

	checkFile := func(p string) {
		lower := strings.ToLower(filepath.Base(p))
		if (!strings.HasSuffix(lower, ".yaml") && !strings.HasSuffix(lower, ".yml")) || strings.HasPrefix(lower, "template") {
			return
		}
		checked++
		b, err := os.ReadFile(p)
		if err != nil {
			issues = append(issues, ValidationIssue{File: p, Level: "error", Message: fmt.Sprintf("read error: %v", err)})
			return
		}
		var r Rule
		dec := yaml.NewDecoder(bytes.NewReader(b))
		dec.KnownFields(true)
		if err := dec.Decode(&r); err != nil {
			issues = append(issues, ValidationIssue{File: p, Level: "error", Message: fmt.Sprintf("YAML parse/schema error: %v", err)})
			return
		}
		if r.ID == "" {
			issues = append(issues, ValidationIssue{File: p, Level: "error", Message: "missing required `id`"})
		} else if prev, dup := seenIDs[r.ID]; dup {
			issues = append(issues, ValidationIssue{File: p, RuleID: r.ID, Level: "error", Message: fmt.Sprintf("duplicate rule id (already defined in %s)", prev)})
		} else {
			seenIDs[r.ID] = p
		}
		if r.Info.Name == "" {
			issues = append(issues, ValidationIssue{File: p, RuleID: r.ID, Level: "error", Message: "missing `info.name`"})
		}
		if r.Info.NameZH == "" {
			issues = append(issues, ValidationIssue{File: p, RuleID: r.ID, Level: "warning", Message: "missing bilingual `info.name_zh`"})
		}
		if r.Info.DescriptionZH == "" {
			issues = append(issues, ValidationIssue{File: p, RuleID: r.ID, Level: "warning", Message: "missing bilingual `info.description_zh`"})
		}
		if r.Remediation.Summary == "" {
			issues = append(issues, ValidationIssue{File: p, RuleID: r.ID, Level: "error", Message: "missing `remediation.summary`"})
		}
		if r.Remediation.SummaryZH == "" {
			issues = append(issues, ValidationIssue{File: p, RuleID: r.ID, Level: "warning", Message: "missing bilingual `remediation.summary_zh`"})
		}
		switch strings.ToLower(r.Info.Severity) {
		case "critical", "high", "medium", "low", "info":
		default:
			issues = append(issues, ValidationIssue{File: p, RuleID: r.ID, Level: "error", Message: fmt.Sprintf("invalid severity %q", r.Info.Severity)})
		}
		if r.Info.CVSS < 0 || r.Info.CVSS > 10 {
			issues = append(issues, ValidationIssue{File: p, RuleID: r.ID, Level: "error", Message: fmt.Sprintf("CVSS out of range [0,10]: %.1f", r.Info.CVSS)})
		}
		if len(r.Info.OWASPASI) == 0 {
			issues = append(issues, ValidationIssue{File: p, RuleID: r.ID, Level: "warning", Message: "missing `info.owasp_asi` mapping (ASI01-ASI10)"})
		}
		for _, asi := range r.Info.OWASPASI {
			if !validASI[asi] {
				issues = append(issues, ValidationIssue{File: p, RuleID: r.ID, Level: "error", Message: fmt.Sprintf("unknown OWASP Agentic ID %q", asi)})
			}
		}
		if len(r.Match.Clauses) == 0 {
			issues = append(issues, ValidationIssue{File: p, RuleID: r.ID, Level: "error", Message: "rule must define at least one match clause"})
		}
		if err := r.compile(); err != nil {
			issues = append(issues, ValidationIssue{File: p, RuleID: r.ID, Level: "error", Message: fmt.Sprintf("compile error: %v", err)})
		}
	}

	if !info.IsDir() {
		checkFile(target)
		return issues, checked, nil
	}

	err = filepath.WalkDir(target, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return nil
		}
		checkFile(p)
		return nil
	})
	return issues, checked, err
}
