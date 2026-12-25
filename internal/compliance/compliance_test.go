package compliance

import (
	"bytes"
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/model"
)

func TestEvaluateFrameworksCleanAndVulnerable(t *testing.T) {
	// Clean scan -> 100% across all 7 frameworks (NIST, ISO 42001, MLPS/TC260, OWASP ASI, EU AI Act, SOC 2, MITRE ATLAS)
	clean := Evaluate(model.ScanResult{Score: 100, Grade: "A"}, "all")
	if len(clean.Frameworks) != 7 {
		t.Fatalf("expected 7 frameworks, got %d", len(clean.Frameworks))
	}
	if len(clean.AttestationDigest) != 64 {
		t.Fatalf("expected 64-char SHA-256 AttestationDigest, got %q", clean.AttestationDigest)
	}
	for _, fw := range clean.Frameworks {
		if fw.ScorePct != 100 {
			t.Fatalf("expected 100%% on clean scan for %s, got %d%%", fw.ID, fw.ScorePct)
		}
		for _, c := range fw.Controls {
			if len(c.Evidence) == 0 || c.Evidence[0].Kind != "asset_verified" {
				t.Fatalf("expected positive asset_verified evidence on PASS control %s, got %+v", c.ID, c.Evidence)
			}
		}
	}

	// Vulnerable scan with ASI01 + ASI03 + Lethal Trifecta chain
	vuln := Evaluate(model.ScanResult{
		Score: 20, Grade: "F",
		Assets: []model.Asset{{ID: "a1", Adapter: "cursor", Path: ".cursor/mcp.json", RawHash: "deadbeef1234"}},
		Findings: []model.Finding{
			{ID: "f1", RuleID: "TRICUT-UNI-001", AssetID: "a1", FilePath: ".cursor/mcp.json", Line: 4, Severity: model.SeverityHigh, OWASPASI: []string{"ASI01"}},
			{ID: "f2", RuleID: "TRICUT-SEC-001", AssetID: "a1", FilePath: ".cursor/mcp.json", Line: 8, Severity: model.SeverityCritical, OWASPASI: []string{"ASI03"}},
		},
		TrifectaPaths: []model.TrifectaPath{{ID: "TRIFECTA-001", Summary: "untrusted -> agent -> secret -> egress"}},
	}, "cn-mlps-tc260")
	if len(vuln.Frameworks) != 1 || vuln.Frameworks[0].ID != "cn-mlps-tc260" {
		t.Fatalf("expected filtered cn-mlps-tc260 framework, got %+v", vuln.Frameworks)
	}
	if vuln.Frameworks[0].ScorePct >= 100 {
		t.Fatalf("expected failed TC260 controls, got %+v", vuln.Frameworks[0])
	}

	var buf bytes.Buffer
	RenderTerminal(&buf, vuln, i18n.LangZH)
	if !strings.Contains(buf.String(), "TC260-DATA") || !strings.Contains(buf.String(), "[FAIL]") {
		t.Fatalf("unexpected ZH compliance output:\n%s", buf.String())
	}
	md := RenderMarkdown(vuln, i18n.LangEN)
	if !strings.Contains(md, "China MLPS 2.0") || !strings.Contains(md, "| `TC260-INJ`") || !strings.Contains(md, "Verifiable Evidence") || !strings.Contains(md, "TRICUT-UNI-001") {
		t.Fatalf("unexpected Markdown compliance output:\n%s", md)
	}
	execEN := RenderExecutiveBoardReport(model.ScanResult{Score: 85, Grade: "B"}, i18n.LangEN)
	execZH := RenderExecutiveBoardReport(model.ScanResult{Score: 85, Grade: "B"}, i18n.LangZH)
	if !strings.Contains(execEN, "EU AI Act") || !strings.Contains(execEN, "SOC 2") || !strings.Contains(execEN, "MITRE ATLAS") || !strings.Contains(execZH, "欧盟 AI 法案") {
		t.Fatalf("expected 7-framework executive brief in EN & ZH")
	}

	// Verify MITREATLASTags mapping & deduplication + limitSlice overflow handling.
	tags := MITREATLASTags([]string{"ASI01", "ASI02", "ASI03", "ASI04", "ASI05", "ASI06", "ASI09", "UNKNOWN"})
	if len(tags) < 5 {
		t.Fatalf("expected deduplicated MITRE ATLAS tags, got %+v", tags)
	}
	var many []model.Finding
	for i := 0; i < 8; i++ {
		many = append(many, model.Finding{ID: "f", RuleID: "R", OWASPASI: []string{"ASI01"}})
	}
	atlasRep := Evaluate(model.ScanResult{Score: 40, Grade: "F", Findings: many, TrifectaPaths: []model.TrifectaPath{{ID: "T1"}}}, "mitre-atlas")
	if len(atlasRep.Frameworks) != 1 || atlasRep.Frameworks[0].ID != "mitre-atlas" || atlasRep.Frameworks[0].ScorePct == 100 {
		t.Fatalf("unexpected MITRE ATLAS report: %+v", atlasRep)
	}
	if got := limitSlice([]string{"1", "2", "3", "4", "5", "6"}, 3); len(got) != 4 || got[3] != "+3 more" {
		t.Fatalf("expected limitSlice truncated with +3 more, got %+v", got)
	}
}
