package model

import "testing"

func TestSeverityAndMonotonicScore(t *testing.T) {
	if ParseSeverity("CRITICAL") != SeverityCritical || ParseSeverity("high") != SeverityHigh ||
		ParseSeverity("moderate") != SeverityMedium || ParseSeverity("low") != SeverityLow ||
		ParseSeverity("unknown") != SeverityInfo {
		t.Fatalf("unexpected ParseSeverity behavior")
	}
	if !(SeverityCritical.Rank() > SeverityHigh.Rank() && SeverityHigh.Rank() > SeverityMedium.Rank() &&
		SeverityMedium.Rank() > SeverityLow.Rank() && SeverityLow.Rank() > SeverityInfo.Rank()) {
		t.Fatalf("severity rank ordering broken")
	}
	asset := Asset{ID: "a1", Capabilities: []Capability{CapCodeExec, CapCodeExec, CapPrivateData}}
	if !asset.HasCapability(CapCodeExec) || asset.HasCapability(CapNetworkListen) {
		t.Fatalf("unexpected HasCapability result")
	}

	s0 := ComputeScore(nil, 0)
	s1 := ComputeScore([]Finding{{Severity: SeverityMedium}}, 0)
	s2 := ComputeScore([]Finding{{Severity: SeverityCritical}}, 1)
	s3 := ComputeScore([]Finding{{Severity: SeverityCritical}, {Severity: SeverityCritical}, {Severity: SeverityHigh}}, 4)
	if s0 != 100 || !(s0 > s1 && s1 > s2 && s2 > s3 && s3 >= 1) {
		t.Fatalf("expected strictly monotonic posture scores: s0=%d s1=%d s2=%d s3=%d", s0, s1, s2, s3)
	}
	if ScoreToGrade(95) != "A" || ScoreToGrade(82) != "B" || ScoreToGrade(70) != "C" || ScoreToGrade(50) != "D" || ScoreToGrade(20) != "F" {
		t.Fatalf("unexpected ScoreToGrade mapping")
	}
}

func TestFinalizeSortingAndStats(t *testing.T) {
	res := ScanResult{
		Assets: []Asset{{ID: "a1", Capabilities: []Capability{CapCodeExec, CapCodeExec, CapPrivateData}}},
		Findings: []Finding{
			{RuleID: "R2", Severity: SeverityLow, Adapter: "cursor", OWASPASI: []string{"ASI01"}, FilePath: "b.json", Line: 10},
			{RuleID: "R2", Severity: SeverityLow, Adapter: "cursor", OWASPASI: []string{"ASI01"}, FilePath: "a.json", Line: 2},
			{RuleID: "R1", Severity: SeverityCritical, Adapter: "claudecode", OWASPASI: []string{"ASI04", "ASI05"}, FilePath: "a.json", Line: 5},
			{RuleID: "R1", Severity: SeverityCritical, Adapter: "claudecode", OWASPASI: []string{"ASI04"}, FilePath: "a.json", Line: 1},
		},
	}
	res.Finalize()
	if res.Findings[0].Severity != SeverityCritical || res.Findings[0].Line != 1 {
		t.Fatalf("expected deterministic critical/line sorting")
	}
	if len(res.Assets[0].Capabilities) != 2 {
		t.Fatalf("expected Finalize to deduplicate asset capabilities, got %+v", res.Assets[0].Capabilities)
	}
	if res.Summary.TotalFindings != 4 || res.Summary.BySeverity["critical"] != 2 || res.Summary.ByOWASPASI["ASI05"] != 1 {
		t.Fatalf("unexpected summary stats: %+v", res.Summary)
	}
}
