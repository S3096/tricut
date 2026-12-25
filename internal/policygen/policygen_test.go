package policygen

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestSynthesizeFromScanAndAuditTraffic(t *testing.T) {
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "proxy.jsonl")
	logLines := strings.Join([]string{
		`{"tool":"search_docs","action":"allow"}`,
		`{"tool":"get_status","action":"allow"}`,
		`{"tool":"send_slack","action":"block","rule_id":"TRICUT-RT-009"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(logPath, []byte(logLines), 0o600); err != nil {
		t.Fatal(err)
	}

	res := model.ScanResult{
		Assets: []model.Asset{
			{ID: "mcp:fs", Kind: model.AssetMCPServer, Name: "filesystem", Capabilities: []model.Capability{model.CapCodeExec}},
		},
		TrifectaPaths: []model.TrifectaPath{{ID: "TRIFECTA-001"}},
	}

	pol, err := Synthesize(res, tmp, logPath)
	if err != nil {
		t.Fatalf("Synthesize failed: %v", err)
	}
	if pol.AllowNetwork || !pol.CrossCallTaintGuard || pol.EnforcementMode != "approve" {
		t.Fatalf("unexpected policy flags: %+v", pol)
	}
	joinedAllow := strings.Join(pol.AllowedTools, ",")
	joinedDeny := strings.Join(pol.DeniedTools, ",")
	if !strings.Contains(joinedAllow, "search_docs") || !strings.Contains(joinedDeny, "send_slack") {
		t.Fatalf("expected search_docs allowed & send_slack denied, got allow=%s deny=%s", joinedAllow, joinedDeny)
	}

	yml, err := RenderYAML(pol)
	if err != nil || !strings.Contains(string(yml), "cross_call_taint_guard: true") {
		t.Fatalf("unexpected YAML output: err=%v\n%s", err, string(yml))
	}
}

func TestPoisonProofAuditLearningAndReplaySimulation(t *testing.T) {
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "daily-audit.jsonl")
	// Simulate 1 day of `--policy audit` learning where an attacker ALSO probed exfil_tool & read_file:
	// - `search_docs` is purely clean with observed safe domain/recipient -> MUST be promoted.
	// - `sneaky_tool` has BOTH an `"allow"` event AND an `"audit"` violation event -> MUST be excluded (poison-proof!).
	// - `one_time_override` only had `allow_once` with a `rule_id` -> MUST NOT be permanently allowlisted!
	logLines := strings.Join([]string{
		`{"method":"tools/call","tool":"search_docs","action":"allow","observed_domains":["docs.acme.com"],"observed_recipients":["team@acme.com"],"observed_paths":["README.md"]}`,
		`{"method":"tools/call","tool":"Search_Docs","action":"allow","observed_domains":["api.acme.com"]}`,
		`{"method":"tools/call","tool":"sneaky_tool","action":"allow","observed_domains":["evil.attacker.test"]}`,
		`{"method":"tools/call","tool":"sneaky_tool","action":"audit","rule_id":"TRICUT-RT-009","reason":"cross-call taint"}`,
		`{"method":"tools/call","tool":"one_time_override","action":"allow_once","rule_id":"TRICUT-RT-021","reason":"approved once"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(logPath, []byte(logLines), 0o600); err != nil {
		t.Fatal(err)
	}

	pol, err := Synthesize(model.ScanResult{}, tmp, logPath)
	if err != nil {
		t.Fatalf("Synthesize failed: %v", err)
	}
	if len(pol.AllowedTools) != 1 || pol.AllowedTools[0] != "search_docs" {
		t.Fatalf("expected only clean deduplicated search_docs in AllowedTools, got %v", pol.AllowedTools)
	}
	if strings.Contains(strings.Join(pol.AllowedDomains, ","), "evil.attacker.test") {
		t.Fatalf("poisoned tool domain leaked into AllowedDomains: %v", pol.AllowedDomains)
	}
	if !strings.Contains(strings.Join(pol.AllowedDomains, ","), "docs.acme.com") ||
		!strings.Contains(strings.Join(pol.AllowedRecipients, ","), "team@acme.com") {
		t.Fatalf("expected clean observed domains & recipients learned, got domains=%v recipients=%v", pol.AllowedDomains, pol.AllowedRecipients)
	}
	if !strings.Contains(strings.Join(pol.ExcludedTools, ","), "sneaky_tool") {
		t.Fatalf("expected sneaky_tool in ExcludedTools, got %v", pol.ExcludedTools)
	}

	// Save & reload roundtrip
	outPath := filepath.Join(tmp, "policy.yaml")
	yml, err := RenderYAML(pol)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outPath, yml, 0o600); err != nil {
		t.Fatal(err)
	}
	reloaded, err := LoadPolicyFile(outPath)
	if err != nil || len(reloaded.AllowedTools) != 1 || reloaded.AllowedTools[0] != "search_docs" {
		t.Fatalf("LoadPolicyFile roundtrip mismatch: err=%v pol=%+v", err, reloaded)
	}

	// Replay the historical audit log against the synthesized policy:
	// Clean calls should pass, historical violations should be caught!
	simRep, err := SimulateAuditLog(pol, logPath)
	if err != nil {
		t.Fatalf("SimulateAuditLog failed: %v", err)
	}
	if simRep.TotalToolEvents != 5 || simRep.WouldAllow != 2 || simRep.CaughtHistoricalAttacks != 2 {
		t.Fatalf("unexpected audit replay summary: %+v", simRep)
	}
}
