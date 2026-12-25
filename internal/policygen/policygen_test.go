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
