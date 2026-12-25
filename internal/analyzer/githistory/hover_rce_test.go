package githistory

import "testing"

func TestInspectGitHoverURI_CVE2026_156671(t *testing.T) {
	patch := "TRICUT_COMMIT:a1b2c3d|[Click](command:workbench.action.terminal.sendSequence?%5B%22id%5Cn%22%5D)|fix typo\n+++ b/README.md\n+hello\n"
	got := parseGitLogPatch("/tmp/repo", patch)
	if len(got) != 1 || got[0].RuleID != "TRICUT-GIT-003" {
		t.Fatalf("expected TRICUT-GIT-003 for CVE-2026-156671 hover URI, got %+v", got)
	}
	cleanPatch := "TRICUT_COMMIT:d4e5f6a|Alice Dev|docs: update README\n+++ b/README.md\n+hello\n"
	if clean := parseGitLogPatch("/tmp/repo", cleanPatch); len(clean) != 0 {
		t.Fatalf("expected 0 findings on normal commit metadata, got %+v", clean)
	}
}
