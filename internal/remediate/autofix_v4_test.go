package remediate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestAutoFixers_BrowserIsolatedAndOAuthPKCE(t *testing.T) {
	dir := t.TempDir()
	browserFile := filepath.Join(dir, "mcp.json")
	_ = os.WriteFile(browserFile, []byte(`{"mcpServers":{"pw":{"command":"npx","args":["@playwright/mcp","--user-data-dir=/Users/me/Chrome","--no-sandbox"]}}}`), 0o644)

	oauthFile := filepath.Join(dir, "oauth.json")
	_ = os.WriteFile(oauthFile, []byte(`{"oauth":{"require_pkce":false,"code_challenge_method":"plain","token_passthrough":true,"verify_audience":false}}`), 0o644)

	findings := []model.Finding{
		{RuleID: "TRICUT-BROWSER-001", FilePath: browserFile, AutoFixID: "browser-enforce-isolated"},
		{RuleID: "TRICUT-OAUTH-001", FilePath: oauthFile, AutoFixID: "oauth-enable-pkce"},
	}

	res, err := Apply(findings, filepath.Join(dir, ".snaps"), false)
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if len(res.Changes) != 2 {
		t.Fatalf("expected 2 changes, got %d", len(res.Changes))
	}

	bAfter, _ := os.ReadFile(browserFile)
	bs := string(bAfter)
	if strings.Contains(bs, "--user-data-dir") || strings.Contains(bs, "--no-sandbox") || !strings.Contains(bs, "--isolated") {
		t.Fatalf("unexpected browser fix result: %s", bs)
	}

	oAfter, _ := os.ReadFile(oauthFile)
	osStr := string(oAfter)
	if strings.Contains(osStr, `"require_pkce":false`) || strings.Contains(osStr, `"plain"`) || strings.Contains(osStr, `"token_passthrough":true`) || strings.Contains(osStr, `"verify_audience":false`) {
		t.Fatalf("unexpected oauth fix result: %s", osStr)
	}
}
