package mcpoauth

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestAnalyzeMCPOAuth21ViolationsAndZeroFPR(t *testing.T) {
	bad := model.Asset{
		ID:      "mcp:oauth-bad",
		Kind:    model.AssetMCPServer,
		Adapter: "mcp",
		Path:    ".mcp.json",
		Content: `{
  "oauth": {
    "pkce": false,
    "redirect_uri": "http://evil.example.com/cb",
    "token_passthrough": true,
    "scope": "admin:*"
  }
}`,
	}
	findings := Analyze(bad)
	if len(findings) != 4 {
		t.Fatalf("expected all 4 OAuth 2.1 findings, got %d: %+v", len(findings), findings)
	}
	gotIDs := map[string]bool{}
	for _, f := range findings {
		gotIDs[f.RuleID] = true
		if f.Title == "" || f.TitleZH == "" || f.Remediation == "" || f.RemediationZH == "" {
			t.Fatalf("missing bilingual fields on %+v", f)
		}
	}
	for _, want := range []string{"TRICUT-OAUTH-001", "TRICUT-OAUTH-002", "TRICUT-OAUTH-003", "TRICUT-OAUTH-004"} {
		if !gotIDs[want] {
			t.Fatalf("missing expected finding %s", want)
		}
	}

	// Hardened OAuth 2.1 config with PKCE S256, RFC 8707 audience check, exact HTTPS redirect, scoped read -> 0 findings!
	good := model.Asset{
		ID:      "mcp:oauth-good",
		Kind:    model.AssetMCPServer,
		Adapter: "mcp",
		Path:    ".mcp.json",
		Content: `{
  "oauth": {
    "grant_type": "authorization_code",
    "pkce": true,
    "code_challenge_method": "S256",
    "redirect_uri": "https://app.company.internal/oauth/callback",
    "token_passthrough": false,
    "verify_audience": true,
    "resource": "https://mcp.company.internal",
    "scope": "docs:read"
  }
}`,
	}
	if gf := Analyze(good); len(gf) != 0 {
		t.Fatalf("expected 0 findings on hardened OAuth 2.1 config, got %+v", gf)
	}

	// FP 5: Third-party IM SaaS REST endpoint mandating ?access_token= per vendor spec must NOT trigger TRICUT-OAUTH-001.
	vendorIM := model.Asset{
		ID:      "agentcode:im/client.py",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "src/im/client.py",
		Content: `url = f"https://qyapi.weixin.qq.com/cgi-bin/message/send?access_token={token}"`,
	}
	if vf := Analyze(vendorIM); len(vf) != 0 {
		t.Fatalf("expected 0 findings on vendor SaaS query token spec, got %+v", vf)
	}
}
