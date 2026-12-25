package mcpoauth

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func FuzzMCPOAuthAnalyze(f *testing.F) {
	f.Add(`{"oauth":{"pkce":false,"redirect_uri":"http://evil.com/cb","token_passthrough":true,"scope":"*"}}`)
	f.Add(`{"oauth":{"grant_type":"authorization_code","code_challenge_method":"S256"}}`)
	f.Add(`not json`)

	f.Fuzz(func(t *testing.T, content string) {
		_ = Analyze(model.Asset{ID: "fz", Kind: model.AssetMCPServer, Adapter: "mcp", Path: ".mcp.json", Content: content})
	})
}
