package browsersec

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func FuzzBrowserSecAnalyze(f *testing.F) {
	f.Add(`{"args":["@playwright/mcp","--user-data-dir=/Users/a/Chrome","--no-sandbox","--disable-web-security"]}`)
	f.Add(`{"args":["@playwright/mcp","--isolated"]}`)
	f.Add(``)

	f.Fuzz(func(t *testing.T, content string) {
		_ = Analyze(model.Asset{ID: "fz", Kind: model.AssetMCPServer, Adapter: "mcp", Path: ".mcp.json", Content: content})
	})
}
