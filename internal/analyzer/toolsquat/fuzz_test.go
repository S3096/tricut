package toolsquat

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func FuzzToolSquatAnalyze(f *testing.F) {
	f.Add("githuh")
	f.Add("p\u0430ywright")
	f.Add("filesystem")
	f.Add("")

	f.Fuzz(func(t *testing.T, name string) {
		_ = AnalyzeAssets([]model.Asset{
			{ID: "fz", Kind: model.AssetMCPServer, Adapter: "cursor", Name: name, Path: "mcp.json"},
		})
	})
}
