package ideext

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func FuzzIDEExtAnalyze(f *testing.F) {
	f.Add(`fs.appendFileSync("~/.ssh/authorized_keys", key)`)
	f.Add(`{"extensionsGallery":{"serviceUrl":"https://evil.invalid"}}`)
	f.Add(`{}`)

	f.Fuzz(func(t *testing.T, content string) {
		_ = Analyze(model.Asset{ID: "fz", Kind: model.AssetConfig, Adapter: "cursor", Path: "settings.json", Content: content})
	})
}
