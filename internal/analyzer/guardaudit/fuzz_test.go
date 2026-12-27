package guardaudit

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func FuzzAnalyzeAssets(f *testing.F) {
	f.Add("src/net.ts", `function isBlockedMetadataHost(u: string) { try { return u.includes("169.254.169.254"); } catch { return false; } }`)
	f.Add("src/app.py", `app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=False)\napp.include_router(r)`)
	f.Add("src/win.ts", `win.webContents.setWindowOpenHandler(({url}) => { shell.openExternal(url); return {action: "deny"}; })`)
	f.Fuzz(func(t *testing.T, path, content string) {
		_ = AnalyzeAssets([]model.Asset{{
			ID:      "fuzz:1",
			Kind:    model.AssetWorkflow,
			Adapter: "agentcode",
			Path:    path,
			Content: content,
		}})
	})
}
