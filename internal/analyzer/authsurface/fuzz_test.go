package authsurface

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func FuzzAuthSurfaceAnalyze(f *testing.F) {
	f.Add("/repo/routes.go", `package api
import "github.com/gin-gonic/gin"
func Mount(r *gin.Engine) {
	r.POST("/api/a", authMW, h1)
	r.POST("/api/b", authMW, h2)
	r.POST("/api/c", h3)
}
`)
	f.Add("/repo/app.py", `@router.get("/files")
def dl(x_user_id: str = Header(default=None)):
    user_id = x_user_id
    return user_id
`)
	f.Add("/repo/Filter.go", `package f
func (c *h) OnHttpRequestHeaders(n int, eos bool) types.Action { defer recover(); return 0 }
`)

	f.Fuzz(func(t *testing.T, path, content string) {
		a := model.Asset{
			ID:       "fuzz",
			Kind:     model.AssetWorkflow,
			Adapter:  "agentcode",
			Path:     path,
			Content:  content,
			Metadata: map[string]any{"repo_root": "/repo"},
		}
		_ = AnalyzeAssets([]model.Asset{a})
	})
}
