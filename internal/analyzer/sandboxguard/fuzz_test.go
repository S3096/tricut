package sandboxguard

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func FuzzAnalyze(f *testing.F) {
	f.Add("import ast\nSAFE_BUILTINS = {'getattr': getattr}\ntree = ast.parse(x)\nif isinstance(n, ast.Attribute): getattr(o, n.attr)\n")
	f.Fuzz(func(t *testing.T, content string) {
		_ = Analyze(model.Asset{
			ID:      "fuzz:1",
			Kind:    model.AssetWorkflow,
			Adapter: "agentcode",
			Path:    "sandbox.py",
			Content: content,
		})
	})
}
