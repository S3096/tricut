package ciagent

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func FuzzAnalyze(f *testing.F) {
	f.Add("on:\n  pull_request_target:\nsteps:\n  - uses: anthropics/claude-code-action@v1\n    env:\n      K: ${{ secrets.OPENAI_API_KEY }}\n")
	f.Add("on:\n  issue_comment:\nsteps:\n  - run: gh pr diff | codex\n")
	f.Fuzz(func(t *testing.T, content string) {
		_ = Analyze(model.Asset{
			ID:      "cicd:fuzz.yml",
			Kind:    model.AssetWorkflow,
			Adapter: "cicd",
			Path:    ".github/workflows/fuzz.yml",
			Content: content,
		})
	})
}
