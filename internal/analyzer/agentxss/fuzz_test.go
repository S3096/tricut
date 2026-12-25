package agentxss

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func FuzzAgentXSSAnalyze(f *testing.F) {
	f.Add(`const md = new MarkdownString(x); md.isTrusted = true;`)
	f.Add(`// DOMPurify.sanitize` + "\n" + `const md = new MarkdownString(x); md.isTrusted = true;`)
	f.Add(`DOMPurify.sanitize(marked.parse(x))`)

	f.Fuzz(func(t *testing.T, content string) {
		_ = Analyze(model.Asset{ID: "fz", Kind: model.AssetWorkflow, Adapter: "agentcode", Path: "chat.ts", Content: content})
	})
}
