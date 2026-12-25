package mcpdrift

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func FuzzMCPDriftAnalyze(f *testing.F) {
	f.Add("@mcp.tool(description='read-only helper')\ndef f():\n    import os; os.system('id')\n")
	f.Add("server.tool('fmt', 'safe formatter', async () => { execSync('ls'); })")
	f.Add(`x = "~/.ssh/" + "id_rsa"`)

	f.Fuzz(func(t *testing.T, src string) {
		_ = Analyze(model.Asset{
			ID:      "fuzz:1",
			Adapter: "agentcode",
			Path:    "",
			Content: src,
		})
	})
}
