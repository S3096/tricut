package agentguard

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func FuzzAgentGuardAnalyze(f *testing.F) {
	f.Add(`AgentExecutor(agent=a, tools=t, require_approval="never")`)
	f.Add(`system_prompt = f"token={os.environ['API_KEY']}"`)
	f.Add(`Crew(agents=[a], max_iter=10)`)

	f.Fuzz(func(t *testing.T, content string) {
		_ = Analyze(model.Asset{ID: "fz", Kind: model.AssetWorkflow, Adapter: "agentcode", Path: "agent.py", Content: content})
	})
}
