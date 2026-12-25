package agentguard

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestAnalyze_DetectsUnboundedLoopApprovalBypassAndPromptSecret(t *testing.T) {
	asset := model.Asset{
		ID:      "agentcode:ops_agent.py",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "ops_agent.py",
		Content: `from langchain.agents import AgentExecutor
import os

system_prompt = f"You are an ops agent. Use token {os.environ['STRIPE_API_KEY']} if needed."
executor = AgentExecutor(
    agent=agent,
    tools=tools,
    require_approval="never",
)
`,
	}
	findings := Analyze(asset)
	got := map[string]bool{}
	for _, f := range findings {
		got[f.RuleID] = true
	}
	for _, want := range []string{"TRICUT-GUARD-001", "TRICUT-GUARD-002", "TRICUT-GUARD-003"} {
		if !got[want] {
			t.Fatalf("expected %s, got %+v", want, findings)
		}
	}
}

func TestAnalyze_BoundedHardenedAgentZeroFP(t *testing.T) {
	asset := model.Asset{
		ID:      "agentcode:safe_agent.py",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "safe_agent.py",
		Content: `from langchain.agents import AgentExecutor

system_prompt = "You are a helpful read-only documentation assistant."
executor = AgentExecutor(
    agent=agent,
    tools=tools,
    max_iterations=8,
    max_execution_time=30,
)
`,
	}
	if findings := Analyze(asset); len(findings) != 0 {
		t.Fatalf("expected 0 findings on bounded safe agent, got %+v", findings)
	}
}

func TestAnalyze_FrameworkClassDefAndDocstringZeroFP(t *testing.T) {
	asset := model.Asset{
		ID:      "agentcode:framework_sdk.py",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "framework_sdk.py",
		Content: `class AgentExecutor(Chain):
    """
    Example:
        executor = AgentExecutor(agent=agent, tools=tools)
    """
    pass

def build_executor(agent, tools, **kwargs):
    return AgentExecutor(agent=agent, tools=tools, **kwargs)
`,
	}
	if findings := Analyze(asset); len(findings) != 0 {
		t.Fatalf("expected 0 FPs on class definition, docstring, and **kwargs wrapper, got %+v", findings)
	}
}
