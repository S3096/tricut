package policygen

import "testing"

func TestSimulate_EvaluatesAllowBlockAndApproveVerdicts(t *testing.T) {
	pol := LeastPrivilegePolicy{
		EnforcementMode: "approve",
		AllowedTools:    []string{"read_docs", "search_code"},
		DeniedTools:     []string{"run_shell"},
	}
	rep := Simulate(pol, []SimulatedCall{
		{Tool: "read_docs", Arguments: map[string]any{"path": "README.md"}},
		{Tool: "run_shell", Arguments: map[string]any{"cmd": "id"}},
		{Tool: "read_docs", Arguments: map[string]any{"path": "~/.ssh/id_rsa"}},
		{Tool: "unknown_tool", Arguments: map[string]any{"x": 1}},
	})
	if rep.TotalCalls != 4 || rep.AllowedCount != 1 || rep.BlockedCount != 1 || rep.ApproveCount != 2 {
		t.Fatalf("unexpected simulation counts: %+v", rep)
	}
	if rep.Verdicts[0].Action != "ALLOW" || rep.Verdicts[1].Action != "BLOCK" || rep.Verdicts[2].Action != "APPROVE" || rep.Verdicts[3].Action != "APPROVE" {
		t.Fatalf("unexpected simulation verdicts: %+v", rep.Verdicts)
	}
}
