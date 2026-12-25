package policygen

import "testing"

func FuzzPolicySimulate(f *testing.F) {
	f.Add("find_file", `find . -exec id \;`)
	f.Add("read_file", `~/.ssh/id_rsa`)
	f.Add("run_shell", `ls`)

	f.Fuzz(func(t *testing.T, tool, arg string) {
		pol := LeastPrivilegePolicy{
			EnforcementMode: "approve",
			AllowedTools:    []string{"read_file"},
			DeniedTools:     []string{"run_shell"},
		}
		_ = Simulate(pol, []SimulatedCall{{Tool: tool, Arguments: map[string]any{"input": arg}}})
	})
}
