package ruleengine

import "testing"

func TestMatchGlobEdgeCases(t *testing.T) {
	cases := []struct {
		glob string
		path string
		base string
		want bool
	}{
		{"**/mcp.json", "a/b/mcp.json", "mcp.json", true},
		{"**/mcp.json", "mcp.json", "mcp.json", true},
		{"**/*.instructions.md", ".github/instructions/sec.instructions.md", "sec.instructions.md", true},
		{"*.yaml", "dir/test.yaml", "test.yaml", true},
		{"dir/*.json", "dir/config.json", "config.json", true},
		{"*.toml", "dir/config.json", "config.json", false},
	}
	for _, tc := range cases {
		if got := matchGlob(tc.glob, tc.path, tc.base); got != tc.want {
			t.Fatalf("matchGlob(%q, %q, %q) = %v, want %v", tc.glob, tc.path, tc.base, got, tc.want)
		}
	}
}
