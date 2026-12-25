package adapter

import "testing"

func FuzzStripJSONC(f *testing.F) {
	f.Add(`{"url": "https://example.com//path", /* comment */ "a": 1,}`)
	f.Add(`// line comment\n{"k": "/* not a comment */", "arr": [1, 2,],}`)
	f.Add(`"unterminated string /*`)
	f.Add(``)

	f.Fuzz(func(t *testing.T, input string) {
		out := StripJSONC(input)
		// Invariant: StripJSONC must never panic and output length never exceeds input length.
		if len(out) > len(input) {
			t.Fatalf("StripJSONC expanded output: in=%d out=%d", len(input), len(out))
		}
	})
}
