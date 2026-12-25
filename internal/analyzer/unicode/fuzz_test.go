package unicode

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func FuzzUnicodeAnalyzeAndStrip(f *testing.F) {
	f.Add("normal markdown text")
	f.Add("hidden\u200b\u200c\u200d\u202ereversed")
	f.Add("\U000e0041\U000e0042\U000e0043")

	f.Fuzz(func(t *testing.T, input string) {
		_ = Analyze(model.Asset{ID: "fuzz", Kind: model.AssetSkill, Path: "SKILL.md", Content: input})
		cleaned, _ := StripInvisible(input)
		// Idempotence invariant: stripping twice produces zero additional removals.
		if _, n2 := StripInvisible(cleaned); n2 != 0 {
			t.Fatalf("StripInvisible not idempotent: removed %d more runes on second pass", n2)
		}
	})
}
