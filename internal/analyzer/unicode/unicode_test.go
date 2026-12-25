package unicode

import (
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestUnicodeSteganographyAndStrip(t *testing.T) {
	var hidden strings.Builder
	for _, b := range []byte("secret hijack") {
		hidden.WriteRune(rune(0xE0000 + int(b)))
	}
	content := "\uFEFFNormal line\nLine 2 " + hidden.String() + "\u202Ereversed\n" + strings.Repeat("\u200B", 10)
	findings := Analyze(model.Asset{ID: "a1", Adapter: "agents", Path: "SKILL.md", Content: content})
	if len(findings) != 3 {
		t.Fatalf("expected 3 findings (Tag + BiDi + ZeroWidth), got %d", len(findings))
	}
	if !strings.Contains(findings[0].Evidence, "secret hijack") {
		t.Fatalf("expected decoded ASCII payload in evidence, got %q", findings[0].Evidence)
	}

	cleaned, removed := StripInvisible(content)
	if removed < 20 {
		t.Fatalf("expected >= 20 stripped chars, got %d", removed)
	}
	// Leading UTF-8 BOM must remain intact; subsequent analysis must find 0 issues.
	if !strings.HasPrefix(cleaned, "\uFEFF") {
		t.Fatalf("leading BOM should be preserved")
	}
	if after := Analyze(model.Asset{ID: "a1", Content: cleaned}); len(after) != 0 {
		t.Fatalf("expected 0 findings after StripInvisible, got %d", len(after))
	}
}
