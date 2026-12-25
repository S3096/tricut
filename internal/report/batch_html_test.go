package report

import (
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/i18n"
)

func TestRenderBatchHTML(t *testing.T) {
	rows := []BatchRow{
		{Repo: "repo-safe", Score: 100, Grade: "A", Assets: 8, Findings: 0, Trifectas: 0, MinCut: 0},
		{Repo: "repo-risky", Score: 12, Grade: "F", Assets: 22, Findings: 18, Critical: 6, High: 9, Trifectas: 12, MinCut: 3},
	}
	for _, lang := range []i18n.Lang{i18n.LangZH, i18n.LangEN} {
		out, err := RenderBatchHTML(rows, lang)
		if err != nil {
			t.Fatalf("RenderBatchHTML(%s) failed: %v", lang, err)
		}
		s := string(out)
		if !strings.Contains(s, "repo-safe") || !strings.Contains(s, "repo-risky") || !strings.Contains(s, "TRICUT") {
			t.Fatalf("missing expected rows in batch HTML")
		}
	}
	defOut, err := RenderBatchHTML(rows, "")
	if err != nil {
		t.Fatalf("RenderBatchHTML empty lang failed: %v", err)
	}
	if !strings.Contains(string(defOut), `let LANG = "en" === "zh" ? "zh" : "en";`) {
		t.Fatalf("expected RenderBatchHTML empty lang to default to English")
	}
}
