package history

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/model"
)

func TestRecordLoadAndRenderTerminal(t *testing.T) {
	histFile := filepath.Join(t.TempDir(), ".tricut", "history.jsonl")

	r1 := model.ScanResult{Score: 25, Grade: "F", ToolVersion: "1.1.0", Summary: model.SummaryStats{TotalAssets: 10, TotalFindings: 12, TrifectaPathCount: 18, BySeverity: map[string]int{"critical": 5, "high": 7}}}
	r2 := model.ScanResult{Score: 98, Grade: "A", ToolVersion: "1.1.0", Summary: model.SummaryStats{TotalAssets: 10, TotalFindings: 0, TrifectaPathCount: 0, BySeverity: map[string]int{}}}

	if _, err := Record(histFile, r1, ""); err != nil {
		t.Fatalf("Record 1 failed: %v", err)
	}
	if _, err := Record(histFile, r2, ""); err != nil {
		t.Fatalf("Record 2 failed: %v", err)
	}

	entries, err := Load(histFile, 10)
	if err != nil || len(entries) != 2 {
		t.Fatalf("expected 2 entries, got err=%v len=%d", err, len(entries))
	}
	if entries[0].Score != 25 || entries[1].Score != 98 {
		t.Fatalf("unexpected scores: %+v", entries)
	}

	var buf bytes.Buffer
	RenderTerminal(&buf, entries, i18n.LangEN)
	if !strings.Contains(buf.String(), "25 -> 98 (+73)") {
		t.Fatalf("unexpected EN history output:\n%s", buf.String())
	}
	buf.Reset()
	RenderTerminal(&buf, entries, i18n.LangZH)
	if !strings.Contains(buf.String(), "评分曲线") {
		t.Fatalf("unexpected ZH history output:\n%s", buf.String())
	}
}
