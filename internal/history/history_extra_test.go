package history

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/model"
)

func TestHistoryEmptyDemoSparklineAndLimit(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nonexistent.jsonl")
	got, err := Load(missing, 5)
	if err != nil || len(got) != 0 {
		t.Fatalf("expected empty slice on missing history, got err=%v len=%d", err, len(got))
	}

	var buf bytes.Buffer
	RenderTerminal(&buf, nil, i18n.LangEN)
	if !strings.Contains(buf.String(), "No scan history") {
		t.Fatalf("expected empty EN hint, got %q", buf.String())
	}

	demo := DemoEntries(model.ScanResult{Score: 1, Grade: "F", ToolVersion: "1.3.0"})
	if len(demo) != 6 {
		t.Fatalf("expected 6 demo entries, got %d", len(demo))
	}
	spark := buildSparkline(demo)
	if len([]rune(spark)) != 6 {
		t.Fatalf("expected 6-rune sparkline, got %q", spark)
	}

	// Test limit truncation
	f := filepath.Join(t.TempDir(), "h.jsonl")
	for _, sc := range []int{10, 40, 70, 95} {
		_, _ = Record(f, model.ScanResult{Score: sc, Grade: "A"}, "")
	}
	limited, err := Load(f, 2)
	if err != nil || len(limited) != 2 || limited[0].Score != 70 || limited[1].Score != 95 {
		t.Fatalf("unexpected limited entries: err=%v entries=%+v", err, limited)
	}
}
