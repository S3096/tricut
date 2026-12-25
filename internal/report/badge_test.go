package report

import (
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/model"
)

func TestRenderBadgeSVG(t *testing.T) {
	en := string(RenderBadgeSVG(model.ScanResult{Score: 100, Grade: "A"}, i18n.LangEN))
	if !strings.Contains(en, "<svg") || !strings.Contains(en, "#188038") || !strings.Contains(en, "Grade A") {
		t.Fatalf("unexpected EN grade A badge:\n%s", en)
	}
	zh := string(RenderBadgeSVG(model.ScanResult{Score: 12, Grade: "F", TrifectaPaths: []model.TrifectaPath{{ID: "T1"}}}, i18n.LangZH))
	if !strings.Contains(zh, "#d93025") || !strings.Contains(zh, "Tricut 安全评级") || !strings.Contains(zh, "1 攻击链") {
		t.Fatalf("unexpected ZH grade F badge:\n%s", zh)
	}
}
