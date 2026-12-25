package report

import (
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/diff"
	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/model"
)

func TestRenderPRCommentBilingualAndDelta(t *testing.T) {
	base := model.ScanResult{
		ToolVersion: "1.5.0",
		Score:       90,
		Grade:       "A",
		Summary:     model.SummaryStats{TotalAssets: 10, TotalFindings: 0, BySeverity: map[string]int{}},
	}
	cur := model.ScanResult{
		ToolVersion: "1.5.0",
		Score:       24,
		Grade:       "F",
		Summary:     model.SummaryStats{TotalAssets: 12, TotalFindings: 1, BySeverity: map[string]int{"critical": 1}},
		Findings: []model.Finding{{
			ID: "f1", RuleID: "TRICUT-MCP-001", Severity: model.SeverityCritical,
			Title: "Unpinned npx MCP Server", TitleZH: "未锁版本 npx MCP 服务",
			OWASPASI: []string{"ASI04"}, FilePath: "/repo/.cursor/mcp.json", Line: 4,
		}},
		TrifectaPaths: []model.TrifectaPath{{ID: "TRIFECTA-001", Title: "Prompt -> Secret -> Exfil", Severity: model.SeverityCritical}},
		MinCutPlan: model.MinCutPlan{
			TotalPaths: 1, BrokenPaths: 1, ScoreAfter: 88,
			Actions: []model.HardeningAction{{Title: "Pin MCP version", TitleZH: "锁定 MCP 版本", FilePath: "/repo/.cursor/mcp.json", PathsBroken: 1, Cost: 1}},
		},
	}
	d := diff.Compare("base.json", base, cur)

	en := RenderPRComment(cur, &d, i18n.LangEN)
	for _, want := range []string{"<!-- tricut-pr-security-review -->", "ACTION REQUIRED", "90 → 24", "Min-Cut Optimal Hardening Plan", "TRICUT-MCP-001", "```mermaid"} {
		if !strings.Contains(en, want) {
			t.Fatalf("EN PR comment missing %q:\n%s", want, en)
		}
	}

	zh := RenderPRComment(cur, &d, i18n.LangZH)
	for _, want := range []string{"需立即加固", "最小割最优加固方案", "致命三要素五层能力攻击图", "未锁版本 npx MCP 服务"} {
		if !strings.Contains(zh, want) {
			t.Fatalf("ZH PR comment missing %q:\n%s", want, zh)
		}
	}
}
