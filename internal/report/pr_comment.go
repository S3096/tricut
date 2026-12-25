package report

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/S3096/tricut/internal/diff"
	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/model"
)

// RenderPRComment generates a GitHub Pull Request / GitLab Merge Request review comment
// with sticky comment marker, score & baseline delta, Min-Cut 2-step hardening plan,
// native collapsible Mermaid Lethal Trifecta diagram, and top findings.
func RenderPRComment(res model.ScanResult, diffRep *diff.Report, lang i18n.Lang) string {
	var b strings.Builder
	b.WriteString("<!-- tricut-pr-security-review -->\n")

	status := "PASS"
	if res.Score < 65 || len(res.TrifectaPaths) > 0 || res.Summary.BySeverity["critical"] > 0 {
		status = "ACTION REQUIRED"
	} else if res.Score < 90 {
		status = "REVIEW"
	}
	if lang == i18n.LangZH {
		switch status {
		case "PASS":
			status = "通过"
		case "REVIEW":
			status = "建议复核"
		default:
			status = "需立即加固"
		}
	}

	fmt.Fprintf(&b, "## Tricut AI Agent & MCP Security Review — **%s** (`%d/100 · Grade %s`)\n\n", status, res.Score, res.Grade)

	// Executive Posture Metrics Table
	scoreCell := fmt.Sprintf("**%d/100 (%s)**", res.Score, res.Grade)
	chainCell := fmt.Sprintf("**%d**", len(res.TrifectaPaths))
	if diffRep != nil {
		sign := ""
		if diffRep.ScoreDelta > 0 {
			sign = "+"
		}
		scoreCell = fmt.Sprintf("**%d → %d** (`%s%d`)", diffRep.ScoreBefore, diffRep.ScoreAfter, sign, diffRep.ScoreDelta)
		chainCell = fmt.Sprintf("**%d → %d**", diffRep.TrifectaBefore, diffRep.TrifectaAfter)
	}

	b.WriteString(i18n.Pick(lang,
		"| Security Score | AI/MCP Assets | Findings (C / H / M) | Lethal Trifecta Chains | Min-Cut Actions |\n",
		"| 安全评分 | AI/MCP 资产 | 检出漏洞（严 / 高 / 中） | 致命三要素链 | 最小割动作 |\n"))
	b.WriteString("| :--- | :---: | :---: | :---: | :---: |\n")
	fmt.Fprintf(&b, "| %s | %d | %d (`%dC` / `%dH` / `%dM`) | %s | **%d** |\n\n",
		scoreCell,
		res.Summary.TotalAssets,
		res.Summary.TotalFindings,
		res.Summary.BySeverity["critical"],
		res.Summary.BySeverity["high"],
		res.Summary.BySeverity["medium"],
		chainCell,
		len(res.MinCutPlan.Actions),
	)

	// Baseline Diff Summary (if supplied)
	if diffRep != nil {
		fmt.Fprintf(&b, "> **%s:** `+%d` %s · `-%d` %s · `%d` %s\n\n",
			i18n.Pick(lang, "PR Regression Delta", "PR 增量变化"),
			len(diffRep.NewFindings),
			i18n.Pick(lang, "new finding(s)", "项新增风险"),
			len(diffRep.ResolvedFindings),
			i18n.Pick(lang, "resolved", "项已消除"),
			diffRep.UnchangedCount,
			i18n.Pick(lang, "unchanged", "项未变"),
		)
	}

	// Min-Cut Hardening Plan
	if len(res.MinCutPlan.Actions) > 0 {
		fmt.Fprintf(&b, "### %s\n\n", i18n.Pick(lang, "Min-Cut Optimal Hardening Plan", "最小割最优加固方案"))
		fmt.Fprintf(&b, "%s\n\n", i18n.Pick(lang,
			fmt.Sprintf("Sever **%d/%d** Lethal Trifecta chains with **%d minimal edit(s)** (projected score `%d → %d`):",
				res.MinCutPlan.BrokenPaths, res.MinCutPlan.TotalPaths, len(res.MinCutPlan.Actions), res.Score, res.MinCutPlan.ScoreAfter),
			fmt.Sprintf("仅需 **%d 处最小改动**即可斩断 **%d/%d** 条致命三要素链（预计评分 `%d → %d`）：",
				len(res.MinCutPlan.Actions), res.MinCutPlan.BrokenPaths, res.MinCutPlan.TotalPaths, res.Score, res.MinCutPlan.ScoreAfter),
		))
		for i, act := range res.MinCutPlan.Actions {
			title := i18n.Pick(lang, act.Title, act.TitleZH)
			fmt.Fprintf(&b, "%d. **%s** — `%s` *(cuts %d chain(s), cost=%d)*\n",
				i+1, title, filepath.Base(act.FilePath), act.PathsBroken, act.Cost)
		}
		b.WriteString("\n```bash\ntricut fix --repo . --apply   # rollback-safe snapshot auto-fix\n```\n\n")
	}

	// Highlighted Findings (prefer new PR regressions when baseline diff is present)
	displayFindings := res.Findings
	sectionTitle := i18n.Pick(lang, "Top Security Findings", "高优先级安全风险明细")
	if diffRep != nil && len(diffRep.NewFindings) > 0 {
		displayFindings = diffRep.NewFindings
		sectionTitle = i18n.Pick(lang, "Newly Introduced Findings in This PR", "本 PR 新增安全风险明细")
	}
	if len(displayFindings) > 0 {
		limit := len(displayFindings)
		if limit > 15 {
			limit = 15
		}
		fmt.Fprintf(&b, "<details open>\n<summary><strong>%s (%d)</strong></summary>\n\n", sectionTitle, len(displayFindings))
		b.WriteString(i18n.Pick(lang,
			"| Severity | Rule ID | OWASP ASI | Title | Location |\n| :--- | :--- | :--- | :--- | :--- |\n",
			"| 级别 | 规则 ID | OWASP ASI | 风险标题 | 文件定位 |\n| :--- | :--- | :--- | :--- | :--- |\n"))
		for _, f := range displayFindings[:limit] {
			asi := strings.Join(f.OWASPASI, ", ")
			if asi == "" {
				asi = "—"
			}
			loc := filepath.Base(f.FilePath)
			if f.Line > 0 {
				loc = fmt.Sprintf("%s:%d", loc, f.Line)
			}
			fmt.Fprintf(&b, "| `%s` | `%s` | %s | %s | `%s` |\n",
				i18n.SeverityLabel(lang, string(f.Severity)),
				f.RuleID,
				asi,
				strings.ReplaceAll(i18n.Pick(lang, f.Title, f.TitleZH), "|", "\\|"),
				loc,
			)
		}
		if len(displayFindings) > limit {
			fmt.Fprintf(&b, "\n*... and %d more finding(s). Open `tricut up` for interactive triage.*\n", len(displayFindings)-limit)
		}
		b.WriteString("\n</details>\n\n")
	}

	// Collapsible Mermaid 5-Tier Attack Graph
	if len(res.TrifectaPaths) > 0 {
		fmt.Fprintf(&b, "<details>\n<summary><strong>%s (%d)</strong></summary>\n\n```mermaid\n%s\n```\n\n</details>\n\n",
			i18n.Pick(lang, "Lethal Trifecta Capability Attack Graph (Mermaid)", "致命三要素五层能力攻击图（Mermaid）"),
			len(res.TrifectaPaths),
			strings.TrimSpace(RenderMermaid(res)),
		)
	}

	fmt.Fprintf(&b, "<sub>Generated by <strong>Tricut %s</strong> — Zero-dependency AI Agent &amp; MCP Security Auditor</sub>\n", res.ToolVersion)
	return b.String()
}
