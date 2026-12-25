package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/model"
)

const (
	ansiReset  = "\033[0m"
	ansiBold   = "\033[1m"
	ansiDim    = "\033[2m"
	ansiRed    = "\033[31m"
	ansiGreen  = "\033[32m"
	ansiYellow = "\033[33m"
	ansiBlue   = "\033[34m"
	ansiMag    = "\033[35m"
	ansiCyan   = "\033[36m"
)

// RenderTerminal writes a crisp, bilingual (EN/ZH) security scorecard, Lethal Trifecta
// attack-path summary, and Min-Cut optimal hardening plan to w.
func RenderTerminal(w io.Writer, res model.ScanResult, color bool, lang i18n.Lang) {
	c := func(code, s string) string {
		if !color {
			return s
		}
		return code + s + ansiReset
	}
	t := func(en, zh string) string { return i18n.Pick(lang, en, zh) }

	scoreColor := ansiGreen
	switch {
	case res.Score < 50:
		scoreColor = ansiRed
	case res.Score < 80:
		scoreColor = ansiYellow
	}

	fmt.Fprintln(w)
	fmt.Fprintf(w, "%s  %s\n",
		c(ansiBold+ansiCyan, "TRICUT"),
		c(ansiDim, fmt.Sprintf("v%s — %s", res.ToolVersion,
			t("AI Agent & MCP Full-Stack Security Auditor", "AI Agent 与 MCP 全栈安全体检及最小割加固引擎"))),
	)
	fmt.Fprintln(w, strings.Repeat("─", 80))

	bar := scoreBar(res.Score, 24)
	fmt.Fprintf(w, "  %-16s : %s  %s  (%s %s)\n",
		t("Security Score", "安全健康评分"),
		c(ansiBold+scoreColor, fmt.Sprintf("%d/100", res.Score)),
		c(scoreColor, bar),
		t("Grade", "评级"),
		c(ansiBold+scoreColor, res.Grade),
	)
	fmt.Fprintf(w, "  %s : %d   %s : %d   %s : %s   %s : %dms\n",
		t("Scanned Assets", "发现资产"), res.Summary.TotalAssets,
		t("Findings", "检出风险"), res.Summary.TotalFindings,
		t("Lethal Trifecta Chains", "致命三角攻击链"), c(ansiBold+ansiRed, fmt.Sprintf("%d", res.Summary.TrifectaPathCount)),
		t("Elapsed", "耗时"), res.DurationMS,
	)
	fmt.Fprintf(w, "  %s : %s %d  |  %s %d  |  %s %d  |  %s %d\n",
		t("Severity Split", "风险等级分布"),
		c(ansiBold+ansiRed, i18n.SeverityLabel(lang, "critical")), res.Summary.BySeverity["critical"],
		c(ansiRed, i18n.SeverityLabel(lang, "high")), res.Summary.BySeverity["high"],
		c(ansiYellow, i18n.SeverityLabel(lang, "medium")), res.Summary.BySeverity["medium"],
		c(ansiBlue, i18n.SeverityLabel(lang, "low")), res.Summary.BySeverity["low"],
	)
	fmt.Fprintln(w, strings.Repeat("─", 80))

	if len(res.Warnings) > 0 {
		fmt.Fprintf(w, "\n  %s %s\n",
			c(ansiBold+ansiYellow, fmt.Sprintf("[WARN: %d]", len(res.Warnings))),
			t("Scan integrity warnings (malformed configs / traversal anomalies):", "扫描完整性警告（损坏配置或目录遍历异常）："),
		)
		for _, warn := range res.Warnings {
			fmt.Fprintf(w, "    • [%s] %s\n", warn.Code, i18n.Pick(lang, warn.Message, warn.MessageZH))
		}
	}

	if len(res.Findings) == 0 {
		fmt.Fprintf(w, "\n  %s %s\n",
			c(ansiBold+ansiGreen, "[PASS]"),
			t("No security findings detected across discovered AI agent configurations.",
				"未在已发现的 AI 智能体、MCP 与工作流配置中检出安全隐患。"),
		)
	} else {
		fmt.Fprintf(w, "\n%s\n", c(ansiBold, t("FINDINGS (OWASP Agentic Top 10 & CVE Audit)", "安全风险详情（OWASP Agentic Top 10 与 CVE 审计）")))
		for i, f := range res.Findings {
			sevColor := severityANSI(f.Severity)
			tag := fmt.Sprintf("[%s]", i18n.SeverityLabel(lang, string(f.Severity)))
			metaParts := []string{f.RuleID}
			if len(f.CVE) > 0 {
				metaParts = append(metaParts, strings.Join(f.CVE, ","))
			}
			if len(f.OWASPASI) > 0 {
				metaParts = append(metaParts, "OWASP:"+strings.Join(f.OWASPASI, "/"))
			}
			title := i18n.Pick(lang, f.Title, f.TitleZH)
			rem := i18n.Pick(lang, f.Remediation, f.RemediationZH)

			fmt.Fprintf(w, "  %2d. %s %s %s\n",
				i+1,
				c(ansiBold+sevColor, fmt.Sprintf("%-10s", tag)),
				c(ansiBold, title),
				c(ansiDim, "("+strings.Join(metaParts, " | ")+")"),
			)
			loc := f.FilePath
			if f.Line > 0 {
				loc = fmt.Sprintf("%s:%d", f.FilePath, f.Line)
			}
			fmt.Fprintf(w, "      %s : %s\n", t("Location", "定位路径"), c(ansiCyan, loc))
			if f.Evidence != "" {
				fmt.Fprintf(w, "      %s : %s\n", t("Evidence", "命中证据"), c(ansiDim, f.Evidence))
			}
			if rem != "" {
				autoTag := ""
				if f.AutoFixID != "" {
					autoTag = c(ansiGreen, t(" [auto-fixable via --fix]", " [支持 --fix 一键加固]"))
				}
				fmt.Fprintf(w, "      %s : %s%s\n", t("Fix     ", "修复建议"), rem, autoTag)
			}
		}
	}

	if len(res.TrifectaPaths) > 0 {
		fmt.Fprintf(w, "\n%s\n", c(ansiBold+ansiMag, fmt.Sprintf(
			t("LETHAL TRIFECTA COMPOSITE ATTACK CHAINS (%d detected)", "致命三角复合攻击链分析（共检出 %d 条）"),
			len(res.TrifectaPaths),
		)))
		limit := len(res.TrifectaPaths)
		if limit > 8 {
			limit = 8
		}
		for i := 0; i < limit; i++ {
			p := res.TrifectaPaths[i]
			fmt.Fprintf(w, "  %s %s (%s %.1f/10)\n",
				c(ansiBold+ansiRed, p.ID),
				c(ansiBold, i18n.Pick(lang, p.Title, p.TitleZH)),
				t("Risk", "风险分"),
				p.RiskScore,
			)
			fmt.Fprintf(w, "      %s\n", c(ansiDim, i18n.Pick(lang, p.Summary, p.SummaryZH)))
		}
		if len(res.TrifectaPaths) > limit {
			fmt.Fprintf(w, "  %s\n", c(ansiDim, fmt.Sprintf(
				t("... and %d more chains (open --html report.html or run `tricut ui` to explore interactively)",
					"... 其余 %d 条攻击链请打开 --html report.html 或运行 `tricut ui` 进行可视化交互排查"),
				len(res.TrifectaPaths)-limit,
			)))
		}
	}

	if len(res.MinCutPlan.Actions) > 0 {
		p := res.MinCutPlan
		fmt.Fprintf(w, "\n%s\n", c(ansiBold+ansiGreen, t("MIN-CUT OPTIMAL HARDENING PLAN", "最小割最优加固方案 (Min-Cut Solver)")))
		fmt.Fprintf(w, t(
			"  Cut %s/%d Lethal Trifecta chains with %d minimal change(s) (projected score: %s -> %s)\n",
			"  仅需执行以下 %d 项最小代价改动，即可一次性斩断 %s/%d 条致命三角攻击链（预计评分：%s -> %s）\n",
		),
			// Keep arg order consistent per language
			func() any {
				if lang == i18n.LangZH {
					return len(p.Actions)
				}
				return c(ansiBold+ansiGreen, fmt.Sprintf("%d", p.BrokenPaths))
			}(),
			func() any {
				if lang == i18n.LangZH {
					return c(ansiBold+ansiGreen, fmt.Sprintf("%d", p.BrokenPaths))
				}
				return p.TotalPaths
			}(),
			func() any {
				if lang == i18n.LangZH {
					return p.TotalPaths
				}
				return len(p.Actions)
			}(),
			c(ansiRed, fmt.Sprintf("%d", p.ScoreBefore)),
			c(ansiBold+ansiGreen, fmt.Sprintf("%d", p.ScoreAfter)),
		)
		for i, a := range p.Actions {
			auto := ""
			if a.AutoFixID != "" {
				auto = c(ansiGreen, t(" [tricut fix]", " [支持 tricut fix]"))
			}
			fmt.Fprintf(w, "  %d. %s (%s %d, %s=%d)%s\n",
				i+1,
				i18n.Pick(lang, a.Title, a.TitleZH),
				t("cuts", "可斩断攻击链"), a.PathsBroken,
				t("cost", "改动代价"), a.Cost,
				auto,
			)
			if a.FilePath != "" {
				fmt.Fprintf(w, "     %s: %s\n", t("Target", "目标文件"), c(ansiCyan, a.FilePath))
			}
		}
	}

	fmt.Fprintln(w)
}

func severityANSI(s model.Severity) string {
	switch s {
	case model.SeverityCritical, model.SeverityHigh:
		return ansiRed
	case model.SeverityMedium:
		return ansiYellow
	case model.SeverityLow:
		return ansiBlue
	default:
		return ansiDim
	}
}

func scoreBar(score, width int) string {
	filled := (score * width) / 100
	if filled < 0 {
		filled = 0
	}
	if filled > width {
		filled = width
	}
	return "[" + strings.Repeat("█", filled) + strings.Repeat("░", width-filled) + "]"
}
