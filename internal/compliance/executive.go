package compliance

import (
	"fmt"
	"strings"

	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/model"
)

// RenderExecutiveBoardReport generates a concise CISO / Executive Board Markdown brief
// summarizing security posture, Min-Cut Remediation ROI, Top Choke Points, and 6-Framework Compliance.
func RenderExecutiveBoardReport(res model.ScanResult, lang i18n.Lang) string {
	rep := Evaluate(res, "all")
	var b strings.Builder

	if lang == i18n.LangZH {
		b.WriteString("# Tricut AI 智能体安全态势与合规管理层简报\n\n")
		b.WriteString(fmt.Sprintf("- **综合安全评分**：**%d/100（%s 级）**\n", res.Score, res.Grade))
		b.WriteString(fmt.Sprintf("- **攻击面规模**：发现 **%d** 项跨生态 AI/MCP 资产，检出 **%d** 条风险（严重 %d / 高危 %d），**%d** 条跨工具致命三角窃密链\n",
			res.Summary.TotalAssets, res.Summary.TotalFindings,
			res.Summary.BySeverity["critical"], res.Summary.BySeverity["high"],
			res.Summary.TrifectaPathCount))
		if res.MinCutPlan.ROI.CompressionRatio > 0 {
			b.WriteString(fmt.Sprintf("- **最小割加固投资回报率（ROI）**：仅需 **%d** 处最小配置改动即可斩断 **%d/%d** 条复合攻击链（**%.1f:1 降噪压缩**，较逐条修复节省 **%.1f%%** 工程量，预计安全分提升 **+%d 分**）\n",
				res.MinCutPlan.ROI.MinCutEdits, res.MinCutPlan.BrokenPaths, res.MinCutPlan.TotalPaths,
				res.MinCutPlan.ROI.CompressionRatio, res.MinCutPlan.ROI.EffortSavedPct, res.MinCutPlan.ROI.ScoreGain))
		}
		b.WriteString("\n## 六大国际与国内合规框架评估总览\n\n")
		b.WriteString("| 合规框架 | 通过控制项 | 合规得分 | 状态 |\n| :--- | :---: | :---: | :---: |\n")
		for _, fw := range rep.Frameworks {
			st := "合规达标"
			if fw.ScorePct < 100 {
				st = "待整改"
			}
			b.WriteString(fmt.Sprintf("| %s | %d / %d | **%d%%** | %s |\n", fw.NameZH, fw.Passed, fw.Total, fw.ScorePct, st))
		}
		if len(res.Graph.Metrics.ChokePoints) > 0 {
			b.WriteString("\n## 攻击图关键咽喉瓶颈（Top Choke Points）\n\n")
			for i, cp := range res.Graph.Metrics.ChokePoints {
				b.WriteString(fmt.Sprintf("%d. **%s**（介数中心性 `%.3f` · 覆盖 %d 条攻击链 · 爆炸半径 %d · 瓶颈分 %.0f）\n",
					i+1, cp.Label, cp.Betweenness, cp.PathsCovered, cp.BlastRadius, cp.ChokeScore))
			}
		}
		return b.String()
	}

	b.WriteString("# Tricut AI Agent Security Posture & Compliance Executive Brief\n\n")
	b.WriteString(fmt.Sprintf("- **Overall Security Score**: **%d/100 (Grade %s)**\n", res.Score, res.Grade))
	b.WriteString(fmt.Sprintf("- **Attack Surface**: **%d** discovered AI/MCP assets, **%d** findings (%d Critical / %d High), **%d** cross-tool Lethal Trifecta chains\n",
		res.Summary.TotalAssets, res.Summary.TotalFindings,
		res.Summary.BySeverity["critical"], res.Summary.BySeverity["high"],
		res.Summary.TrifectaPathCount))
	if res.MinCutPlan.ROI.CompressionRatio > 0 {
		b.WriteString(fmt.Sprintf("- **Min-Cut Remediation ROI**: **%d** minimal edits sever **%d/%d** composite attack chains (**%.1f:1 compression**, **%.1f%%** engineering effort saved vs. naive remediation, projected **+%d** score lift)\n",
			res.MinCutPlan.ROI.MinCutEdits, res.MinCutPlan.BrokenPaths, res.MinCutPlan.TotalPaths,
			res.MinCutPlan.ROI.CompressionRatio, res.MinCutPlan.ROI.EffortSavedPct, res.MinCutPlan.ROI.ScoreGain))
	}
	b.WriteString("\n## Six-Framework Governance & Compliance Scorecard\n\n")
	b.WriteString("| Framework | Controls Passed | Score | Status |\n| :--- | :---: | :---: | :---: |\n")
	for _, fw := range rep.Frameworks {
		st := "PASS"
		if fw.ScorePct < 100 {
			st = "ACTION REQUIRED"
		}
		b.WriteString(fmt.Sprintf("| %s | %d / %d | **%d%%** | %s |\n", fw.Name, fw.Passed, fw.Total, fw.ScorePct, st))
	}
	if len(res.Graph.Metrics.ChokePoints) > 0 {
		b.WriteString("\n## Top Structural Attack-Graph Choke Points\n\n")
		for i, cp := range res.Graph.Metrics.ChokePoints {
			b.WriteString(fmt.Sprintf("%d. **%s** (betweenness `%.3f` · covers %d chain(s) · blast radius %d · choke score %.0f)\n",
				i+1, cp.Label, cp.Betweenness, cp.PathsCovered, cp.BlastRadius, cp.ChokeScore))
		}
	}
	return b.String()
}
