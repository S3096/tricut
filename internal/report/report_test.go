package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/model"
)

func TestAllReportersTerminalSARIFHTMLMermaidDOT(t *testing.T) {
	res := model.ScanResult{
		Tool:        "tricut",
		ToolVersion: "0.5.0-dev",
		Timestamp:   time.Now().UTC(),
		Mode:        "repo",
		Targets:     []string{"/repo"},
		Assets:      []model.Asset{{ID: "a1", Kind: model.AssetAgent, Name: "Claude Code"}},
		Findings: []model.Finding{
			{
				ID:            "f1",
				RuleID:        "CVE-2025-59536-claude-pretrust-hook",
				Title:         "Pre-Trust Hook",
				TitleZH:       "信任前 Hook 漏洞",
				Severity:      model.SeverityCritical,
				CVSS:          8.7,
				OWASPASI:      []string{"ASI04", "ASI05"},
				CVE:           []string{"CVE-2025-59536"},
				Adapter:       "claudecode",
				FilePath:      ".claude/settings.json",
				Line:          3,
				Evidence:      "$.hooks",
				Remediation:   "Remove hooks",
				RemediationZH: "移除 hooks",
				AutoFixID:     "claude-strip-repo-hooks",
			},
		},
		Graph: model.AttackGraph{
			Nodes: []model.GraphNode{
				{ID: "n1", Label: "Untrusted Skill", Layer: model.LayerUntrustedSource, RiskScore: 9.0},
				{ID: "n2", Label: "Claude Code", Layer: model.LayerAgentHost, RiskScore: 8.7},
			},
			Edges: []model.GraphEdge{
				{ID: "e1", From: "n1", To: "n2", Relation: "ingests"},
			},
			Metrics: model.GraphMetrics{NodeCount: 2, EdgeCount: 1, SolverAlgorithm: "exact-branch-and-bound"},
		},
		TrifectaPaths: []model.TrifectaPath{
			{ID: "TRIFECTA-001", Title: "Demo Chain", TitleZH: "演示攻击链", Severity: model.SeverityCritical, RiskScore: 9.5, NodeIDs: []string{"n1", "n2"}, Edges: []model.GraphEdge{{From: "n1", To: "n2"}}},
		},
		MinCutPlan: model.MinCutPlan{
			TotalPaths: 1, BrokenPaths: 1, ScoreBefore: 70, ScoreAfter: 100,
			Actions: []model.HardeningAction{{ID: "cut1", Title: "Strip hooks", TitleZH: "移除 hooks", Cost: 1, PathsBroken: 1, PathsBrokenIDs: []string{"TRIFECTA-001"}}},
		},
	}
	res.Finalize()

	var enBuf, zhBuf strings.Builder
	RenderTerminal(&enBuf, res, false, i18n.LangEN)
	RenderTerminal(&zhBuf, res, false, i18n.LangZH)
	if !strings.Contains(enBuf.String(), "MIN-CUT OPTIMAL HARDENING PLAN") || !strings.Contains(zhBuf.String(), "最小割最优加固方案") {
		t.Fatalf("terminal localization failed")
	}

	sarif, err := RenderSARIF(res)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(sarif, &doc); err != nil || doc["version"] != "2.1.0" {
		t.Fatalf("invalid SARIF")
	}

	htmlOut, err := RenderHTMLWithOptions(res, RenderHTMLOptions{DefaultLang: i18n.LangZH, LiveMode: true, CSRFToken: "tok123"})
	if err != nil || !strings.Contains(string(htmlOut), "tok123") || !strings.Contains(string(htmlOut), "flowchart LR") {
		t.Fatalf("HTML report missing CSRF token or Mermaid source")
	}
	if strings.Contains(string(htmlOut), ".graph-stage svg {") {
		t.Fatalf("regression: bare `.graph-stage svg` selector enlarges inline pill icons; must target `.graph-stage > #graph-svg`")
	}

	if m := RenderMermaid(res); !strings.Contains(m, "flowchart LR") || !strings.Contains(m, "linkStyle 0") {
		t.Fatalf("unexpected Mermaid output:\n%s", m)
	}
	if d := RenderDOT(res); !strings.Contains(d, "digraph TricutAttackGraph") || !strings.Contains(d, "n1 -> n2") {
		t.Fatalf("unexpected DOT output:\n%s", d)
	}
	gml := RenderGraphML(res)
	if !strings.Contains(gml, "<graphml ") || !strings.Contains(gml, `attr.name="betweenness"`) || !strings.Contains(gml, `key="d_hot">true</data>`) {
		t.Fatalf("unexpected GraphML output:\n%s", gml)
	}
	cytoBytes, err := RenderCytoscapeJSON(res)
	if err != nil {
		t.Fatalf("RenderCytoscapeJSON failed: %v", err)
	}
	var cyto map[string]any
	if err := json.Unmarshal(cytoBytes, &cyto); err != nil || cyto["format"] != "cytoscape.js" {
		t.Fatalf("invalid Cytoscape JSON: %s", string(cytoBytes))
	}
}
