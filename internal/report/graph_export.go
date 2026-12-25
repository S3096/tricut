package report

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

// RenderMermaid exports the 5-tier Capability Attack Graph as a GitHub-renderable
// Mermaid flowchart with Lethal Trifecta edges highlighted in red.
func RenderMermaid(res model.ScanResult) string {
	var b strings.Builder
	b.WriteString("flowchart LR\n")

	idMap := make(map[string]string, len(res.Graph.Nodes))
	for i, n := range res.Graph.Nodes {
		shortID := fmt.Sprintf("N%d", i+1)
		idMap[n.ID] = shortID
		label := strings.ReplaceAll(n.Label, `"`, `'`)
		b.WriteString(fmt.Sprintf("  %s[\"%s\"]:::%s\n", shortID, label, n.Layer))
	}

	hotEdges := make(map[string]bool)
	if len(res.TrifectaPaths) > 0 {
		for _, e := range res.TrifectaPaths[0].Edges {
			hotEdges[e.From+"->"+e.To] = true
		}
	}

	edgeIdx := 0
	var hotIndices []int
	for _, e := range res.Graph.Edges {
		from, ok1 := idMap[e.From]
		to, ok2 := idMap[e.To]
		if !ok1 || !ok2 {
			continue
		}
		rel := strings.ReplaceAll(e.Relation, `"`, `'`)
		b.WriteString(fmt.Sprintf("  %s -->|%s| %s\n", from, rel, to))
		if hotEdges[e.From+"->"+e.To] {
			hotIndices = append(hotIndices, edgeIdx)
		}
		edgeIdx++
	}

	b.WriteString("  classDef untrusted_source fill:#feefe3,stroke:#fa7b17,color:#b06000\n")
	b.WriteString("  classDef agent_host fill:#e8f0fe,stroke:#1a73e8,color:#174ea6\n")
	b.WriteString("  classDef tool_capability fill:#f3e8fd,stroke:#7627bb,color:#5b1f96\n")
	b.WriteString("  classDef sensitive_asset fill:#fef7e0,stroke:#f9ab00,color:#b06000\n")
	b.WriteString("  classDef exfil_sink fill:#fce8e6,stroke:#ea4335,color:#a50e0e\n")
	for _, idx := range hotIndices {
		b.WriteString(fmt.Sprintf("  linkStyle %d stroke:#ea4335,stroke-width:3px\n", idx))
	}
	return b.String()
}

// RenderDOT exports the Capability Attack Graph in Graphviz DOT syntax for academic papers and reports.
func RenderDOT(res model.ScanResult) string {
	var b strings.Builder
	b.WriteString("digraph TricutAttackGraph {\n")
	b.WriteString("  rankdir=LR;\n")
	b.WriteString("  node [shape=box, style=\"rounded,filled\", fontname=\"Helvetica\", fontsize=10];\n")

	colors := map[model.NodeLayer]string{
		model.LayerUntrustedSource: "#feefe3",
		model.LayerAgentHost:       "#e8f0fe",
		model.LayerToolCapability:  "#f3e8fd",
		model.LayerSensitiveAsset:  "#fef7e0",
		model.LayerExfilSink:       "#fce8e6",
	}
	idMap := make(map[string]string, len(res.Graph.Nodes))
	for i, n := range res.Graph.Nodes {
		sid := fmt.Sprintf("n%d", i+1)
		idMap[n.ID] = sid
		lbl := strings.ReplaceAll(n.Label, `"`, `\"`)
		fill := colors[n.Layer]
		if fill == "" {
			fill = "#f8f9fa"
		}
		b.WriteString(fmt.Sprintf("  %s [label=\"%s\", fillcolor=\"%s\"];\n", sid, lbl, fill))
	}
	for _, e := range res.Graph.Edges {
		from, ok1 := idMap[e.From]
		to, ok2 := idMap[e.To]
		if !ok1 || !ok2 {
			continue
		}
		b.WriteString(fmt.Sprintf("  %s -> %s [label=\"%s\"];\n", from, to, e.Relation))
	}
	b.WriteString("}\n")
	return b.String()
}

func xmlEsc(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}

// RenderGraphML exports the 5-tier Capability Attack Graph as standard GraphML 1.0 XML
// with Brandes betweenness centrality, blast radius, and Lethal Trifecta attributes
// compatible with Gephi, Cytoscape Desktop, yEd, and NetworkX.
func RenderGraphML(res model.ScanResult) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<graphml xmlns="http://graphml.graphdrawing.org/xmlns">` + "\n")
	b.WriteString(`  <key id="d_label" for="node" attr.name="label" attr.type="string"/>` + "\n")
	b.WriteString(`  <key id="d_layer" for="node" attr.name="layer" attr.type="string"/>` + "\n")
	b.WriteString(`  <key id="d_adapter" for="node" attr.name="adapter" attr.type="string"/>` + "\n")
	b.WriteString(`  <key id="d_risk" for="node" attr.name="risk_score" attr.type="double"/>` + "\n")
	b.WriteString(`  <key id="d_betweenness" for="node" attr.name="betweenness" attr.type="double"/>` + "\n")
	b.WriteString(`  <key id="d_blast" for="node" attr.name="blast_radius" attr.type="int"/>` + "\n")
	b.WriteString(`  <key id="d_rel" for="edge" attr.name="relation" attr.type="string"/>` + "\n")
	b.WriteString(`  <key id="d_hot" for="edge" attr.name="trifecta_hot" attr.type="boolean"/>` + "\n")
	b.WriteString(`  <graph id="TricutAttackGraph" edgedefault="directed">` + "\n")

	hotEdges := make(map[string]bool)
	for _, p := range res.TrifectaPaths {
		for _, e := range p.Edges {
			hotEdges[e.From+"->"+e.To] = true
		}
	}

	nodePresent := make(map[string]bool, len(res.Graph.Nodes))
	for _, n := range res.Graph.Nodes {
		nodePresent[n.ID] = true
		b.WriteString(fmt.Sprintf("    <node id=\"%s\">\n", xmlEsc(n.ID)))
		b.WriteString(fmt.Sprintf("      <data key=\"d_label\">%s</data>\n", xmlEsc(n.Label)))
		b.WriteString(fmt.Sprintf("      <data key=\"d_layer\">%s</data>\n", xmlEsc(string(n.Layer))))
		b.WriteString(fmt.Sprintf("      <data key=\"d_adapter\">%s</data>\n", xmlEsc(n.Adapter)))
		b.WriteString(fmt.Sprintf("      <data key=\"d_risk\">%.2f</data>\n", n.RiskScore))
		b.WriteString(fmt.Sprintf("      <data key=\"d_betweenness\">%.4f</data>\n", n.Betweenness))
		b.WriteString(fmt.Sprintf("      <data key=\"d_blast\">%d</data>\n", n.BlastRadius))
		b.WriteString("    </node>\n")
	}

	for i, e := range res.Graph.Edges {
		if !nodePresent[e.From] || !nodePresent[e.To] {
			continue
		}
		eid := e.ID
		if eid == "" {
			eid = fmt.Sprintf("e%d", i+1)
		}
		hot := "false"
		if hotEdges[e.From+"->"+e.To] {
			hot = "true"
		}
		b.WriteString(fmt.Sprintf("    <edge id=\"%s\" source=\"%s\" target=\"%s\">\n", xmlEsc(eid), xmlEsc(e.From), xmlEsc(e.To)))
		b.WriteString(fmt.Sprintf("      <data key=\"d_rel\">%s</data>\n", xmlEsc(e.Relation)))
		b.WriteString(fmt.Sprintf("      <data key=\"d_hot\">%s</data>\n", hot))
		b.WriteString("    </edge>\n")
	}

	b.WriteString("  </graph>\n</graphml>\n")
	return b.String()
}

// RenderCytoscapeJSON exports the attack graph in standard Cytoscape.js JSON elements schema
// enriched with choke-point flags, Brandes centrality, blast radius, and Lethal Trifecta annotations.
func RenderCytoscapeJSON(res model.ScanResult) ([]byte, error) {
	chokeSet := make(map[string]float64, len(res.Graph.Metrics.ChokePoints))
	for _, cp := range res.Graph.Metrics.ChokePoints {
		chokeSet[cp.NodeID] = cp.ChokeScore
	}
	hotEdges := make(map[string]bool)
	for _, p := range res.TrifectaPaths {
		for _, e := range p.Edges {
			hotEdges[e.From+"->"+e.To] = true
		}
	}

	nodes := make([]map[string]any, 0, len(res.Graph.Nodes))
	nodePresent := make(map[string]bool, len(res.Graph.Nodes))
	for _, n := range res.Graph.Nodes {
		nodePresent[n.ID] = true
		chokeScore, isChoke := chokeSet[n.ID]
		nodes = append(nodes, map[string]any{
			"data": map[string]any{
				"id":             n.ID,
				"label":          n.Label,
				"layer":          string(n.Layer),
				"adapter":        n.Adapter,
				"file_path":      n.FilePath,
				"risk_score":     n.RiskScore,
				"betweenness":    n.Betweenness,
				"blast_radius":   n.BlastRadius,
				"is_choke_point": isChoke,
				"choke_score":    chokeScore,
			},
		})
	}

	edges := make([]map[string]any, 0, len(res.Graph.Edges))
	for i, e := range res.Graph.Edges {
		if !nodePresent[e.From] || !nodePresent[e.To] {
			continue
		}
		eid := e.ID
		if eid == "" {
			eid = fmt.Sprintf("e%d", i+1)
		}
		edges = append(edges, map[string]any{
			"data": map[string]any{
				"id":           eid,
				"source":       e.From,
				"target":       e.To,
				"relation":     e.Relation,
				"trifecta_hot": hotEdges[e.From+"->"+e.To],
			},
		})
	}

	doc := map[string]any{
		"format":  "cytoscape.js",
		"tool":    res.Tool,
		"version": res.ToolVersion,
		"metrics": res.Graph.Metrics,
		"elements": map[string]any{
			"nodes": nodes,
			"edges": edges,
		},
	}
	return json.MarshalIndent(doc, "", "  ")
}
