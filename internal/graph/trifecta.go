package graph

import (
	"fmt"
	"sort"

	"github.com/S3096/tricut/internal/model"
)

const maxTrifectaPaths = 40

// findTrifectaPaths discovers concrete Lethal Trifecta attack chains:
// Untrusted Source (Leg 1) -> Agent Context -> Private Data Tool -> Sensitive Asset (Leg 2)
//                                          \-> Exfiltration Tool -> External Sink (Leg 3)
// It explicitly surfaces cross-tool combinations invisible to flat single-file scanners.
func findTrifectaPaths(g model.AttackGraph, _ map[string]actionMeta) []model.TrifectaPath {
	nodeMap := make(map[string]model.GraphNode, len(g.Nodes))
	for _, n := range g.Nodes {
		nodeMap[n.ID] = n
	}

	inEdgesByAgent := make(map[string][]model.GraphEdge)
	toolEdgesByAgent := make(map[string][]model.GraphEdge)
	privEdgesByTool := make(map[string][]model.GraphEdge)
	exfilEdgesByTool := make(map[string][]model.GraphEdge)

	for _, e := range g.Edges {
		switch e.Relation {
		case "ingests":
			inEdgesByAgent[e.To] = append(inEdgesByAgent[e.To], e)
		case "invokes":
			toolEdgesByAgent[e.From] = append(toolEdgesByAgent[e.From], e)
		case "accesses":
			privEdgesByTool[e.From] = append(privEdgesByTool[e.From], e)
		case "exfiltrates":
			exfilEdgesByTool[e.From] = append(exfilEdgesByTool[e.From], e)
		}
	}

	var paths []model.TrifectaPath
	seenSig := make(map[string]bool)

	for _, agent := range g.Nodes {
		if agent.Layer != model.LayerAgentHost {
			continue
		}

		untrustedEdges := inEdgesByAgent[agent.ID]
		toolEdges := toolEdgesByAgent[agent.ID]
		if len(untrustedEdges) == 0 || len(toolEdges) == 0 {
			continue
		}

		type privLeg struct {
			invoke model.GraphEdge
			access model.GraphEdge
		}
		type exfilLeg struct {
			invoke model.GraphEdge
			exfil  model.GraphEdge
		}

		var privLegs []privLeg
		var exfilLegs []exfilLeg

		for _, te := range toolEdges {
			for _, pe := range privEdgesByTool[te.To] {
				privLegs = append(privLegs, privLeg{invoke: te, access: pe})
			}
			for _, ee := range exfilEdgesByTool[te.To] {
				exfilLegs = append(exfilLegs, exfilLeg{invoke: te, exfil: ee})
			}
		}
		if len(privLegs) == 0 || len(exfilLegs) == 0 {
			continue
		}

		// Pre-sort inputs & legs by descending risk score so massive monorepos never explode
		// combinatorially (O(U*P*E)) when only top-40 (max 5 per source) paths are ever kept.
		sort.SliceStable(untrustedEdges, func(i, j int) bool {
			ri, rj := nodeMap[untrustedEdges[i].From].RiskScore, nodeMap[untrustedEdges[j].From].RiskScore
			if ri != rj {
				return ri > rj
			}
			return untrustedEdges[i].From < untrustedEdges[j].From
		})
		sort.SliceStable(privLegs, func(i, j int) bool {
			ri, rj := nodeMap[privLegs[i].invoke.To].RiskScore, nodeMap[privLegs[j].invoke.To].RiskScore
			if ri != rj {
				return ri > rj
			}
			if privLegs[i].invoke.To != privLegs[j].invoke.To {
				return privLegs[i].invoke.To < privLegs[j].invoke.To
			}
			return privLegs[i].access.To < privLegs[j].access.To
		})
		sort.SliceStable(exfilLegs, func(i, j int) bool {
			ri, rj := nodeMap[exfilLegs[i].invoke.To].RiskScore, nodeMap[exfilLegs[j].invoke.To].RiskScore
			if ri != rj {
				return ri > rj
			}
			if exfilLegs[i].invoke.To != exfilLegs[j].invoke.To {
				return exfilLegs[i].invoke.To < exfilLegs[j].invoke.To
			}
			return exfilLegs[i].exfil.To < exfilLegs[j].exfil.To
		})

		const (
			maxSourcesPerAgent = 48
			maxLegsPerKind     = 16
			maxPerSourceCand   = 10
		)
		if len(untrustedEdges) > maxSourcesPerAgent {
			untrustedEdges = untrustedEdges[:maxSourcesPerAgent]
		}
		if len(privLegs) > maxLegsPerKind {
			privLegs = privLegs[:maxLegsPerKind]
		}
		if len(exfilLegs) > maxLegsPerKind {
			exfilLegs = exfilLegs[:maxLegsPerKind]
		}

		for _, ue := range untrustedEdges {
			srcNode := nodeMap[ue.From]
			srcFound := 0
			for _, pl := range privLegs {
				if srcFound >= maxPerSourceCand {
					break
				}
				privTool := nodeMap[pl.invoke.To]
				sensNode := nodeMap[pl.access.To]
				for _, el := range exfilLegs {
					if srcFound >= maxPerSourceCand {
						break
					}
					exfilTool := nodeMap[el.invoke.To]
					sinkNode := nodeMap[el.exfil.To]

					sig := fmt.Sprintf("%s|%s|%s|%s|%s", ue.From, agent.ID, pl.invoke.To, el.invoke.To, el.exfil.To)
					if seenSig[sig] {
						continue
					}
					seenSig[sig] = true
					srcFound++

					crossTool := pl.invoke.To != el.invoke.To
					risk := (srcNode.RiskScore + privTool.RiskScore + exfilTool.RiskScore) / 3.0
					if crossTool {
						risk += 0.6 // Cross-tool composition elevates stealth & blast radius
					}
					if risk > 10.0 {
						risk = 10.0
					}

					sev := model.SeverityHigh
					if risk >= 8.0 || crossTool {
						sev = model.SeverityCritical
					}

					chainEdges := []model.GraphEdge{ue, pl.invoke, pl.access}
					nodeIDs := []string{ue.From, agent.ID, pl.invoke.To, pl.access.To}
					if el.invoke.To != pl.invoke.To {
						chainEdges = append(chainEdges, el.invoke)
						nodeIDs = append(nodeIDs, el.invoke.To)
					}
					chainEdges = append(chainEdges, el.exfil)
					nodeIDs = append(nodeIDs, el.exfil.To)

					cutSet := map[string]bool{}
					for _, ce := range chainEdges {
						if ce.FixActionID != "" {
							cutSet[ce.FixActionID] = true
						}
					}
					cuts := make([]string, 0, len(cutSet))
					for cid := range cutSet {
						cuts = append(cuts, cid)
					}
					sort.Strings(cuts)

					modeTag := "Single-Tool"
					modeTagZH := "单工具致命三角"
					if crossTool {
						modeTag = "Cross-Tool"
						modeTagZH = "跨工具复合致命三角"
					}

					paths = append(paths, model.TrifectaPath{
						ID:        fmt.Sprintf("TRIFECTA-%03d", len(paths)+1),
						Title:     fmt.Sprintf("[%s Lethal Trifecta] %s -> %s -> %s", modeTag, srcNode.Label, sensNode.Label, sinkNode.Label),
						TitleZH:   fmt.Sprintf("[%s] %s -> %s -> %s", modeTagZH, srcNode.Label, sensNode.Label, sinkNode.Label),
						AgentID:   agent.ID,
						AgentName: agent.Label,
						Severity:  sev,
						RiskScore: round1(risk),
						CrossTool: crossTool,
						NodeIDs:   nodeIDs,
						Edges:     chainEdges,
						Summary: fmt.Sprintf(
							"Untrusted input via %s can hijack %s context, read %s through %s, and exfiltrate via %s (%s).",
							srcNode.Label, agent.Label, sensNode.Label, privTool.Label, exfilTool.Label, sinkNode.Label,
						),
						SummaryZH: fmt.Sprintf(
							"经由 %s 进入的不可信输入可劫持 %s 上下文，通过 %s 读取敏感资产 %s，并借助 %s 外泄至 %s。",
							srcNode.Label, agent.Label, privTool.Label, sensNode.Label, exfilTool.Label, sinkNode.Label,
						),
						CuttableActions: cuts,
					})
				}
			}
		}
	}

	// Sort highest risk first, then diversify so no single noisy source monopolizes the top-40 cap.
	sort.SliceStable(paths, func(i, j int) bool {
		if paths[i].RiskScore != paths[j].RiskScore {
			return paths[i].RiskScore > paths[j].RiskScore
		}
		if paths[i].CrossTool != paths[j].CrossTool {
			return paths[i].CrossTool
		}
		return paths[i].Title < paths[j].Title
	})
	perSource := make(map[string]int)
	diversified := make([]model.TrifectaPath, 0, minInt(len(paths), maxTrifectaPaths))
	for _, p := range paths {
		srcKey := p.AgentID
		if len(p.NodeIDs) > 0 {
			srcKey = p.AgentID + "|" + p.NodeIDs[0]
		}
		if perSource[srcKey] >= 5 {
			continue
		}
		perSource[srcKey]++
		diversified = append(diversified, p)
		if len(diversified) >= maxTrifectaPaths {
			break
		}
	}
	paths = diversified
	for i := range paths {
		paths[i].ID = fmt.Sprintf("TRIFECTA-%03d", i+1)
	}

	return paths
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func round1(v float64) float64 {
	return float64(int(v*10+0.5)) / 10.0
}
