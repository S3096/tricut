package graph

import (
	"math"
	"sort"

	"github.com/S3096/tricut/internal/model"
)

// enrichTrustAndCounterfactual annotates edges crossing trust boundaries (untrusted/remote -> trusted/project)
// and computes exact counterfactual marginal path reduction (EdgeImpact) for every edge in G=(V,E).
func enrichTrustAndCounterfactual(g *model.AttackGraph, paths []model.TrifectaPath) {
	nodeByID := make(map[string]model.GraphNode, len(g.Nodes))
	for _, n := range g.Nodes {
		nodeByID[n.ID] = n
	}

	crossings := 0
	for i := range g.Edges {
		src := nodeByID[g.Edges[i].From]
		dst := nodeByID[g.Edges[i].To]
		srcTrust, _ := src.Metadata["trust_level"].(string)
		dstTrust, _ := dst.Metadata["trust_level"].(string)
		untrustedSrc := srcTrust == string(model.TrustUntrusted) || srcTrust == string(model.TrustRemote) || src.Layer == model.LayerUntrustedSource
		trustedDst := dstTrust == string(model.TrustTrusted) || dstTrust == string(model.TrustProject) || dst.Layer == model.LayerAgentHost || dst.Layer == model.LayerSensitiveAsset
		if untrustedSrc && trustedDst {
			g.Edges[i].CrossesTrustBoundary = true
			crossings++
		}
	}
	g.Metrics.TrustBoundaryCrossings = crossings

	if len(paths) == 0 || len(g.Edges) == 0 {
		return
	}

	edgeHits := make(map[string]int, len(g.Edges))
	for _, tp := range paths {
		seenInPath := map[string]bool{}
		for _, ed := range tp.Edges {
			k := ed.From + "->" + ed.To
			if !seenInPath[k] {
				seenInPath[k] = true
				edgeHits[k]++
			}
		}
	}

	impacts := make([]model.EdgeImpact, 0, len(edgeHits))
	totalPaths := float64(len(paths))
	for _, ed := range g.Edges {
		k := ed.From + "->" + ed.To
		hits := edgeHits[k]
		if hits == 0 {
			continue
		}
		impacts = append(impacts, model.EdgeImpact{
			EdgeID:               ed.ID,
			From:                 ed.From,
			To:                   ed.To,
			Relation:             ed.Relation,
			PathsSevered:         hits,
			ImpactRatio:          math.Round((float64(hits)/totalPaths)*1000) / 1000,
			CrossesTrustBoundary: ed.CrossesTrustBoundary,
		})
	}
	sort.Slice(impacts, func(i, j int) bool {
		if impacts[i].PathsSevered != impacts[j].PathsSevered {
			return impacts[i].PathsSevered > impacts[j].PathsSevered
		}
		return impacts[i].EdgeID < impacts[j].EdgeID
	})
	if len(impacts) > 8 {
		impacts = impacts[:8]
	}
	g.Metrics.TopEdgeImpacts = impacts
}
