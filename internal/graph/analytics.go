package graph

import (
	"math"
	"sort"

	"github.com/S3096/tricut/internal/model"
)

// enrichGraphAnalytics computes exact Brandes directed betweenness centrality,
// per-node downstream blast radius, and top structural choke-points on G=(V,E).
func enrichGraphAnalytics(g *model.AttackGraph, paths []model.TrifectaPath) {
	n := len(g.Nodes)
	if n == 0 {
		return
	}

	adj := make(map[string][]string, n)
	nodeSet := make(map[string]bool, n)
	for _, nd := range g.Nodes {
		nodeSet[nd.ID] = true
	}
	for _, ed := range g.Edges {
		if nodeSet[ed.From] && nodeSet[ed.To] && ed.From != ed.To {
			adj[ed.From] = append(adj[ed.From], ed.To)
		}
	}

	// 1. Exact Brandes algorithm for unweighted directed graphs O(|V||E|).
	cb := make(map[string]float64, n)
	for _, sNode := range g.Nodes {
		s := sNode.ID
		var stack []string
		pred := make(map[string][]string, n)
		sigma := make(map[string]float64, n)
		dist := make(map[string]int, n)
		for _, nd := range g.Nodes {
			dist[nd.ID] = -1
		}
		sigma[s] = 1.0
		dist[s] = 0
		queue := []string{s}

		for len(queue) > 0 {
			v := queue[0]
			queue = queue[1:]
			stack = append(stack, v)
			for _, w := range adj[v] {
				if dist[w] < 0 {
					queue = append(queue, w)
					dist[w] = dist[v] + 1
				}
				if dist[w] == dist[v]+1 {
					sigma[w] += sigma[v]
					pred[w] = append(pred[w], v)
				}
			}
		}

		delta := make(map[string]float64, n)
		for i := len(stack) - 1; i >= 0; i-- {
			w := stack[i]
			if sigma[w] == 0 {
				continue
			}
			for _, v := range pred[w] {
				delta[v] += (sigma[v] / sigma[w]) * (1.0 + delta[w])
			}
			if w != s {
				cb[w] += delta[w]
			}
		}
	}

	norm := 1.0
	if n > 2 {
		norm = float64((n - 1) * (n - 2))
	}

	// 2. Per-node downstream blast radius via BFS.
	blast := make(map[string]int, n)
	maxBlast := 0
	for _, nd := range g.Nodes {
		visited := map[string]bool{nd.ID: true}
		q := []string{nd.ID}
		for len(q) > 0 {
			cur := q[0]
			q = q[1:]
			for _, nxt := range adj[cur] {
				if !visited[nxt] {
					visited[nxt] = true
					q = append(q, nxt)
				}
			}
		}
		bCount := len(visited) - 1
		blast[nd.ID] = bCount
		if bCount > maxBlast {
			maxBlast = bCount
		}
	}

	// 3. Trifecta path traversal count per vertex.
	pathCov := make(map[string]int, n)
	for _, p := range paths {
		seen := make(map[string]bool, len(p.NodeIDs))
		for _, id := range p.NodeIDs {
			if !seen[id] {
				seen[id] = true
				pathCov[id]++
			}
		}
	}

	maxCB := 0.0
	for i := range g.Nodes {
		id := g.Nodes[i].ID
		val := cb[id] / norm
		val = math.Round(val*10000) / 10000
		g.Nodes[i].Betweenness = val
		g.Nodes[i].BlastRadius = blast[id]
		if val > maxCB {
			maxCB = val
		}
	}

	// 4. Rank structural choke points (top 5 high-leverage vertices).
	totalPaths := len(paths)
	chokes := make([]model.ChokePoint, 0, n)
	for _, nd := range g.Nodes {
		cov := pathCov[nd.ID]
		bl := blast[nd.ID]
		if cov == 0 && nd.Betweenness == 0 && bl == 0 {
			continue
		}
		// Skip pure exfil sinks unless no other bottlenecks exist.
		if nd.Layer == model.LayerExfilSink && cov == 0 {
			continue
		}
		cbNorm := 0.0
		if maxCB > 0 {
			cbNorm = nd.Betweenness / maxCB
		}
		pathNorm := 0.0
		if totalPaths > 0 {
			pathNorm = float64(cov) / float64(totalPaths)
		}
		blastNorm := 0.0
		if maxBlast > 0 {
			blastNorm = float64(bl) / float64(maxBlast)
		}
		score := math.Round((40.0*cbNorm+40.0*pathNorm+20.0*blastNorm)*10) / 10
		chokes = append(chokes, model.ChokePoint{
			NodeID:       nd.ID,
			Label:        nd.Label,
			Layer:        nd.Layer,
			Adapter:      nd.Adapter,
			Betweenness:  nd.Betweenness,
			PathsCovered: cov,
			BlastRadius:  bl,
			ChokeScore:   score,
		})
	}

	sort.Slice(chokes, func(i, j int) bool {
		if chokes[i].ChokeScore != chokes[j].ChokeScore {
			return chokes[i].ChokeScore > chokes[j].ChokeScore
		}
		if chokes[i].PathsCovered != chokes[j].PathsCovered {
			return chokes[i].PathsCovered > chokes[j].PathsCovered
		}
		if chokes[i].BlastRadius != chokes[j].BlastRadius {
			return chokes[i].BlastRadius > chokes[j].BlastRadius
		}
		return chokes[i].NodeID < chokes[j].NodeID
	})
	if len(chokes) > 5 {
		chokes = chokes[:5]
	}
	g.Metrics.ChokePoints = chokes
}
