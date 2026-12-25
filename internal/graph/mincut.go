package graph

import (
	"math"
	"sort"
	"time"

	"github.com/S3096/tricut/internal/model"
)

func solveMinCutWithMetrics(
	paths []model.TrifectaPath,
	catalog map[string]actionMeta,
	findings []model.Finding,
) (model.MinCutPlan, string, int64) {
	start := time.Now()
	plan, algo := solveMinCutInternal(paths, catalog, findings)
	return plan, algo, time.Since(start).Microseconds()
}

// solveMinCutInternal computes the minimum-cost set of configuration hardening actions
// (Weighted Minimum Hitting Set over Lethal Trifecta attack paths) that severs all
// discovered composite attack chains.
//   - For <= 18 candidate actions: exact Branch-and-Bound optimal solver.
//   - For > 18 candidate actions: Chvatal weighted greedy approximation.
func solveMinCutInternal(
	paths []model.TrifectaPath,
	catalog map[string]actionMeta,
	findings []model.Finding,
) (model.MinCutPlan, string) {
	scoreBefore := model.ComputeScore(findings, len(paths))
	if len(paths) == 0 {
		return model.MinCutPlan{
			TotalPaths:  0,
			BrokenPaths: 0,
			ScoreBefore: scoreBefore,
			ScoreAfter:  scoreBefore,
		}, "none"
	}

	// Build action -> covered path bitsets / index sets.
	type candidate struct {
		meta  actionMeta
		cover []int // indices into paths
		mask  uint64
	}

	actionCoverage := make(map[string][]int)
	for pIdx, p := range paths {
		for _, aid := range p.CuttableActions {
			actionCoverage[aid] = append(actionCoverage[aid], pIdx)
		}
	}

	cands := make([]candidate, 0, len(actionCoverage))
	for aid, cov := range actionCoverage {
		meta, ok := catalog[aid]
		if !ok {
			meta = actionMeta{id: aid, title: aid, cost: 2}
		}
		var mask uint64
		if len(paths) <= 64 {
			for _, idx := range cov {
				mask |= (1 << uint(idx))
			}
		}
		cands = append(cands, candidate{
			meta:  meta,
			cover: cov,
			mask:  mask,
		})
	}

	// Deterministic sort by best coverage/cost ratio first (accelerates branch-and-bound pruning).
	sort.Slice(cands, func(i, j int) bool {
		ri := float64(len(cands[i].cover)) / float64(maxInt(cands[i].meta.cost, 1))
		rj := float64(len(cands[j].cover)) / float64(maxInt(cands[j].meta.cost, 1))
		if math.Abs(ri-rj) > 1e-9 {
			return ri > rj
		}
		return cands[i].meta.id < cands[j].meta.id
	})

	var chosenIndices []int
	solverAlgo := "exact-branch-and-bound"

	if len(cands) <= 18 && len(paths) <= 64 {
		// Exact Branch-and-Bound Weighted Minimum Hitting Set solver.
		var targetMask uint64
		for i := range paths {
			targetMask |= (1 << uint(i))
		}
		// Compute suffix union masks for instant feasibility pruning.
		suffixMask := make([]uint64, len(cands)+1)
		for i := len(cands) - 1; i >= 0; i-- {
			suffixMask[i] = suffixMask[i+1] | cands[i].mask
		}

		bestCost := math.MaxInt
		var bestSel []int
		curSel := make([]int, 0, len(cands))

		var dfs func(idx int, covered uint64, cost int)
		dfs = func(idx int, covered uint64, cost int) {
			if cost >= bestCost {
				return
			}
			if covered == targetMask {
				bestCost = cost
				bestSel = append([]int(nil), curSel...)
				return
			}
			if idx >= len(cands) {
				return
			}
			// Pruning: even taking all remaining candidates cannot cover remaining paths.
			if (covered | suffixMask[idx]) != targetMask {
				return
			}

			// Branch 1: Include cands[idx] only if it covers at least one new uncovered path.
			if (cands[idx].mask &^ covered) != 0 {
				curSel = append(curSel, idx)
				dfs(idx+1, covered|cands[idx].mask, cost+maxInt(cands[idx].meta.cost, 1))
				curSel = curSel[:len(curSel)-1]
			}
			// Branch 2: Skip cands[idx].
			dfs(idx+1, covered, cost)
		}

		dfs(0, 0, 0)
		chosenIndices = bestSel
	} else {
		solverAlgo = "chvatal-weighted-greedy"
		// Chvatal Weighted Greedy Set-Cover fallback for very large enterprise graphs.
		uncovered := make(map[int]bool, len(paths))
		for i := range paths {
			uncovered[i] = true
		}
		used := make(map[int]bool)

		for len(uncovered) > 0 {
			bestIdx := -1
			bestRatio := -1.0
			for i, c := range cands {
				if used[i] {
					continue
				}
				gain := 0
				for _, pIdx := range c.cover {
					if uncovered[pIdx] {
						gain++
					}
				}
				if gain == 0 {
					continue
				}
				ratio := float64(gain) / float64(maxInt(c.meta.cost, 1))
				if ratio > bestRatio {
					bestRatio = ratio
					bestIdx = i
				}
			}
			if bestIdx < 0 {
				break
			}
			used[bestIdx] = true
			chosenIndices = append(chosenIndices, bestIdx)
			for _, pIdx := range cands[bestIdx].cover {
				delete(uncovered, pIdx)
			}
		}
	}

	brokenPathSet := make(map[int]bool)
	fixedFiles := make(map[string]bool)
	totalCost := 0
	actions := make([]model.HardeningAction, 0, len(chosenIndices))

	for _, ci := range chosenIndices {
		c := cands[ci]
		pIDs := make([]string, 0, len(c.cover))
		for _, pIdx := range c.cover {
			brokenPathSet[pIdx] = true
			pIDs = append(pIDs, paths[pIdx].ID)
		}
		if c.meta.filePath != "" {
			fixedFiles[c.meta.filePath] = true
		}
		cost := maxInt(c.meta.cost, 1)
		totalCost += cost
		actions = append(actions, model.HardeningAction{
			ID:             c.meta.id,
			Title:          c.meta.title,
			TitleZH:        c.meta.titleZH,
			Adapter:        c.meta.adapter,
			FilePath:       c.meta.filePath,
			AutoFixID:      c.meta.autoFixID,
			Cost:           cost,
			PathsBroken:    len(pIDs),
			PathsBrokenIDs: pIDs,
			Summary:        c.meta.summary,
			SummaryZH:      c.meta.summaryZH,
		})
	}

	sort.SliceStable(actions, func(i, j int) bool {
		if actions[i].PathsBroken != actions[j].PathsBroken {
			return actions[i].PathsBroken > actions[j].PathsBroken
		}
		return actions[i].Cost < actions[j].Cost
	})

	// Estimate post-hardening posture score assuming cut paths + direct auto-fixable findings on targeted files are resolved.
	remainingFindings := make([]model.Finding, 0, len(findings))
	for _, f := range findings {
		if fixedFiles[f.FilePath] && f.AutoFixID != "" {
			continue
		}
		remainingFindings = append(remainingFindings, f)
	}
	remainingPaths := len(paths) - len(brokenPathSet)
	scoreAfter := model.ComputeScore(remainingFindings, remainingPaths)
	if scoreAfter < scoreBefore {
		scoreAfter = scoreBefore
	}

	return model.MinCutPlan{
		TotalPaths:  len(paths),
		BrokenPaths: len(brokenPathSet),
		TotalCost:   totalCost,
		ScoreBefore: scoreBefore,
		ScoreAfter:  scoreAfter,
		Actions:     actions,
	}, solverAlgo
}
