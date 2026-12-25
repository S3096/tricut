package graph

import (
	"math"

	"github.com/S3096/tricut/internal/model"
)

// computeRemediationROI compares Tricut's Exact Min-Cut hardening plan against a naive
// finding-by-finding / file-by-file remediation workflow to quantify engineering leverage.
func computeRemediationROI(plan model.MinCutPlan, findings []model.Finding) model.RemediationROI {
	naiveFiles := map[string]bool{}
	for _, f := range findings {
		if f.FilePath != "" {
			naiveFiles[f.FilePath] = true
		}
	}
	naiveEdits := len(naiveFiles)
	if naiveEdits < plan.TotalPaths && plan.TotalPaths > 0 {
		// Compare against distinct cuttable files or individual attack chains (bounded).
		if naiveEdits < len(plan.Actions) {
			naiveEdits = len(plan.Actions)
		}
	}
	if naiveEdits == 0 && len(findings) > 0 {
		naiveEdits = len(findings)
	}

	minCutEdits := len(plan.Actions)
	comp := 0.0
	if minCutEdits > 0 && plan.BrokenPaths > 0 {
		comp = math.Round((float64(plan.BrokenPaths)/float64(minCutEdits))*10) / 10
	}

	savedPct := 0.0
	if naiveEdits > 0 && minCutEdits < naiveEdits {
		savedPct = math.Round(((float64(naiveEdits-minCutEdits)/float64(naiveEdits))*100.0)*10) / 10
	}

	gain := plan.ScoreAfter - plan.ScoreBefore
	if gain < 0 {
		gain = 0
	}
	gainPerCost := 0.0
	if plan.TotalCost > 0 {
		gainPerCost = math.Round((float64(gain)/float64(plan.TotalCost))*10) / 10
	}

	return model.RemediationROI{
		CompressionRatio:   comp,
		NaiveEditsRequired: naiveEdits,
		MinCutEdits:        minCutEdits,
		EffortSavedPct:     savedPct,
		ScoreGain:          gain,
		ScoreGainPerCost:   gainPerCost,
	}
}
