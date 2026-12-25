package graph

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestComputeRemediationROI(t *testing.T) {
	plan := model.MinCutPlan{
		TotalPaths:  40,
		BrokenPaths: 40,
		TotalCost:   2,
		ScoreBefore: 1,
		ScoreAfter:  46,
		Actions: []model.HardeningAction{
			{ID: "a1", PathsBroken: 38, Cost: 1},
			{ID: "a2", PathsBroken: 2, Cost: 1},
		},
	}
	findings := make([]model.Finding, 0, 10)
	for i := 0; i < 10; i++ {
		findings = append(findings, model.Finding{FilePath: "file" + string(rune('a'+i)) + ".json"})
	}
	roi := computeRemediationROI(plan, findings)
	if roi.CompressionRatio != 20.0 || roi.EffortSavedPct != 80.0 || roi.ScoreGain != 45 || roi.ScoreGainPerCost != 22.5 {
		t.Fatalf("unexpected ROI calculation: %+v", roi)
	}
}
