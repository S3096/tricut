package server

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/S3096/tricut/internal/hub"
	"github.com/S3096/tricut/internal/model"
)

// RenderPrometheusMetrics emits zero-dependency Prometheus 0.0.4 text exposition metrics
// for Grafana / Alertmanager monitoring of AI Agent posture, Lethal Trifecta chains, and Fleet Hub.
func RenderPrometheusMetrics(res model.ScanResult, ov hub.Overview) string {
	var b strings.Builder
	b.WriteString("# HELP tricut_posture_score Current workspace AI security posture score (0-100)\n")
	b.WriteString("# TYPE tricut_posture_score gauge\n")
	fmt.Fprintf(&b, "tricut_posture_score %d\n", res.Score)

	b.WriteString("# HELP tricut_assets_total Total discovered AI agent and MCP assets\n")
	b.WriteString("# TYPE tricut_assets_total gauge\n")
	fmt.Fprintf(&b, "tricut_assets_total %d\n", res.Summary.TotalAssets)

	b.WriteString("# HELP tricut_findings_total Active security findings by severity\n")
	b.WriteString("# TYPE tricut_findings_total gauge\n")
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		fmt.Fprintf(&b, "tricut_findings_total{severity=%q} %d\n", sev, res.Summary.BySeverity[sev])
	}

	b.WriteString("# HELP tricut_trifecta_chains Active cross-tool Lethal Trifecta attack chains\n")
	b.WriteString("# TYPE tricut_trifecta_chains gauge\n")
	fmt.Fprintf(&b, "tricut_trifecta_chains %d\n", len(res.TrifectaPaths))

	b.WriteString("# HELP tricut_mincut_actions Minimum-Cut atomic edits required to sever all Trifecta chains\n")
	b.WriteString("# TYPE tricut_mincut_actions gauge\n")
	fmt.Fprintf(&b, "tricut_mincut_actions %d\n", len(res.MinCutPlan.Actions))

	b.WriteString("# HELP tricut_trust_boundary_crossings Graph edges crossing untrusted-to-trusted boundaries\n")
	b.WriteString("# TYPE tricut_trust_boundary_crossings gauge\n")
	fmt.Fprintf(&b, "tricut_trust_boundary_crossings %d\n", res.Graph.Metrics.TrustBoundaryCrossings)

	b.WriteString("# HELP tricut_fleet_nodes_total Reporting nodes connected to Tricut Fleet Hub\n")
	b.WriteString("# TYPE tricut_fleet_nodes_total gauge\n")
	fmt.Fprintf(&b, "tricut_fleet_nodes_total %d\n", ov.TotalNodes)

	b.WriteString("# HELP tricut_fleet_average_score Mean security posture score across Fleet Hub nodes\n")
	b.WriteString("# TYPE tricut_fleet_average_score gauge\n")
	fmt.Fprintf(&b, "tricut_fleet_average_score %d\n", ov.AverageScore)

	b.WriteString("# HELP tricut_runtime_blocks_total Runtime MCP, LLM, and A2A interceptions recorded\n")
	b.WriteString("# TYPE tricut_runtime_blocks_total counter\n")
	fmt.Fprintf(&b, "tricut_runtime_blocks_total %d\n", ov.RuntimeBlocks)
	return b.String()
}

func mountPrometheusMetrics(mux *http.ServeMux, getState func() (model.ScanResult, any), ovFn func() hub.Overview) {
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		res, _ := getState()
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write([]byte(RenderPrometheusMetrics(res, ovFn())))
	})
}
