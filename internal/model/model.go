package model

import (
	"math"
	"sort"
	"strings"
	"time"
)

// Severity represents finding risk severity aligned with CVSS and SARIF.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// Rank returns numeric severity ordering (higher = more severe).
func (s Severity) Rank() int {
	switch strings.ToLower(string(s)) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	default:
		return 1
	}
}

// ParseSeverity normalizes severity strings with safe fallback.
func ParseSeverity(raw string) Severity {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical":
		return SeverityCritical
	case "high":
		return SeverityHigh
	case "medium", "moderate":
		return SeverityMedium
	case "low":
		return SeverityLow
	default:
		return SeverityInfo
	}
}

// Capability tags represent Lethal Trifecta and execution threat primitives.
type Capability string

const (
	CapUntrustedInput Capability = "untrusted_input"
	CapPrivateData    Capability = "private_data"
	CapExfiltration   Capability = "exfiltration"
	CapCodeExec       Capability = "code_exec"
	CapPersistence    Capability = "persistence"
	CapNetworkListen  Capability = "network_listen"
)

// AssetKind classifies discovered AI agent ecosystem entities.
type AssetKind string

const (
	AssetAgent        AssetKind = "agent"
	AssetMCPServer    AssetKind = "mcp_server"
	AssetMCPTool      AssetKind = "mcp_tool"
	AssetSkill        AssetKind = "skill"
	AssetHook         AssetKind = "hook"
	AssetConfig       AssetKind = "config"
	AssetRuleFile     AssetKind = "rule_file"
	AssetGitHook      AssetKind = "git_hook"
	AssetWorkflow     AssetKind = "workflow"
	AssetContainer    AssetKind = "container"
	AssetSecretFile   AssetKind = "secret_file"
	AssetPortListener AssetKind = "port_listener"
)

// TrustLevel captures provenance trust of an asset.
type TrustLevel string

const (
	TrustTrusted   TrustLevel = "trusted"
	TrustProject   TrustLevel = "project"
	TrustUntrusted TrustLevel = "untrusted"
	TrustRemote    TrustLevel = "remote"
)

// Asset represents a normalized security-relevant entity discovered on host or in a repository.
type Asset struct {
	ID           string         `json:"id"`
	Kind         AssetKind      `json:"kind"`
	Adapter      string         `json:"adapter"`
	Name         string         `json:"name"`
	Path         string         `json:"path"`
	Scope        string         `json:"scope"` // "host" or "repo"
	ParentID     string         `json:"parent_id,omitempty"`
	TrustLevel   TrustLevel     `json:"trust_level"`
	Capabilities []Capability   `json:"capabilities,omitempty"`
	RawHash      string         `json:"raw_hash,omitempty"`
	Content      string         `json:"-"` // Raw text content retained in-memory for rule evaluation only
	Metadata     map[string]any `json:"metadata,omitempty"`
}

// HasCapability returns true if the asset carries the specified capability.
func (a Asset) HasCapability(cap Capability) bool {
	for _, c := range a.Capabilities {
		if c == cap {
			return true
		}
	}
	return false
}

// Finding represents a single security issue mapped to OWASP Agentic Top 10 (ASI01-ASI10) and CVEs.
type Finding struct {
	ID            string   `json:"id"`
	RuleID        string   `json:"rule_id"`
	Title         string   `json:"title"`
	TitleZH       string   `json:"title_zh,omitempty"`
	Description   string   `json:"description"`
	DescriptionZH string   `json:"description_zh,omitempty"`
	Severity      Severity `json:"severity"`
	CVSS          float64  `json:"cvss,omitempty"`
	OWASPASI      []string `json:"owasp_asi,omitempty"`
	CWE           []string `json:"cwe,omitempty"`
	CVE           []string `json:"cve,omitempty"`
	Adapter       string   `json:"adapter"`
	AssetID       string   `json:"asset_id,omitempty"`
	FilePath      string   `json:"file_path"`
	Line          int      `json:"line,omitempty"`
	Evidence      string   `json:"evidence,omitempty"`
	Remediation   string   `json:"remediation,omitempty"`
	RemediationZH string   `json:"remediation_zh,omitempty"`
	AutoFixID     string   `json:"autofix_id,omitempty"`
	FixCost       int      `json:"fix_cost,omitempty"`
	References    []string `json:"references,omitempty"`
}

// NodeLayer defines the 5-tier directed capability attack graph hierarchy.
type NodeLayer string

const (
	LayerUntrustedSource NodeLayer = "untrusted_source"
	LayerAgentHost       NodeLayer = "agent_host"
	LayerToolCapability  NodeLayer = "tool_capability"
	LayerSensitiveAsset  NodeLayer = "sensitive_asset"
	LayerExfilSink       NodeLayer = "exfil_sink"
)

// GraphNode is a vertex in the Directed Capability Attack Graph G=(V,E).
type GraphNode struct {
	ID          string         `json:"id"`
	Label       string         `json:"label"`
	Layer       NodeLayer      `json:"layer"`
	Adapter     string         `json:"adapter,omitempty"`
	AssetID     string         `json:"asset_id,omitempty"`
	FilePath    string         `json:"file_path,omitempty"`
	RiskScore   float64        `json:"risk_score"`
	Betweenness float64        `json:"betweenness,omitempty"`
	BlastRadius int            `json:"blast_radius,omitempty"`
	Metadata    map[string]any `json:"metadata,omitempty"`
}

// GraphEdge is a directed capability/data-flow edge in G=(V,E).
type GraphEdge struct {
	ID          string `json:"id"`
	From        string `json:"from"`
	To          string `json:"to"`
	Relation    string `json:"relation"` // ingests, loads, invokes, accesses, exfiltrates
	Label       string `json:"label,omitempty"`
	FixActionID string `json:"fix_action_id,omitempty"`
	FixTitle    string `json:"fix_title,omitempty"`
	FixTitleZH  string `json:"fix_title_zh,omitempty"`
	FixFilePath string `json:"fix_file_path,omitempty"`
	FixAdapter  string `json:"fix_adapter,omitempty"`
	AutoFixID            string `json:"autofix_id,omitempty"`
	FixCost              int    `json:"fix_cost,omitempty"`
	CrossesTrustBoundary bool   `json:"crosses_trust_boundary,omitempty"`
}

// EdgeImpact ranks a single directed edge by its exact counterfactual Lethal Trifecta path reduction.
type EdgeImpact struct {
	EdgeID               string  `json:"edge_id"`
	From                 string  `json:"from"`
	To                   string  `json:"to"`
	Relation             string  `json:"relation"`
	PathsSevered         int     `json:"paths_severed"`
	ImpactRatio          float64 `json:"impact_ratio"`
	CrossesTrustBoundary bool    `json:"crosses_trust_boundary,omitempty"`
}

// ChokePoint identifies a high-leverage structural bottleneck vertex in G=(V,E)
// ranked by Brandes directed betweenness centrality, Lethal Trifecta path leverage, and blast radius.
type ChokePoint struct {
	NodeID       string    `json:"node_id"`
	Label        string    `json:"label"`
	Layer        NodeLayer `json:"layer"`
	Adapter      string    `json:"adapter,omitempty"`
	Betweenness  float64   `json:"betweenness"`
	PathsCovered int       `json:"paths_covered"`
	BlastRadius  int       `json:"blast_radius"`
	ChokeScore   float64   `json:"choke_score"`
}

// GraphMetrics captures formal quantitative topology & solver metrics for security audits.
type GraphMetrics struct {
	NodeCount            int          `json:"node_count"`
	EdgeCount            int          `json:"edge_count"`
	AttackSurfaceDensity float64      `json:"attack_surface_density"`
	CrossToolPaths       int          `json:"cross_tool_paths"`
	CrossToolRatio       float64      `json:"cross_tool_ratio"`
	MaxBlastRadius       int          `json:"max_blast_radius"`
	SolverAlgorithm        string       `json:"solver_algorithm"`
	SolverDurationUS       int64        `json:"solver_duration_us"`
	TrustBoundaryCrossings int          `json:"trust_boundary_crossings"`
	ChokePoints            []ChokePoint `json:"choke_points,omitempty"`
	TopEdgeImpacts         []EdgeImpact `json:"top_edge_impacts,omitempty"`
}

// AttackGraph models the cross-tool security topology of discovered AI agents.
type AttackGraph struct {
	Nodes   []GraphNode  `json:"nodes"`
	Edges   []GraphEdge  `json:"edges"`
	Metrics GraphMetrics `json:"metrics"`
}

// TrifectaPath captures a concrete cross-tool Lethal Trifecta attack chain:
// Untrusted Input -> Agent Context -> Private Data -> Exfiltration Channel.
type TrifectaPath struct {
	ID              string      `json:"id"`
	Title           string      `json:"title"`
	TitleZH         string      `json:"title_zh,omitempty"`
	AgentID         string      `json:"agent_id"`
	AgentName       string      `json:"agent_name"`
	Severity        Severity    `json:"severity"`
	RiskScore       float64     `json:"risk_score"`
	CrossTool       bool        `json:"cross_tool"`
	NodeIDs         []string    `json:"node_ids"`
	Edges           []GraphEdge `json:"edges"`
	Summary         string      `json:"summary"`
	SummaryZH       string      `json:"summary_zh,omitempty"`
	CuttableActions []string    `json:"cuttable_actions"`
}

// HardeningAction represents one atomic configuration change selected by the Min-Cut solver.
type HardeningAction struct {
	ID             string   `json:"id"`
	Title          string   `json:"title"`
	TitleZH        string   `json:"title_zh,omitempty"`
	Adapter        string   `json:"adapter"`
	FilePath       string   `json:"file_path"`
	AutoFixID      string   `json:"autofix_id,omitempty"`
	Cost           int      `json:"cost"`
	PathsBroken    int      `json:"paths_broken"`
	PathsBrokenIDs []string `json:"paths_broken_ids"`
	Summary        string   `json:"summary"`
	SummaryZH      string   `json:"summary_zh,omitempty"`
}

// RemediationROI quantifies the mathematical leverage of Tricut's Min-Cut plan
// compared against naive finding-by-finding remediation.
type RemediationROI struct {
	CompressionRatio   float64 `json:"compression_ratio"`
	NaiveEditsRequired int     `json:"naive_edits_required"`
	MinCutEdits        int     `json:"min_cut_edits"`
	EffortSavedPct     float64 `json:"effort_saved_pct"`
	ScoreGain          int     `json:"score_gain"`
	ScoreGainPerCost   float64 `json:"score_gain_per_cost"`
}

// MinCutPlan summarizes the minimum-cost set of hardening changes that breaks all Trifecta chains.
type MinCutPlan struct {
	TotalPaths  int               `json:"total_paths"`
	BrokenPaths int               `json:"broken_paths"`
	TotalCost   int               `json:"total_cost"`
	ScoreBefore int               `json:"score_before"`
	ScoreAfter  int               `json:"score_after"`
	ROI         RemediationROI    `json:"roi"`
	Actions     []HardeningAction `json:"actions"`
}

// SummaryStats provides high-level counts for scorecards and CI gates.
type SummaryStats struct {
	TotalAssets       int            `json:"total_assets"`
	TotalFindings     int            `json:"total_findings"`
	TrifectaPathCount int            `json:"trifecta_path_count"`
	BySeverity        map[string]int `json:"by_severity"`
	ByAdapter         map[string]int `json:"by_adapter"`
	ByOWASPASI        map[string]int `json:"by_owasp_asi"`
}

// ScanWarning captures a non-fatal discovery or parse integrity warning (e.g., broken/half-edited
// JSONC configs, symlink directory cycles, or unreadable files) so silent false-negatives are surfaced.
type ScanWarning struct {
	Code      string `json:"code"` // "JSON_PARSE_ERROR" | "SYMLINK_CYCLE" | "PERMISSION_DENIED"
	FilePath  string `json:"file_path,omitempty"`
	Message   string `json:"message"`
	MessageZH string `json:"message_zh,omitempty"`
}

// ScanResult is the top-level output produced by a Tricut scan run.
type ScanResult struct {
	Tool          string         `json:"tool"`
	ToolVersion   string         `json:"tool_version"`
	DefaultLang   string         `json:"default_lang,omitempty"`
	Timestamp     time.Time      `json:"timestamp"`
	Mode          string         `json:"mode"`
	Targets       []string       `json:"targets"`
	DurationMS    int64          `json:"duration_ms"`
	Score         int            `json:"score"`
	Grade         string         `json:"grade"`
	Assets        []Asset        `json:"assets"`
	Findings      []Finding      `json:"findings"`
	Warnings      []ScanWarning  `json:"warnings,omitempty"`
	Graph         AttackGraph    `json:"graph"`
	TrifectaPaths []TrifectaPath `json:"trifecta_paths"`
	MinCutPlan    MinCutPlan     `json:"min_cut_plan"`
	Summary       SummaryStats   `json:"summary"`
}

// Finalize computes deterministic sorting, summary statistics, and security score/grade.
func (r *ScanResult) Finalize() {
	sort.SliceStable(r.Findings, func(i, j int) bool {
		ri, rj := r.Findings[i].Severity.Rank(), r.Findings[j].Severity.Rank()
		if ri != rj {
			return ri > rj
		}
		if r.Findings[i].RuleID != r.Findings[j].RuleID {
			return r.Findings[i].RuleID < r.Findings[j].RuleID
		}
		if r.Findings[i].FilePath != r.Findings[j].FilePath {
			return r.Findings[i].FilePath < r.Findings[j].FilePath
		}
		return r.Findings[i].Line < r.Findings[j].Line
	})

	bySev := map[string]int{
		string(SeverityCritical): 0,
		string(SeverityHigh):     0,
		string(SeverityMedium):   0,
		string(SeverityLow):      0,
		string(SeverityInfo):     0,
	}
	byAdapter := map[string]int{}
	byASI := map[string]int{}

	for _, f := range r.Findings {
		bySev[string(f.Severity)]++
		if f.Adapter != "" {
			byAdapter[f.Adapter]++
		}
		for _, asi := range f.OWASPASI {
			byASI[asi]++
		}
	}

	for i := range r.Assets {
		if len(r.Assets[i].Capabilities) > 1 {
			seenCap := make(map[Capability]bool, len(r.Assets[i].Capabilities))
			dedup := make([]Capability, 0, len(r.Assets[i].Capabilities))
			for _, c := range r.Assets[i].Capabilities {
				if !seenCap[c] {
					seenCap[c] = true
					dedup = append(dedup, c)
				}
			}
			r.Assets[i].Capabilities = dedup
		}
	}

	r.Summary = SummaryStats{
		TotalAssets:       len(r.Assets),
		TotalFindings:     len(r.Findings),
		TrifectaPathCount: len(r.TrifectaPaths),
		BySeverity:        bySev,
		ByAdapter:         byAdapter,
		ByOWASPASI:        byASI,
	}

	r.Score = ComputeScore(r.Findings, len(r.TrifectaPaths))
	r.Grade = ScoreToGrade(r.Score)
}

// ComputeScore calculates a smooth, monotonic 0-100 posture score combining
// static finding hygiene (55%) and Lethal Trifecta architectural boundary isolation (45%).
// Every remediated vulnerability or severed attack chain visibly improves the score.
func ComputeScore(findings []Finding, trifectaPaths int) int {
	if len(findings) == 0 && trifectaPaths == 0 {
		return 100
	}
	findingLoad := 0.0
	for _, f := range findings {
		switch f.Severity {
		case SeverityCritical:
			findingLoad += 18.0
		case SeverityHigh:
			findingLoad += 9.0
		case SeverityMedium:
			findingLoad += 4.0
		case SeverityLow:
			findingLoad += 1.5
		}
	}
	hygieneScore := 55.0 * math.Exp(-findingLoad/220.0)
	isolationScore := 45.0 * math.Exp(-float64(trifectaPaths)/4.5)

	score := int(math.Round(hygieneScore + isolationScore))
	if score < 1 {
		return 1
	}
	if score > 99 {
		return 99
	}
	return score
}

// ScoreToGrade maps a 0-100 score to an A-F letter grade.
func ScoreToGrade(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 65:
		return "C"
	case score >= 45:
		return "D"
	default:
		return "F"
	}
}
