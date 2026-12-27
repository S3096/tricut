package hub

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/S3096/tricut/internal/model"
	"github.com/S3096/tricut/internal/netutil"
	"github.com/S3096/tricut/internal/proxy"
)

//go:embed assets/hub.html
var hubHTML string

// Options configures Tricut's single-binary Enterprise Fleet Security Control Plane (`tricut hub`).
type Options struct {
	DataDir           string          // Directory for ACID WAL + atomic snapshot persistence (default: .tricut/hub)
	APIKey            string          // Optional X-Tricut-Hub-Key secret required on ingest/admin endpoints
	RBACKeys          []RBACKeyConfig // Optional multi-tenant scoped RBAC keys (admin/ingestor/viewer per org/team)
	RegressionWebhook string                                          // Optional HTTP webhook alerted whenever a node's score drops or new Trifecta chains appear
	HubPageRedirect   string                                          // Optional redirect target for GET /hub when embedded in `tricut up` (e.g. "/#hub")
	CheckMutation     func(http.ResponseWriter, *http.Request) bool   // Optional CSRF guard invoked for browser writes when Hub API keys are unset
}

var (
	sharedHubClientOnce sync.Once
	sharedHubClient     *http.Client
)

func hubHTTPClient() *http.Client {
	sharedHubClientOnce.Do(func() {
		sharedHubClient = netutil.NewHTTPClient(5 * time.Second)
		sharedHubClient.Timeout = 0 // per-request context enforces exact timeout
	})
	return sharedHubClient
}

// ScorePoint captures one historical posture measurement for a Fleet Hub node.
type ScorePoint struct {
	Timestamp      time.Time `json:"timestamp"`
	Score          int       `json:"score"`
	Grade          string    `json:"grade"`
	Findings       int       `json:"findings"`
	TrifectaChains int       `json:"trifecta_chains"`
}

// NodeTrend reports a fleet node's score trajectory, delta, and recent measurement ring.
type NodeTrend struct {
	Node        string       `json:"node"`
	LatestScore int          `json:"latest_score"`
	LatestGrade string       `json:"latest_grade"`
	ScoreDelta  int          `json:"score_delta"`
	History     []ScorePoint `json:"history"`
}

// MCPInventoryItem summarizes a single MCP server discovered on a reporting node.
type MCPInventoryItem struct {
	Name       string `json:"name"`
	Adapter    string `json:"adapter"`
	TrustLevel string `json:"trust_level"`
	Path       string `json:"path,omitempty"`
}

// FleetReport is a sanitized workstation/CI posture telemetry snapshot pushed to `tricut hub`.
type FleetReport struct {
	Org            string             `json:"org,omitempty"`
	Node           string             `json:"node"`
	Team           string             `json:"team,omitempty"`
	Env            string             `json:"env,omitempty"`
	Mode           string             `json:"mode"`
	Timestamp      time.Time          `json:"timestamp"`
	Score          int                `json:"score"`
	Grade          string             `json:"grade"`
	Assets         int                `json:"assets"`
	Findings       int                `json:"findings"`
	Critical       int                `json:"critical"`
	High           int                `json:"high"`
	TrifectaChains int                `json:"trifecta_chains"`
	MinCutActions  int                `json:"min_cut_actions"`
	ScoreDelta     int                `json:"score_delta,omitempty"`
	History        []ScorePoint       `json:"history,omitempty"`
	MCPServers     []MCPInventoryItem `json:"mcp_servers,omitempty"`
	ToolVersion    string             `json:"tool_version,omitempty"`
}

// FleetEvent wraps a runtime proxy/LLM/A2A security event with its reporting node name.
type FleetEvent struct {
	Org   string           `json:"org,omitempty"`
	Node  string           `json:"node"`
	Team  string           `json:"team,omitempty"`
	Event proxy.AuditEvent `json:"event"`
}

// ShadowMCPSummary aggregates organization-wide MCP server usage across all nodes.
type ShadowMCPSummary struct {
	Name       string   `json:"name"`
	Adapter    string   `json:"adapter"`
	TrustLevel string   `json:"trust_level"`
	NodeCount  int      `json:"node_count"`
	Nodes      []string `json:"nodes"`
}

// Overview is the fleet-wide JSON payload powering the Tricut Hub Aurora Console.
type Overview struct {
	OrgScope            string             `json:"org_scope,omitempty"`
	RBACEnabled         bool               `json:"rbac_enabled,omitempty"`
	Storage             WALStatus          `json:"storage"`
	PolicyVersion       int                `json:"policy_version,omitempty"`
	DriftedNodes        int                `json:"drifted_nodes,omitempty"`
	TotalNodes          int                `json:"total_nodes"`
	AverageScore        int                `json:"average_score"`
	TotalFindings       int                `json:"total_findings"`
	TotalCritical       int                `json:"total_critical"`
	TotalTrifectaChains int                `json:"total_trifecta_chains"`
	UniqueMCPServers    int                `json:"unique_mcp_servers"`
	RuntimeBlocks       int                `json:"runtime_blocks"`
	Nodes               []FleetReport      `json:"nodes"`
	ShadowMCPs          []ShadowMCPSummary `json:"shadow_mcps"`
	RecentEvents        []FleetEvent       `json:"recent_events"`
}

// Store provides thread-safe in-memory + zero-CGO ACID WAL/atomic-snapshot storage for Tricut Hub.
type Store struct {
	mu                sync.RWMutex
	reportsFile       string
	eventsFile        string
	walFile           string
	snapshotFile      string
	walSeq            uint64
	snapshotSeq       uint64
	walRecords        int
	corruptSkipped    int
	lastCompacted     time.Time
	regressionWebhook string
	latestNode        map[string]FleetReport
	nodeHistory       map[string][]ScorePoint
	events            []FleetEvent
	policies           map[string]SignedPolicyBundle
	adminAudit         []AdminAuditEntry
	auditLastHashByOrg map[string]string
}

// SetRegressionWebhook configures an optional webhook URL notified when a node regresses in score or Trifecta chains.
func (s *Store) SetRegressionWebhook(url string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.regressionWebhook = strings.TrimSpace(url)
}

func (s *Store) appendPointLocked(rep FleetReport) {
	if s.nodeHistory == nil {
		s.nodeHistory = make(map[string][]ScorePoint)
	}
	pt := ScorePoint{
		Timestamp:      rep.Timestamp,
		Score:          rep.Score,
		Grade:          rep.Grade,
		Findings:       rep.Findings,
		TrifectaChains: rep.TrifectaChains,
	}
	key := nodeKey(rep.Org, rep.Node)
	hist := append(s.nodeHistory[key], pt)
	if len(hist) > 24 {
		hist = hist[len(hist)-24:]
	}
	s.nodeHistory[key] = hist
}

// NewStore opens or initializes the Hub ACID WAL + atomic snapshot data directory.
func NewStore(dataDir string) (*Store, error) {
	if strings.TrimSpace(dataDir) == "" {
		dataDir = ".tricut/hub"
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, err
	}
	s := &Store{
		reportsFile:   filepath.Join(dataDir, "fleet-reports.jsonl"),
		eventsFile:    filepath.Join(dataDir, "fleet-events.jsonl"),
		walFile:       filepath.Join(dataDir, "hub.wal.jsonl"),
		snapshotFile:  filepath.Join(dataDir, "hub.snapshot.json"),
		latestNode:    make(map[string]FleetReport),
		nodeHistory:   make(map[string][]ScorePoint),
		policies:           make(map[string]SignedPolicyBundle),
		auditLastHashByOrg: make(map[string]string),
	}
	s.loadWALAndSnapshot()
	if s.walSeq == 0 {
		s.loadExisting()
	}
	return s, nil
}

func (s *Store) loadExisting() {
	if f, err := os.Open(s.reportsFile); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
		for sc.Scan() {
			var r FleetReport
			if err := json.Unmarshal(sc.Bytes(), &r); err == nil && r.Node != "" {
				r.Org = normalizeOrg(r.Org)
				s.latestNode[nodeKey(r.Org, r.Node)] = r
				s.appendPointLocked(r)
			}
		}
		_ = f.Close()
	}
	if f, err := os.Open(s.eventsFile); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
		for sc.Scan() {
			var ev FleetEvent
			if err := json.Unmarshal(sc.Bytes(), &ev); err == nil {
				ev.Org = normalizeOrg(ev.Org)
				s.events = append(s.events, ev)
			}
		}
		_ = f.Close()
		if len(s.events) > 200 {
			s.events = s.events[len(s.events)-200:]
		}
	}
}

// NewMemoryStore initializes an ephemeral in-memory Hub store (used by `--demo` showcase mode
// so demo telemetry never mutates disk files).
func NewMemoryStore() *Store {
	return &Store{
		latestNode:    make(map[string]FleetReport),
		nodeHistory:   make(map[string][]ScorePoint),
		policies:           make(map[string]SignedPolicyBundle),
		auditLastHashByOrg: make(map[string]string),
	}
}

// SeedDemo populates realistic multi-grade fleet nodes and MCP/LLM/A2A interceptions for demo showcases.
func (s *Store) SeedDemo(cur model.ScanResult) {
	now := time.Now().UTC()
	curRep := BuildFleetReport("dev-workstation-alice", cur)
	curRep.Team = "platform-sec"
	curRep.Env = "dev"
	if curRep.Timestamp.IsZero() {
		curRep.Timestamp = now
	}
	demoNodes := []FleetReport{
		curRep,
		{
			Node: "staging-coze-workflow", Team: "ai-apps", Env: "staging", Mode: "repo", Timestamp: now.Add(-4 * time.Minute),
			Score: 62, Grade: "D", Assets: 19, Findings: 6, Critical: 1, High: 3, TrifectaChains: 2, MinCutActions: 1,
			ToolVersion: cur.ToolVersion,
			MCPServers: []MCPInventoryItem{
				{Name: "coze-http-webhook", Adapter: "ai-platforms", TrustLevel: "untrusted", Path: "coze-workflow.json"},
				{Name: "fastgpt-kb-sync", Adapter: "ai-platforms", TrustLevel: "remote", Path: "fastgpt-app.json"},
				{Name: "workbuddy-files", Adapter: "cn-agents", TrustLevel: "untrusted", Path: "mcp.json"},
			},
		},
		{
			Node: "ml-autogen-cluster", Team: "ml-infra", Env: "staging", Mode: "repo", Timestamp: now.Add(-2 * time.Minute),
			Score: 84, Grade: "B", Assets: 14, Findings: 2, Critical: 0, High: 1, TrifectaChains: 0, MinCutActions: 1,
			ToolVersion: cur.ToolVersion,
			MCPServers: []MCPInventoryItem{
				{Name: "autogen-docker-exec", Adapter: "ai-platforms", TrustLevel: "project", Path: "autogen_safe.py"},
				{Name: "dsh:safe-docs", Adapter: "cn-agents", TrustLevel: "remote", Path: "cordis.patch.yml"},
			},
		},
		{
			Node: "prod-service-hardened", Team: "core-prod", Env: "prod", Mode: "repo", Timestamp: now.Add(-1 * time.Minute),
			Score: 100, Grade: "A", Assets: 33, Findings: 0, Critical: 0, High: 0, TrifectaChains: 0, MinCutActions: 0,
			ToolVersion: cur.ToolVersion,
			MCPServers: []MCPInventoryItem{
				{Name: "docs-readonly", Adapter: "agents", TrustLevel: "remote", Path: "mcp.json"},
				{Name: "workbuddy-docs", Adapter: "cn-agents", TrustLevel: "project", Path: "mcp.json"},
				{Name: "dsh:safe-docs", Adapter: "cn-agents", TrustLevel: "remote", Path: "cordis.patch.yml"},
				{Name: "project-docs", Adapter: "cursor", TrustLevel: "project", Path: "mcp.json"},
			},
		},
	}
	demoEvents := []FleetEvent{
		{
			Node: "dev-workstation-alice",
			Event: proxy.AuditEvent{
				Timestamp: now.Add(-3 * time.Minute), Direction: "client->server", Method: "tools/call",
				Tool: "send_slack", Action: "block", RuleID: "TRICUT-RT-009", Policy: proxy.ModeStrict,
				Reason: "Cross-call Lethal Trifecta taint violation (web_fetch + read_file -> send_slack)",
			},
		},
		{
			Node: "dev-workstation-alice",
			Event: proxy.AuditEvent{
				Timestamp: now.Add(-2 * time.Minute), Direction: "agent->llm", Method: "llm/chat",
				Tool: "deepseek-chat", Action: "redact", RuleID: "TRICUT-LLM-RT-001", Policy: proxy.ModeStrict,
				Reason: "Redacted outbound prompt secret [AWS_KEY] before cloud LLM egress",
			},
		},
		{
			Node: "staging-coze-workflow",
			Event: proxy.AuditEvent{
				Timestamp: now.Add(-75 * time.Second), Direction: "agent->llm", Method: "llm/chat",
				Tool: "gpt-4o", Action: "block", RuleID: "TRICUT-LLM-RT-003", Policy: proxy.ModeStrict,
				Reason: "Rogue-agent runaway loop circuit breaker tripped (5 identical calls)",
			},
		},
		{
			Node: "ml-autogen-cluster",
			Event: proxy.AuditEvent{
				Timestamp: now.Add(-20 * time.Second), Direction: "agent->agent", Method: "tasks/send",
				Tool: "a2a-delegation", Action: "block", RuleID: "TRICUT-A2A-RT-001", Policy: proxy.ModeStrict,
				Reason: "Blocked unauthenticated A2A privileged shell delegation",
			},
		},
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	demoCurves := map[string][]int{
		"staging-coze-workflow": {74, 70, 68, 65, 62},
		"ml-autogen-cluster":    {72, 76, 80, 82, 84},
		"prod-service-hardened": {92, 95, 98, 100, 100},
	}
	for _, r := range demoNodes {
		r.Org = normalizeOrg(r.Org)
		if curve, ok := demoCurves[r.Node]; ok {
			for idx, sc := range curve {
				s.appendPointLocked(FleetReport{
					Org:            r.Org,
					Node:           r.Node,
					Timestamp:      now.Add(time.Duration(idx-len(curve)) * 15 * time.Minute),
					Score:          sc,
					Grade:          r.Grade,
					Findings:       r.Findings,
					TrifectaChains: r.TrifectaChains,
				})
			}
		} else {
			prevScore := r.Score + 8
			if prevScore > 100 {
				prevScore = 100
			}
			s.appendPointLocked(FleetReport{Org: r.Org, Node: r.Node, Timestamp: now.Add(-30 * time.Minute), Score: prevScore, Grade: r.Grade, Findings: r.Findings, TrifectaChains: r.TrifectaChains})
			s.appendPointLocked(r)
		}
		s.latestNode[nodeKey(r.Org, r.Node)] = r
	}
	for i := range demoEvents {
		demoEvents[i].Org = normalizeOrg(demoEvents[i].Org)
	}
	s.events = append(s.events, demoEvents...)
}

// AddReport persists a fleet posture report into the ACID WAL and updates the node's latest state.
func (s *Store) AddReport(rep FleetReport) error {
	if strings.TrimSpace(rep.Node) == "" {
		return fmt.Errorf("missing node identifier")
	}
	rep.Org = normalizeOrg(rep.Org)
	if rep.Timestamp.IsZero() {
		rep.Timestamp = time.Now().UTC()
	}
	key := nodeKey(rep.Org, rep.Node)
	s.mu.Lock()
	prev, hadPrev := s.latestNode[key]
	s.latestNode[key] = rep
	s.appendPointLocked(rep)
	wh := s.regressionWebhook
	err := s.appendWALLocked("report", rep)
	s.mu.Unlock()

	if wh != "" && hadPrev && (rep.Score < prev.Score || rep.TrifectaChains > prev.TrifectaChains) {
		go fireRegressionWebhook(wh, prev, rep)
	}
	return err
}

func fireRegressionWebhook(webhookURL string, prev, cur FleetReport) {
	if err := proxy.ValidateWebhookURL(webhookURL); err != nil {
		return
	}
	payload, _ := json.Marshal(map[string]any{
		"event":        "tricut.fleet.regression",
		"node":         cur.Node,
		"prev_score":   prev.Score,
		"new_score":    cur.Score,
		"score_delta":  cur.Score - prev.Score,
		"prev_chains":  prev.TrifectaChains,
		"new_chains":   cur.TrifectaChains,
		"findings":     cur.Findings,
		"timestamp":    cur.Timestamp.UTC().Format(time.RFC3339),
	})
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhookURL, bytes.NewReader(payload))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hubHTTPClient().Do(req)
	if err == nil && resp != nil {
		_ = resp.Body.Close()
	}
}

// Trends returns per-node posture history and score deltas sorted by lowest score first.
func (s *Store) Trends() []NodeTrend {
	return s.TrendsForScope("*", "")
}

// TrendsForScope returns tenant/team-filtered posture trends.
func (s *Store) TrendsForScope(orgScope, teamScope string) []NodeTrend {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]NodeTrend, 0, len(s.latestNode))
	for key, rep := range s.latestNode {
		if orgScope != "*" && !strings.EqualFold(normalizeOrg(rep.Org), orgScope) {
			continue
		}
		if teamScope != "" && !strings.EqualFold(rep.Team, teamScope) {
			continue
		}
		hist := append([]ScorePoint(nil), s.nodeHistory[key]...)
		delta := 0
		if len(hist) >= 2 {
			delta = hist[len(hist)-1].Score - hist[len(hist)-2].Score
		}
		out = append(out, NodeTrend{
			Node:        rep.Node,
			LatestScore: rep.Score,
			LatestGrade: rep.Grade,
			ScoreDelta:  delta,
			History:     hist,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LatestScore != out[j].LatestScore {
			return out[i].LatestScore < out[j].LatestScore
		}
		return out[i].Node < out[j].Node
	})
	return out
}

// AddEvent persists a runtime interception event from a proxy/LLM/A2A agent node into the ACID WAL.
func (s *Store) AddEvent(fe FleetEvent) error {
	if strings.TrimSpace(fe.Node) == "" {
		fe.Node = "unknown-node"
	}
	fe.Org = normalizeOrg(fe.Org)
	if fe.Event.Timestamp.IsZero() {
		fe.Event.Timestamp = time.Now().UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, fe)
	if len(s.events) > 200 {
		s.events = s.events[len(s.events)-200:]
	}
	return s.appendWALLocked("event", fe)
}

// Overview computes fleet-wide governance telemetry.
func (s *Store) Overview() Overview {
	return s.OverviewForScope("*", "")
}

// OverviewForScope computes tenant/team-isolated fleet governance telemetry.
func (s *Store) OverviewForScope(orgScope, teamScope string) Overview {
	drift := s.EvaluateDrift(orgScope)
	storage := s.StorageStatus()

	s.mu.RLock()
	defer s.mu.RUnlock()

	nodes := make([]FleetReport, 0, len(s.latestNode))
	mcpAgg := map[string]*ShadowMCPSummary{}
	mcpSeenNode := map[string]map[string]bool{}

	sumScore, sumFindings, sumCrit, sumChains := 0, 0, 0, 0
	for key, r := range s.latestNode {
		if orgScope != "*" && !strings.EqualFold(normalizeOrg(r.Org), orgScope) {
			continue
		}
		if teamScope != "" && !strings.EqualFold(r.Team, teamScope) {
			continue
		}
		hist := append([]ScorePoint(nil), s.nodeHistory[key]...)
		r.History = hist
		if len(hist) >= 2 {
			r.ScoreDelta = hist[len(hist)-1].Score - hist[len(hist)-2].Score
		}
		nodes = append(nodes, r)
		sumScore += r.Score
		sumFindings += r.Findings
		sumCrit += r.Critical
		sumChains += r.TrifectaChains
		for _, m := range r.MCPServers {
			mKey := m.Adapter + "|" + m.Name
			entry, ok := mcpAgg[mKey]
			if !ok {
				entry = &ShadowMCPSummary{
					Name:       m.Name,
					Adapter:    m.Adapter,
					TrustLevel: m.TrustLevel,
				}
				mcpAgg[mKey] = entry
				mcpSeenNode[mKey] = map[string]bool{}
			}
			if !mcpSeenNode[mKey][r.Node] {
				mcpSeenNode[mKey][r.Node] = true
				entry.NodeCount++
				entry.Nodes = append(entry.Nodes, r.Node)
			}
		}
	}

	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].Score != nodes[j].Score {
			return nodes[i].Score < nodes[j].Score
		}
		return nodes[i].Node < nodes[j].Node
	})

	mcps := make([]ShadowMCPSummary, 0, len(mcpAgg))
	for _, v := range mcpAgg {
		sort.Strings(v.Nodes)
		mcps = append(mcps, *v)
	}
	sort.Slice(mcps, func(i, j int) bool {
		if mcps[i].NodeCount != mcps[j].NodeCount {
			return mcps[i].NodeCount > mcps[j].NodeCount
		}
		return mcps[i].Name < mcps[j].Name
	})

	blocks := 0
	var recent []FleetEvent
	for i := len(s.events) - 1; i >= 0; i-- {
		ev := s.events[i]
		if orgScope != "*" && !strings.EqualFold(normalizeOrg(ev.Org), orgScope) {
			continue
		}
		if teamScope != "" && !strings.EqualFold(ev.Team, teamScope) {
			continue
		}
		recent = append(recent, ev)
		if ev.Event.Action == "block" || ev.Event.Action == "redact" || ev.Event.Action == "sanitize" {
			blocks++
		}
	}
	if recent == nil {
		recent = []FleetEvent{}
	}

	avg := 100
	if len(nodes) > 0 {
		avg = sumScore / len(nodes)
	}
	return Overview{
		OrgScope:            orgScope,
		Storage:             storage,
		PolicyVersion:       drift.PolicyVersion,
		DriftedNodes:        drift.DriftedNodes,
		TotalNodes:          len(nodes),
		AverageScore:        avg,
		TotalFindings:       sumFindings,
		TotalCritical:       sumCrit,
		TotalTrifectaChains: sumChains,
		UniqueMCPServers:    len(mcps),
		RuntimeBlocks:       blocks,
		Nodes:               nodes,
		ShadowMCPs:          mcps,
		RecentEvents:        recent,
	}
}

// BuildFleetReport converts a ScanResult into a sanitized FleetReport (never includes raw secrets or file contents).
func BuildFleetReport(nodeName string, res model.ScanResult) FleetReport {
	if strings.TrimSpace(nodeName) == "" {
		if len(res.Targets) > 0 {
			nodeName = filepath.Base(res.Targets[0])
		} else {
			host, _ := os.Hostname()
			nodeName = host
		}
	}
	var mcps []MCPInventoryItem
	seen := map[string]bool{}
	for _, a := range res.Assets {
		if a.Kind != model.AssetMCPServer {
			continue
		}
		k := a.Adapter + "|" + a.Name
		if seen[k] {
			continue
		}
		seen[k] = true
		mcps = append(mcps, MCPInventoryItem{
			Name:       a.Name,
			Adapter:    a.Adapter,
			TrustLevel: string(a.TrustLevel),
			Path:       filepath.Base(a.Path),
		})
	}
	return FleetReport{
		Node:           nodeName,
		Mode:           res.Mode,
		Timestamp:      res.Timestamp,
		Score:          res.Score,
		Grade:          res.Grade,
		Assets:         res.Summary.TotalAssets,
		Findings:       res.Summary.TotalFindings,
		Critical:       res.Summary.BySeverity["critical"],
		High:           res.Summary.BySeverity["high"],
		TrifectaChains: res.Summary.TrifectaPathCount,
		MinCutActions:  len(res.MinCutPlan.Actions),
		MCPServers:     mcps,
		ToolVersion:    res.ToolVersion,
	}
}

// PushScan uploads a sanitized ScanResult telemetry snapshot to a running `tricut hub` server.
func PushScan(ctx context.Context, hubURL, apiKey, nodeName string, res model.ScanResult) error {
	endpoint := strings.TrimRight(strings.TrimSpace(hubURL), "/") + "/api/hub/ingest/scan"
	rep := BuildFleetReport(nodeName, res)
	b, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if strings.TrimSpace(apiKey) != "" {
		req.Header.Set("X-Tricut-Hub-Key", apiKey)
	}
	resp, err := hubHTTPClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("tricut hub rejected ingest with HTTP %d", resp.StatusCode)
	}
	return nil
}

// MountAPI attaches all Tricut Fleet Hub JSON/SSE/ingest endpoints (plus `/hub` standalone view)
// onto an existing http.ServeMux so `tricut up` / `tricut ui` and `tricut hub` share one zero-duplication core.
func MountAPI(mux *http.ServeMux, store *Store, apiKey string) {
	MountAPIWithOptions(mux, store, Options{APIKey: apiKey})
}

// MountAPIWithOptions mounts all Fleet Hub endpoints with full Multi-Tenant RBAC, Policy-as-Code
// distribution, Fleet Drift alerting, and SHA-256 hash-chained Admin Audit Logging.
func MountAPIWithOptions(mux *http.ServeMux, store *Store, opts Options) {
	authz := newRBACAuthorizer(opts.APIKey, opts.RBACKeys)

	requireRole := func(w http.ResponseWriter, r *http.Request, action string, roles ...Role) (Principal, bool) {
		p, ok := authz.authenticate(r, roles...)
		if !ok {
			if p.Authenticated {
				store.RecordAdminAudit(p.Name, p.Role, p.Org, "auth.denied", r.URL.Path, "insufficient RBAC role for "+action)
				http.Error(w, "forbidden: insufficient RBAC role", http.StatusForbidden)
				return Principal{}, false
			}
			store.RecordAdminAudit("anonymous", "", "default", "auth.denied", r.URL.Path, "missing or invalid Hub API key")
			http.Error(w, "unauthorized: invalid X-Tricut-Hub-Key", http.StatusUnauthorized)
			return Principal{}, false
		}
		return p, true
	}

	checkBrowserWrite := func(w http.ResponseWriter, r *http.Request) bool {
		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
			if ruleID, reason := proxy.ValidateDNSRebinding(r); ruleID != "" {
				store.RecordAdminAudit("browser", "", "default", "auth.denied", r.URL.Path, reason)
				http.Error(w, "forbidden: "+reason, http.StatusForbidden)
				return false
			}
			ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
			if !strings.Contains(ct, "application/json") {
				store.RecordAdminAudit("browser", "", "default", "auth.denied", r.URL.Path, "cross-site non-JSON write rejected")
				http.Error(w, "unsupported media type: application/json required", http.StatusUnsupportedMediaType)
				return false
			}
			if opts.CheckMutation != nil && !authz.rbacEnabled && authz.legacyKey == "" {
				return opts.CheckMutation(w, r)
			}
		}
		return true
	}

	mux.HandleFunc("/hub", func(w http.ResponseWriter, r *http.Request) {
		if target := strings.TrimSpace(opts.HubPageRedirect); target != "" {
			http.Redirect(w, r, target, http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write([]byte(hubHTML))
	})

	mux.HandleFunc("/api/hub/overview", func(w http.ResponseWriter, r *http.Request) {
		p, ok := requireRole(w, r, "overview", RoleAdmin, RoleViewer)
		if !ok {
			return
		}
		orgScope, serr := resolveOrgScope(p, r.URL.Query().Get("org"))
		if serr != nil {
			store.RecordAdminAudit(p.Name, p.Role, p.Org, "auth.denied", r.URL.Path, serr.Error())
			http.Error(w, serr.Error(), http.StatusForbidden)
			return
		}
		ov := store.OverviewForScope(orgScope, p.Team)
		ov.RBACEnabled = authz.rbacEnabled
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_ = json.NewEncoder(w).Encode(ov)
	})

	mux.HandleFunc("/api/hub/trends", func(w http.ResponseWriter, r *http.Request) {
		p, ok := requireRole(w, r, "trends", RoleAdmin, RoleViewer)
		if !ok {
			return
		}
		orgScope, serr := resolveOrgScope(p, r.URL.Query().Get("org"))
		if serr != nil {
			http.Error(w, serr.Error(), http.StatusForbidden)
			return
		}
		ov := store.OverviewForScope(orgScope, p.Team)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"org_scope":     orgScope,
			"average_score": ov.AverageScore,
			"total_nodes":   ov.TotalNodes,
			"trends":        store.TrendsForScope(orgScope, p.Team),
		})
	})

	mux.HandleFunc("/api/hub/export", func(w http.ResponseWriter, r *http.Request) {
		p, ok := requireRole(w, r, "export", RoleAdmin, RoleViewer)
		if !ok {
			return
		}
		orgScope, serr := resolveOrgScope(p, r.URL.Query().Get("org"))
		if serr != nil {
			http.Error(w, serr.Error(), http.StatusForbidden)
			return
		}
		ov := store.OverviewForScope(orgScope, p.Team)
		teamFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("team")))
		var filtered []FleetReport
		for _, n := range ov.Nodes {
			if teamFilter != "" && !strings.EqualFold(n.Team, teamFilter) {
				continue
			}
			filtered = append(filtered, n)
		}
		if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("format")), "csv") {
			store.RecordAdminAudit(p.Name, p.Role, orgScope, "export.csv", orgScope, fmt.Sprintf("exported %d nodes", len(filtered)))
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="tricut-fleet-posture.csv"`)
			w.Header().Set("X-Content-Type-Options", "nosniff")
			cw := csv.NewWriter(w)
			_ = cw.Write([]string{"org", "node", "team", "env", "score", "score_delta", "grade", "assets", "findings", "critical", "high", "trifecta_chains", "min_cut_actions", "timestamp"})
			for _, n := range filtered {
				_ = cw.Write([]string{
					csvSafeCell(normalizeOrg(n.Org)), csvSafeCell(n.Node), csvSafeCell(n.Team), csvSafeCell(n.Env),
					strconv.Itoa(n.Score), strconv.Itoa(n.ScoreDelta), csvSafeCell(n.Grade),
					strconv.Itoa(n.Assets), strconv.Itoa(n.Findings), strconv.Itoa(n.Critical), strconv.Itoa(n.High),
					strconv.Itoa(n.TrifectaChains), strconv.Itoa(n.MinCutActions), n.Timestamp.UTC().Format(time.RFC3339),
				})
			}
			cw.Flush()
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"org_scope":   orgScope,
			"total_nodes": len(filtered),
			"team_filter": teamFilter,
			"nodes":       filtered,
			"shadow_mcps": ov.ShadowMCPs,
		})
	})

	mux.HandleFunc("/api/hub/stream", func(w http.ResponseWriter, r *http.Request) {
		p, ok := requireRole(w, r, "stream", RoleAdmin, RoleViewer)
		if !ok {
			return
		}
		orgScope, serr := resolveOrgScope(p, r.URL.Query().Get("org"))
		if serr != nil {
			http.Error(w, serr.Error(), http.StatusForbidden)
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("X-Content-Type-Options", "nosniff")

		send := func() string {
			ov := store.OverviewForScope(orgScope, p.Team)
			ov.RBACEnabled = authz.rbacEnabled
			b, _ := json.Marshal(ov)
			_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
			flusher.Flush()
			return string(b)
		}
		last := send()
		if r.URL.Query().Get("once") == "1" {
			return
		}
		ticker := time.NewTicker(900 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-ticker.C:
				ov := store.OverviewForScope(orgScope, p.Team)
				ov.RBACEnabled = authz.rbacEnabled
				b, _ := json.Marshal(ov)
				cur := string(b)
				if cur != last {
					last = cur
					_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
					flusher.Flush()
				}
			}
		}
	})

	mux.HandleFunc("/api/hub/ingest/scan", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !checkBrowserWrite(w, r) {
			return
		}
		p, ok := requireRole(w, r, "ingest.scan", RoleAdmin, RoleIngestor)
		if !ok {
			return
		}
		var rep FleetReport
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*1024*1024)).Decode(&rep); err != nil {
			http.Error(w, "invalid scan telemetry JSON", http.StatusBadRequest)
			return
		}
		orgScope, serr := resolveOrgScope(p, rep.Org)
		if serr != nil {
			store.RecordAdminAudit(p.Name, p.Role, p.Org, "auth.denied", rep.Node, serr.Error())
			http.Error(w, serr.Error(), http.StatusForbidden)
			return
		}
		if orgScope != "*" {
			rep.Org = orgScope
		}
		if p.Team != "" {
			rep.Team = p.Team
		}
		if err := store.AddReport(rep); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	mux.HandleFunc("/api/hub/ingest/event", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !checkBrowserWrite(w, r) {
			return
		}
		p, ok := requireRole(w, r, "ingest.event", RoleAdmin, RoleIngestor)
		if !ok {
			return
		}
		var fe FleetEvent
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1*1024*1024)).Decode(&fe); err != nil {
			http.Error(w, "invalid event JSON", http.StatusBadRequest)
			return
		}
		orgScope, serr := resolveOrgScope(p, fe.Org)
		if serr != nil {
			store.RecordAdminAudit(p.Name, p.Role, p.Org, "auth.denied", fe.Node, serr.Error())
			http.Error(w, serr.Error(), http.StatusForbidden)
			return
		}
		if orgScope != "*" {
			fe.Org = orgScope
		}
		if p.Team != "" {
			fe.Team = p.Team
		}
		if err := store.AddEvent(fe); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	// Signed Policy-as-Code Distribution (Admin publish, Ingestor/Viewer/Admin pull).
	mux.HandleFunc("/api/hub/policies", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !checkBrowserWrite(w, r) {
			return
		}
		p, ok := requireRole(w, r, "policy.publish", RoleAdmin)
		if !ok {
			return
		}
		var bundle SignedPolicyBundle
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1*1024*1024)).Decode(&bundle); err != nil {
			http.Error(w, "invalid policy bundle JSON", http.StatusBadRequest)
			return
		}
		orgScope, serr := resolveOrgScope(p, bundle.Org)
		if serr != nil {
			store.RecordAdminAudit(p.Name, p.Role, p.Org, "auth.denied", "policies", serr.Error())
			http.Error(w, serr.Error(), http.StatusForbidden)
			return
		}
		if orgScope != "*" {
			if bundle.Signature != "" && !strings.EqualFold(normalizeOrg(bundle.Org), orgScope) {
				store.RecordAdminAudit(p.Name, p.Role, p.Org, "auth.denied", "policies", fmt.Sprintf("signed policy org %q does not match tenant scope %q", bundle.Org, orgScope))
				http.Error(w, fmt.Sprintf("forbidden: signed policy bundle must explicitly specify org=%q", orgScope), http.StatusForbidden)
				return
			}
			if bundle.Signature == "" {
				bundle.Org = orgScope
			}
		}
		if bundle.PublishedBy == "" && bundle.Signature == "" {
			bundle.PublishedBy = p.Name
		}
		published, err := store.PublishPolicy(bundle)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		store.RecordAdminAudit(p.Name, p.Role, published.Org, "policy.publish", fmt.Sprintf("v%d", published.Version), fmt.Sprintf("min_score=%d max_chains=%d", published.Baseline.MinScore, published.Baseline.MaxTrifectaChains))
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(published)
	})

	mux.HandleFunc("/api/hub/policies/latest", func(w http.ResponseWriter, r *http.Request) {
		p, ok := requireRole(w, r, "policy.pull", RoleAdmin, RoleIngestor, RoleViewer)
		if !ok {
			return
		}
		orgScope, serr := resolveOrgScope(p, r.URL.Query().Get("org"))
		if serr != nil {
			http.Error(w, serr.Error(), http.StatusForbidden)
			return
		}
		lookupOrg := orgScope
		if lookupOrg == "*" {
			lookupOrg = normalizeOrg(r.URL.Query().Get("org"))
		}
		pb, found := store.LatestPolicy(lookupOrg)
		if !found {
			http.Error(w, "no policy bundle published for org", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_ = json.NewEncoder(w).Encode(pb)
	})

	mux.HandleFunc("/api/hub/drift", func(w http.ResponseWriter, r *http.Request) {
		p, ok := requireRole(w, r, "drift", RoleAdmin, RoleViewer)
		if !ok {
			return
		}
		orgScope, serr := resolveOrgScope(p, r.URL.Query().Get("org"))
		if serr != nil {
			http.Error(w, serr.Error(), http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_ = json.NewEncoder(w).Encode(store.EvaluateDrift(orgScope))
	})

	mux.HandleFunc("/api/hub/audit", func(w http.ResponseWriter, r *http.Request) {
		p, ok := requireRole(w, r, "audit.read", RoleAdmin)
		if !ok {
			return
		}
		orgScope, serr := resolveOrgScope(p, r.URL.Query().Get("org"))
		if serr != nil {
			http.Error(w, serr.Error(), http.StatusForbidden)
			return
		}
		entries := store.AdminAuditLog(orgScope)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"org_scope":      orgScope,
			"chain_verified": VerifyAdminAuditChain(entries),
			"entries":        entries,
		})
	})

	mux.HandleFunc("/api/hub/storage", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireRole(w, r, "storage.status", RoleAdmin, RoleViewer); !ok {
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(store.StorageStatus())
	})
}

// NewHandler builds the HTTP handler for `tricut hub`.
func NewHandler(opts Options) (http.Handler, *Store, error) {
	store, err := NewStore(opts.DataDir)
	if err != nil {
		return nil, nil, err
	}
	if opts.RegressionWebhook != "" {
		if err := proxy.ValidateWebhookURL(opts.RegressionWebhook); err != nil {
			return nil, nil, fmt.Errorf("invalid --regression-webhook: %w", err)
		}
		store.SetRegressionWebhook(opts.RegressionWebhook)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write([]byte(hubHTML))
	})
	MountAPIWithOptions(mux, store, opts)
	metricsAuthz := newRBACAuthorizer(opts.APIKey, opts.RBACKeys)
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		orgScope := "*"
		teamScope := ""
		if metricsAuthz.rbacEnabled || metricsAuthz.legacyKey != "" {
			p, ok := metricsAuthz.authenticate(r, RoleAdmin, RoleViewer)
			if !ok {
				if p.Authenticated {
					http.Error(w, "forbidden: insufficient RBAC role for /metrics", http.StatusForbidden)
					return
				}
				http.Error(w, "unauthorized: invalid X-Tricut-Hub-Key", http.StatusUnauthorized)
				return
			}
			resolved, serr := resolveOrgScope(p, r.URL.Query().Get("org"))
			if serr != nil {
				http.Error(w, serr.Error(), http.StatusForbidden)
				return
			}
			orgScope = resolved
			teamScope = p.Team
		}
		ov := store.OverviewForScope(orgScope, teamScope)
		var b strings.Builder
		b.WriteString("# HELP tricut_fleet_nodes_total Reporting nodes connected to Tricut Fleet Hub\n")
		b.WriteString("# TYPE tricut_fleet_nodes_total gauge\n")
		fmt.Fprintf(&b, "tricut_fleet_nodes_total %d\n", ov.TotalNodes)
		b.WriteString("# HELP tricut_fleet_average_score Mean security posture score across Fleet Hub nodes\n")
		b.WriteString("# TYPE tricut_fleet_average_score gauge\n")
		fmt.Fprintf(&b, "tricut_fleet_average_score %d\n", ov.AverageScore)
		b.WriteString("# HELP tricut_fleet_trifecta_chains_total Total active Lethal Trifecta chains across fleet\n")
		b.WriteString("# TYPE tricut_fleet_trifecta_chains_total gauge\n")
		fmt.Fprintf(&b, "tricut_fleet_trifecta_chains_total %d\n", ov.TotalTrifectaChains)
		b.WriteString("# HELP tricut_fleet_drifted_nodes_total Fleet nodes drifted below active policy baseline\n")
		b.WriteString("# TYPE tricut_fleet_drifted_nodes_total gauge\n")
		fmt.Fprintf(&b, "tricut_fleet_drifted_nodes_total %d\n", ov.DriftedNodes)
		b.WriteString("# HELP tricut_fleet_unique_mcps_total Unique MCP servers observed across fleet\n")
		b.WriteString("# TYPE tricut_fleet_unique_mcps_total gauge\n")
		fmt.Fprintf(&b, "tricut_fleet_unique_mcps_total %d\n", ov.UniqueMCPServers)
		b.WriteString("# HELP tricut_runtime_blocks_total Runtime MCP, LLM, and A2A interceptions recorded\n")
		b.WriteString("# TYPE tricut_runtime_blocks_total counter\n")
		fmt.Fprintf(&b, "tricut_runtime_blocks_total %d\n", ov.RuntimeBlocks)
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write([]byte(b.String()))
	})

	return mux, store, nil
}

// csvSafeCell neutralizes spreadsheet formula injection (CWE-1236) in exported CSV cells.
func csvSafeCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

// Serve runs the single-binary Tricut Enterprise Fleet Control Plane on listenAddr (default 127.0.0.1:8780).
// Non-loopback bindings enforce fail-closed authentication (--api-key or --rbac-config).
func Serve(ctx context.Context, listenAddr string, opts Options) error {
	if strings.TrimSpace(listenAddr) == "" {
		listenAddr = "127.0.0.1:8780"
	}
	if err := ValidateListenSecurity(listenAddr, opts); err != nil {
		return err
	}
	h, _, err := NewHandler(opts)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	fmt.Printf("Tricut Enterprise Fleet Control Plane (`tricut hub`) listening on http://%s\n", listenAddr)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

func appendJSONL(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(b, '\n'))
	return err
}
