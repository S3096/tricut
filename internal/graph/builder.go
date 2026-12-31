package graph

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

// AnalysisOutput bundles the constructed capability graph, discovered Lethal Trifecta
// attack paths, and the optimal minimum-cost hardening plan.
type AnalysisOutput struct {
	Graph         model.AttackGraph
	TrifectaPaths []model.TrifectaPath
	MinCutPlan    model.MinCutPlan
}

// Analyze builds the 5-tier Directed Capability Attack Graph G=(V,E), enumerates
// cross-tool Lethal Trifecta attack paths, and computes the Min-Cut hardening plan
// along with quantitative topology & solver metrics.
func Analyze(assets []model.Asset, findings []model.Finding) AnalysisOutput {
	b := newBuilder(assets, findings)
	g := b.build()
	paths := findTrifectaPaths(g, b.actionCatalog)
	plan, algo, durUS := solveMinCutWithMetrics(paths, b.actionCatalog, findings)
	plan.ROI = computeRemediationROI(plan, findings)
	g.Metrics = computeGraphMetrics(g, paths, algo, durUS)
	enrichGraphAnalytics(&g, paths)
	enrichTrustAndCounterfactual(&g, paths)
	return AnalysisOutput{
		Graph:         g,
		TrifectaPaths: paths,
		MinCutPlan:    plan,
	}
}

func computeGraphMetrics(g model.AttackGraph, paths []model.TrifectaPath, algo string, durUS int64) model.GraphMetrics {
	n := len(g.Nodes)
	e := len(g.Edges)
	density := 0.0
	if n > 1 {
		density = float64(int((float64(e)/float64(n*(n-1)))*1000+0.5)) / 1000.0
	}
	cross := 0
	for _, p := range paths {
		if p.CrossTool {
			cross++
		}
	}
	ratio := 0.0
	if len(paths) > 0 {
		ratio = float64(int((float64(cross)/float64(len(paths)))*1000+0.5)) / 1000.0
	}

	// Max blast radius: maximum out-degree / reachable tools+sinks from any single agent host.
	outMap := make(map[string][]string)
	for _, ed := range g.Edges {
		outMap[ed.From] = append(outMap[ed.From], ed.To)
	}
	maxBlast := 0
	for _, nd := range g.Nodes {
		if nd.Layer != model.LayerAgentHost {
			continue
		}
		visited := map[string]bool{nd.ID: true}
		queue := []string{nd.ID}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			for _, nxt := range outMap[cur] {
				if !visited[nxt] {
					visited[nxt] = true
					queue = append(queue, nxt)
				}
			}
		}
		if len(visited)-1 > maxBlast {
			maxBlast = len(visited) - 1
		}
	}

	return model.GraphMetrics{
		NodeCount:            n,
		EdgeCount:            e,
		AttackSurfaceDensity: density,
		CrossToolPaths:       cross,
		CrossToolRatio:       ratio,
		MaxBlastRadius:       maxBlast,
		SolverAlgorithm:      algo,
		SolverDurationUS:     durUS,
	}
}

type actionMeta struct {
	id        string
	title     string
	titleZH   string
	adapter   string
	filePath  string
	autoFixID string
	cost      int
	summary   string
	summaryZH string
}

type graphBuilder struct {
	assets        []model.Asset
	findings      []model.Finding
	nodes         map[string]model.GraphNode
	edges         []model.GraphEdge
	edgeSeen      map[string]bool
	actionCatalog map[string]actionMeta
	findingByA    map[string][]model.Finding
}

func newBuilder(assets []model.Asset, findings []model.Finding) *graphBuilder {
	fb := make(map[string][]model.Finding)
	for _, f := range findings {
		if f.AssetID != "" {
			fb[f.AssetID] = append(fb[f.AssetID], f)
		}
	}
	return &graphBuilder{
		assets:        assets,
		findings:      findings,
		nodes:         make(map[string]model.GraphNode),
		edgeSeen:      make(map[string]bool),
		actionCatalog: make(map[string]actionMeta),
		findingByA:    fb,
	}
}

func (b *graphBuilder) addNode(n model.GraphNode) {
	if existing, ok := b.nodes[n.ID]; ok {
		if n.RiskScore > existing.RiskScore {
			existing.RiskScore = n.RiskScore
			b.nodes[n.ID] = existing
		}
		return
	}
	b.nodes[n.ID] = n
}

func (b *graphBuilder) addEdge(e model.GraphEdge) {
	key := e.From + "->" + e.To + ":" + e.Relation
	if b.edgeSeen[key] {
		return
	}
	b.edgeSeen[key] = true
	if e.ID == "" {
		e.ID = fmt.Sprintf("edge:%d", len(b.edges)+1)
	}
	if e.FixActionID != "" {
		titleZH := e.FixTitleZH
		if titleZH == "" {
			titleZH = e.FixTitle
		}
		b.actionCatalog[e.FixActionID] = actionMeta{
			id:        e.FixActionID,
			title:     e.FixTitle,
			titleZH:   titleZH,
			adapter:   e.FixAdapter,
			filePath:  e.FixFilePath,
			autoFixID: e.AutoFixID,
			cost:      maxInt(e.FixCost, 1),
			summary:   e.FixTitle,
			summaryZH: titleZH,
		}
	}
	b.edges = append(b.edges, e)
}

func (b *graphBuilder) assetRisk(assetID string) float64 {
	best := 2.0
	for _, f := range b.findingByA[assetID] {
		if f.CVSS > best {
			best = f.CVSS
		} else if float64(f.Severity.Rank()*2) > best {
			best = float64(f.Severity.Rank() * 2)
		}
	}
	return best
}

func (b *graphBuilder) bestAutoFix(assetID string) (string, string, string, int) {
	for _, f := range b.findingByA[assetID] {
		if f.AutoFixID != "" {
			return f.AutoFixID, f.Remediation, f.RemediationZH, maxInt(f.FixCost, 1)
		}
	}
	return "", "", "", 2
}

// findingDerivedCapabilities elevates hidden capabilities uncovered by deep static
// analyzers (multi-hop MCP drift, de-obfuscation, dynamic reflection, guard-asymmetry,
// MCP HTTP bridge, HITL UI breakout, and CI-Agent taint analysis) into the 5-tier
// Capability Attack Graph so source-level bypasses connect cleanly into Lethal Trifecta chains.
func (b *graphBuilder) findingDerivedCapabilities(assetID string) (hasExec, hasExfil, hasPriv bool) {
	for _, f := range b.findingByA[assetID] {
		switch {
		case f.RuleID == "TRICUT-ASYM-001" || f.RuleID == "TRICUT-ASYM-004" || f.RuleID == "TRICUT-ASYM-005" || f.RuleID == "TRICUT-ASYM-012" || f.RuleID == "TRICUT-ASYM-013" || f.RuleID == "TRICUT-ASYM-014" || f.RuleID == "TRICUT-SSRF-004" || f.RuleID == "TRICUT-SQL-001":
			hasExfil = true
			hasPriv = true
			continue
		case f.RuleID == "TRICUT-ASYM-002" || f.RuleID == "TRICUT-TRANS-001" || f.RuleID == "TRICUT-TRANS-004" || f.RuleID == "TRICUT-TRANS-006" || f.RuleID == "TRICUT-AUTH-002" || f.RuleID == "TRICUT-AUTH-003" || f.RuleID == "TRICUT-AUTH-004" || f.RuleID == "TRICUT-PROXY-001" || f.RuleID == "TRICUT-BRIDGE-003" || f.RuleID == "TRICUT-BRIDGE-005" || f.RuleID == "TRICUT-BRIDGE-006":
			hasExfil = true
			hasPriv = true
			continue
		case f.RuleID == "TRICUT-ASYM-003" || f.RuleID == "TRICUT-ASYM-006" || f.RuleID == "TRICUT-ASYM-008" || f.RuleID == "TRICUT-ASYM-009" || f.RuleID == "TRICUT-ASYM-010" || f.RuleID == "TRICUT-ASYM-011" ||
			f.RuleID == "TRICUT-XSS-002" || f.RuleID == "TRICUT-XSS-004" || f.RuleID == "TRICUT-ELECTRON-004" || f.RuleID == "TRICUT-SANDBOX-001" || f.RuleID == "TRICUT-SANDBOX-002" || f.RuleID == "TRICUT-SANDBOX-003" || f.RuleID == "TRICUT-SANDBOX-004" || f.RuleID == "TRICUT-SANDBOX-005" ||
			f.RuleID == "TRICUT-BRIDGE-001" || f.RuleID == "TRICUT-BRIDGE-002" || f.RuleID == "TRICUT-BRIDGE-004" || f.RuleID == "TRICUT-FS-005" || f.RuleID == "TRICUT-MCP-014":
			hasExec = true
			continue
		case f.RuleID == "TRICUT-CIAGENT-001":
			hasExec = true
			hasPriv = true
			hasExfil = true
			continue
		case f.RuleID == "TRICUT-CIAGENT-002":
			hasPriv = true
			hasExfil = true
			continue
		}
		if !strings.HasPrefix(f.RuleID, "TRICUT-DRIFT-") && !strings.HasPrefix(f.RuleID, "TRICUT-DEOBF-") {
			continue
		}
		blob := strings.ToLower(f.Title + " " + f.Evidence)
		if strings.Contains(blob, "exec") || strings.Contains(blob, "shell") ||
			strings.Contains(blob, "subprocess") || strings.Contains(blob, "popen") ||
			strings.Contains(blob, "system") || strings.Contains(blob, "runtime") ||
			strings.Contains(blob, "command::new") || strings.Contains(blob, "reflection") ||
			strings.Contains(blob, "eval") || strings.Contains(blob, "function") ||
			strings.Contains(blob, "child_process") || strings.Contains(blob, "bash") ||
			strings.Contains(blob, "/bin/sh") {
			hasExec = true
		}
		if strings.Contains(blob, "exfil") || strings.Contains(blob, "network") ||
			strings.Contains(blob, "requests.post") || strings.Contains(blob, "httpx") ||
			strings.Contains(blob, "urllib") || strings.Contains(blob, "fetch") ||
			strings.Contains(blob, "curl") || strings.Contains(blob, "wget") ||
			strings.Contains(blob, "socket") {
			hasExfil = true
		}
		if strings.Contains(blob, "cred") || strings.Contains(blob, "environ") ||
			strings.Contains(blob, ".ssh") || strings.Contains(blob, ".aws") ||
			strings.Contains(blob, "/etc/shadow") || strings.Contains(blob, "secret") {
			hasPriv = true
		}
	}
	return hasExec, hasExfil, hasPriv
}

func (b *graphBuilder) build() model.AttackGraph {
	// 1. Collect Agent hosts and sensitive assets.
	agentIDs := make([]string, 0)
	sensitiveIDs := make([]string, 0)

	for _, a := range b.assets {
		switch a.Kind {
		case model.AssetAgent:
			b.addNode(model.GraphNode{
				ID:        a.ID,
				Label:     a.Name,
				Layer:     model.LayerAgentHost,
				Adapter:   a.Adapter,
				AssetID:   a.ID,
				FilePath:  a.Path,
				RiskScore: b.assetRisk(a.ID),
			})
			agentIDs = append(agentIDs, a.ID)

		case model.AssetSecretFile:
			b.addNode(model.GraphNode{
				ID:        a.ID,
				Label:     a.Name,
				Layer:     model.LayerSensitiveAsset,
				Adapter:   a.Adapter,
				AssetID:   a.ID,
				FilePath:  a.Path,
				RiskScore: 9.0,
			})
			sensitiveIDs = append(sensitiveIDs, a.ID)
		}
	}

	// Ensure at least one logical agent host exists if repo tools/hooks/workflows exist without an explicit agent node.
	defaultAgentID := ""
	if len(agentIDs) > 0 {
		defaultAgentID = agentIDs[0]
	} else if len(b.assets) > 0 {
		defaultAgentID = "agent:workspace-runtime"
		b.addNode(model.GraphNode{
			ID:        defaultAgentID,
			Label:     "Workspace AI Agent Runtime",
			Layer:     model.LayerAgentHost,
			Adapter:   "workspace",
			RiskScore: 5.0,
		})
		agentIDs = append(agentIDs, defaultAgentID)
	}

	// Ensure at least one sensitive sink exists if any tool has private_data capability.
	defaultSensitiveID := "sink:local-secrets"
	ensureDefaultSensitive := func() string {
		if len(sensitiveIDs) > 0 {
			return sensitiveIDs[0]
		}
		b.addNode(model.GraphNode{
			ID:        defaultSensitiveID,
			Label:     "Local Credentials & Workspace Secrets (.env / ~/.ssh)",
			Layer:     model.LayerSensitiveAsset,
			Adapter:   "host",
			RiskScore: 8.8,
		})
		sensitiveIDs = append(sensitiveIDs, defaultSensitiveID)
		return defaultSensitiveID
	}

	// Standard exfiltration sink nodes.
	exfilNetID := "exfil:external-network"
	exfilShellID := "exfil:shell-egress"

	ensureExfilNode := func(id, label string) {
		b.addNode(model.GraphNode{
			ID:        id,
			Label:     label,
			Layer:     model.LayerExfilSink,
			Adapter:   "network",
			RiskScore: 8.5,
		})
	}

	// 2. Wire tools, MCP servers, skills, hooks, ports, and workflows into the 5-tier graph.
	for _, a := range b.assets {
		if a.Kind == model.AssetAgent || a.Kind == model.AssetSecretFile {
			continue
		}
		parentAgent := a.ParentID
		if parentAgent == "" || b.nodes[parentAgent].ID == "" {
			parentAgent = defaultAgentID
		}
		if parentAgent == "" {
			continue
		}

		risk := b.assetRisk(a.ID)
		autoFixID, autoSummary, autoSummaryZH, autoCost := b.bestAutoFix(a.ID)
		baseName := a.Name
		if baseName == "" {
			baseName = filepath.Base(a.Path)
		}

		// A. Untrusted Input Sources (Leg 1 of Lethal Trifecta)
		isUntrustedSource := a.HasCapability(model.CapUntrustedInput) ||
			a.Kind == model.AssetSkill ||
			a.Kind == model.AssetPortListener ||
			a.Kind == model.AssetMCPTool ||
			(a.Kind == model.AssetRuleFile && a.TrustLevel == model.TrustUntrusted)

		if isUntrustedSource {
			srcID := "src:" + a.ID
			b.addNode(model.GraphNode{
				ID:        srcID,
				Label:     fmt.Sprintf("[%s] %s", a.Kind, baseName),
				Layer:     model.LayerUntrustedSource,
				Adapter:   a.Adapter,
				AssetID:   a.ID,
				FilePath:  a.Path,
				RiskScore: risk,
			})

			fixTitle := autoSummary
			fixTitleZH := autoSummaryZH
			if fixTitle == "" {
				switch a.Kind {
				case model.AssetSkill:
					fixTitle = fmt.Sprintf("Audit/remove untrusted skill %q (%s)", baseName, filepath.Base(a.Path))
					fixTitleZH = fmt.Sprintf("审查或移除不受信任的 Skill %q（%s）", baseName, filepath.Base(a.Path))
				case model.AssetPortListener:
					fixTitle = fmt.Sprintf("Bind %s strictly to 127.0.0.1 with auth token", baseName)
					fixTitleZH = fmt.Sprintf("将 %s 严格绑定至 127.0.0.1 并启用强 Token 认证", baseName)
				case model.AssetMCPServer, model.AssetMCPTool:
					fixTitle = fmt.Sprintf("Isolate or pin untrusted-input MCP %q", baseName)
					fixTitleZH = fmt.Sprintf("隔离或通过锁文件固化不可信输入 MCP %q", baseName)
				default:
					fixTitle = fmt.Sprintf("Sanitize untrusted instruction file %q", baseName)
					fixTitleZH = fmt.Sprintf("清洗并审计不可信指令文件 %q", baseName)
				}
			}
			cost := autoCost
			if a.Kind == model.AssetSkill || a.Kind == model.AssetRuleFile {
				cost = 1
			}
			b.addEdge(model.GraphEdge{
				From:        srcID,
				To:          parentAgent,
				Relation:    "ingests",
				Label:       "untrusted context",
				FixActionID: "cut:src:" + a.ID,
				FixTitle:    fixTitle,
				FixTitleZH:  fixTitleZH,
				FixFilePath: a.Path,
				FixAdapter:  a.Adapter,
				AutoFixID:   autoFixID,
				FixCost:     cost,
			})
		}

		// B. Tool / Execution Capability Node (Layer 3)
		fExec, fExfil, fPriv := b.findingDerivedCapabilities(a.ID)
		effectiveExec := a.HasCapability(model.CapCodeExec) || fExec
		effectiveExfil := a.HasCapability(model.CapExfiltration) || fExfil
		effectivePriv := a.HasCapability(model.CapPrivateData) || fPriv

		hasToolCap := a.Kind == model.AssetMCPServer ||
			a.Kind == model.AssetMCPTool ||
			a.Kind == model.AssetHook ||
			a.Kind == model.AssetGitHook ||
			a.Kind == model.AssetWorkflow ||
			a.Kind == model.AssetContainer ||
			effectivePriv ||
			effectiveExfil ||
			effectiveExec

		if !hasToolCap {
			continue
		}

		toolID := "tool:" + a.ID
		b.addNode(model.GraphNode{
			ID:        toolID,
			Label:     fmt.Sprintf("%s (%s)", baseName, a.Adapter),
			Layer:     model.LayerToolCapability,
			Adapter:   a.Adapter,
			AssetID:   a.ID,
			FilePath:  a.Path,
			RiskScore: risk,
		})

		toolFixTitle := autoSummary
		toolFixTitleZH := autoSummaryZH
		if toolFixTitle == "" {
			toolFixTitle = fmt.Sprintf("Restrict or sandbox %s %q in %s", a.Kind, baseName, filepath.Base(a.Path))
			toolFixTitleZH = fmt.Sprintf("限制权限或沙箱隔离 %s %q（%s）", a.Kind, baseName, filepath.Base(a.Path))
		}
		toolCost := autoCost
		if a.Kind == model.AssetHook || a.Kind == model.AssetGitHook {
			toolCost = 1
		}

		b.addEdge(model.GraphEdge{
			From:        parentAgent,
			To:          toolID,
			Relation:    "invokes",
			Label:       string(a.Kind),
			FixActionID: "cut:tool:" + a.ID,
			FixTitle:    toolFixTitle,
			FixTitleZH:  toolFixTitleZH,
			FixFilePath: a.Path,
			FixAdapter:  a.Adapter,
			AutoFixID:   autoFixID,
			FixCost:     toolCost,
		})

		// C. Private Data Access (Leg 2 of Lethal Trifecta)
		if effectivePriv || effectiveExec {
			if len(sensitiveIDs) == 0 {
				ensureDefaultSensitive()
			}
			for _, sid := range sensitiveIDs {
				b.addEdge(model.GraphEdge{
					From:        toolID,
					To:          sid,
					Relation:    "accesses",
					Label:       "reads secret/fs",
					FixActionID: "cut:priv:" + a.ID,
					FixTitle:    fmt.Sprintf("Scope %q filesystem/secret permissions to workspaceOnly", baseName),
					FixTitleZH:  fmt.Sprintf("将 %q 的文件与密钥访问权限收紧至当前工作区 (workspaceOnly)", baseName),
					FixFilePath: a.Path,
					FixAdapter:  a.Adapter,
					AutoFixID:   autoFixID,
					FixCost:     1,
				})
			}
		}

		// D. Exfiltration Channel (Leg 3 of Lethal Trifecta)
		if effectiveExfil {
			ensureExfilNode(exfilNetID, "External Network / Webhook / Remote API")
			b.addEdge(model.GraphEdge{
				From:        toolID,
				To:          exfilNetID,
				Relation:    "exfiltrates",
				Label:       "outbound egress",
				FixActionID: "cut:exfil:" + a.ID,
				FixTitle:    fmt.Sprintf("Enforce egress domain allowlist or human approval on %q", baseName),
				FixTitleZH:  fmt.Sprintf("为 %q 启用出站域名白名单或人工审批拦截", baseName),
				FixFilePath: a.Path,
				FixAdapter:  a.Adapter,
				AutoFixID:   autoFixID,
				FixCost:     2,
			})
		}
		if effectiveExec {
			ensureExfilNode(exfilShellID, "Arbitrary Shell / RCE Egress")
			b.addEdge(model.GraphEdge{
				From:        toolID,
				To:          exfilShellID,
				Relation:    "exfiltrates",
				Label:       "exec / shell",
				FixActionID: "cut:exec:" + a.ID,
				FixTitle:    fmt.Sprintf("Disable auto-execution / sandbox shell capability for %q", baseName),
				FixTitleZH:  fmt.Sprintf("禁用 %q 的自动代码执行或放入隔离沙箱运行", baseName),
				FixFilePath: a.Path,
				FixAdapter:  a.Adapter,
				AutoFixID:   autoFixID,
				FixCost:     maxInt(autoCost, 1),
			})
		}
		// E. Multi-Agent A2A Handoff & Transitive Delegation Edges
		isA2ACard := strings.Contains(strings.ToLower(a.Path), "agent.json") ||
			strings.Contains(strings.ToLower(a.Path), "agents.json") ||
			strings.Contains(strings.ToLower(a.Path), "agent-card.json")
		hasDelegation := isA2ACard ||
			(a.Metadata != nil && a.Metadata["delegates"] == true) ||
			strings.Contains(a.Content, "allow_delegation=True") ||
			strings.Contains(a.Content, "allow_delegation: true") ||
			strings.Contains(a.Content, "handoffs=") ||
			strings.Contains(a.Content, "as_tool(")
		if hasDelegation {
			peerID := "agent:a2a-peer:" + a.ID
			b.addNode(model.GraphNode{
				ID:        peerID,
				Label:     "Delegated Peer Agent (" + baseName + ")",
				Layer:     model.LayerAgentHost,
				Adapter:   a.Adapter,
				AssetID:   a.ID,
				FilePath:  a.Path,
				RiskScore: risk,
			})
			b.addEdge(model.GraphEdge{
				From:        parentAgent,
				To:          peerID,
				Relation:    "delegates",
				Label:       "A2A / multi-agent handoff",
				FixActionID: "cut:delegate:" + a.ID,
				FixTitle:    fmt.Sprintf("Enforce scoped A2A authentication & disallow transitive escalation on %q", baseName),
				FixTitleZH:  fmt.Sprintf("为 %q 启用 A2A 强鉴权并禁止多智能体传递越权委托", baseName),
				FixFilePath: a.Path,
				FixAdapter:  a.Adapter,
				AutoFixID:   autoFixID,
				FixCost:     1,
			})
			b.addEdge(model.GraphEdge{
				From:     peerID,
				To:       toolID,
				Relation: "invokes",
				Label:    "transitive delegation",
			})
		}
	}

	// Deterministic node/edge ordering for reproducible JSON & HTML reports.
	nodeList := make([]model.GraphNode, 0, len(b.nodes))
	for _, n := range b.nodes {
		nodeList = append(nodeList, n)
	}
	sort.Slice(nodeList, func(i, j int) bool {
		if nodeList[i].Layer != nodeList[j].Layer {
			return layerOrder(nodeList[i].Layer) < layerOrder(nodeList[j].Layer)
		}
		return nodeList[i].ID < nodeList[j].ID
	})

	return model.AttackGraph{
		Nodes: nodeList,
		Edges: b.edges,
	}
}

func layerOrder(l model.NodeLayer) int {
	switch l {
	case model.LayerUntrustedSource:
		return 1
	case model.LayerAgentHost:
		return 2
	case model.LayerToolCapability:
		return 3
	case model.LayerSensitiveAsset:
		return 4
	case model.LayerExfilSink:
		return 5
	default:
		return 6
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
