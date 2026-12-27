let DATA = {{.DataJSON}};
const OWASP = {{.OWASPJSON}};
let MERMAID_SRC = {{.MermaidJSON}};
const RULES_CATALOG = {{.RulesJSON}};
let BADGE_SVG_EN = {{.BadgeENJSON}};
let BADGE_SVG_ZH = {{.BadgeZHJSON}};
let HISTORY_DATA = {{.HistoryJSON}};
let COMPLIANCE_DATA = {{.ComplianceJSON}};

function applyDerivedArtifacts(payload) {
  if (!payload || typeof payload !== "object") return;
  if (payload.compliance) COMPLIANCE_DATA = payload.compliance;
  if (typeof payload.mermaid === "string") MERMAID_SRC = payload.mermaid;
  if (typeof payload.badge_en === "string") BADGE_SVG_EN = payload.badge_en;
  if (typeof payload.badge_zh === "string") BADGE_SVG_ZH = payload.badge_zh;
}
let HUB_DATA = {{.HubJSON}};
let REDTEAM_DATA = {{.RedTeamJSON}};
let TARGET_INFO = {{.TargetInfoJSON}};
let TOOLKIT_INIT = {{.ToolkitJSON}};
let activeCompFramework = "nist-ai-rmf";
let activeInventorySub = "assets";
let activeRedTeamCat = "all";
let hubUntrustedOnly = false;
let activeToolkitTab = "bom";
let activeSandboxTarget = "seatbelt";
let sandboxAllowNet = false;
let TOOLKIT_CACHE = {};
let GATEWAY_STATE = {
  running: false, listen: "127.0.0.1:9091", port: 9091, upstream: "https://api.openai.com",
  protocol: "auto", policy: "strict", max_rpm: 60, max_loops: 5, max_tokens: 250000,
  stats: { total_requests: 0, redacted_prompts: 0, blocked_injections: 0, circuit_breaks: 0, blocked_a2a: 0, estimated_tokens: 0 }
};
const CSRF_TOKEN = "{{.CSRFToken}}";
const LIVE_MODE = {{.LiveMode}};
const DEMO_MODE = {{.DemoMode}};
const SHOW_SHIELD = {{.ShowShield}};

const ICON_SUN = '<svg class="ico" viewBox="0 0 24 24"><path d="M6.76 4.84l-1.8-1.79-1.41 1.41 1.79 1.79 1.42-1.41zM4 10.5H1v2h3v-2zm9-9.95h-2V3.5h2V.55zm7.45 3.91l-1.41-1.41-1.79 1.79 1.41 1.41 1.79-1.79zm-3.21 13.7l1.79 1.8 1.41-1.41-1.8-1.79-1.4 1.4zM20 10.5v2h3v-2h-3zm-8-5c-3.31 0-6 2.69-6 6s2.69 6 6 6 6-2.69 6-6-2.69-6-6-6zm-1 16.95h2V19.5h-2v2.95zm-7.45-3.91l1.41 1.41 1.79-1.8-1.41-1.41-1.79 1.8z"/></svg>';
const ICON_MOON = '<svg class="ico" viewBox="0 0 24 24"><path d="M12 3a9 9 0 109 9c0-.46-.04-.92-.1-1.36a5.389 5.389 0 01-4.4 2.26 5.403 5.403 0 01-3.14-9.8c-.44-.06-.9-.1-1.36-.1z"/></svg>';

const LAYER_ICON_PATH = {
  untrusted_source: "M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-1 17.93c-3.95-.49-7-3.85-7-7.93 0-.62.08-1.21.21-1.79L9 15v1c0 1.1.9 2 2 2v1.93z",
  agent_host: "M12 2a2 2 0 012 2c0 .74-.4 1.39-1 1.73V7h1a7 7 0 017 7h1v3h-1v1a2 2 0 01-2 2H5a2 2 0 01-2-2v-1H2v-3h1a7 7 0 017-7h1V5.73c-.6-.34-1-.99-1-1.73a2 2 0 012-2z",
  tool_capability: "M22.7 19l-9.1-9.1c.9-2.3.4-5-1.5-6.9-2-2-5-2.4-7.4-1.3L9 6 6 9 1.6 4.7C.4 7.1.9 10.1 2.9 12.1c1.9 1.9 4.6 2.4 6.9 1.5l9.1 9.1c.4.4 1 .4 1.4 0l2.3-2.3c.5-.4.5-1.1.1-1.4z",
  sensitive_asset: "M18 8h-1V6c0-2.76-2.24-5-5-5S7 3.24 7 6v2H6c-1.1 0-2 .9-2 2v10c0 1.1.9 2 2 2h12c1.1 0 2-.9 2-2V10c0-1.1-.9-2-2-2zm-6 9c-1.1 0-2-.9-2-2s.9-2 2-2 2 .9 2 2-.9 2-2 2zm3.1-9H8.9V6c0-1.71 1.39-3.1 3.1-3.1 1.71 0 3.1 1.39 3.1 3.1v2z",
  exfil_sink: "M19.35 10.04A7.49 7.49 0 0012 4C9.11 4 6.6 5.64 5.35 8.04A5.994 5.994 0 000 14c0 3.31 2.69 6 6 6h13c2.76 0 5-2.24 5-5 0-2.64-2.05-4.78-4.65-4.96z"
};

const I18N = {
  en: {
    subtitle: "Unified AI Agent & MCP Security Command Center",
    exportMenu: "Export",
    exportMd: "Copy Markdown",
    exportJson: "Export JSON",
    exportBadge: "Export Security Badge SVG",
    exportGraphML: "Export GraphML (Gephi / Cytoscape)",
    exportCytoscape: "Export Cytoscape.js JSON",
    chokeLabel: "Top Choke Points",
    exportedGraphML: "Downloaded GraphML 1.0 attack graph",
    exportedCytoscape: "Downloaded Cytoscape.js JSON graph",
    tooltipCentrality: (cb, bl) => `Betweenness ${cb} · Blast Radius ${bl}`,
    heatmapTitle: "Severity × Ecosystem Risk Heatmap",
    heatmapHint: "Click any cell to filter · j/k + Enter to triage",
    heatmapClear: "Reset Matrix Filter",
    cleanTitle: "Clean Security Posture (0 Findings)",
    cleanSub: "Zero vulnerabilities detected. Lock your baseline or proactively test your runtime defenses:",
    cleanActProbe: "Inspect Live MCP Server",
    cleanActProbeDesc: "Probe stdio or Streamable HTTP servers for hidden tool poisoning & rug pulls",
    cleanActRedteam: "Run Red-Team Arena",
    cleanActRedteamDesc: "Replay zero-risk attacks against Tricut's MCP, EchoLeak & LLM firewalls",
    cleanActLock: "Pin Ed25519 Supply-Chain Lockfile",
    cleanActLockDesc: "Sign SHA-256 hashes of all MCP configs & skills to catch future drift",
    exportedBadge: "Downloaded Shields-style SVG security badge (tricut-security-badge.svg)",
    printPdf: "Print / PDF",
    compareBaseline: "Compare Baseline JSON...",
    baselineLoaded: (n, r) => `Baseline compared: +${n} new regression(s), -${r} resolved`,
    baselineInvalid: "Invalid Tricut baseline JSON file",
    baselineClear: "Clear Baseline",
    tabShield: "Runtime & LLM",
    tabRedTeam: "Red-Team",
    tabHub: "Fleet Hub",
    tabToolkit: "Toolkit",
    tabInventory: "Inventory",
    navGrpPosture: "Posture & Graph",
    navGrpDefense: "Live Defense",
    navGrpSupply: "Supply Chain",
    navCollapse: "Collapse",
    targetCustomOpt: "Custom Repo Path...",
    targetPrompt: "Enter local repository directory path to audit:",
    targetSwitched: lbl => `Switched active target → ${lbl}`,
    gwHeading: "Embedded LLM API & A2A Security Gateway",
    gwSub: "Transparent loopback gateway with outbound secret/PII redaction, indirect prompt-injection blocking, runaway loop circuit breaker, and A2A delegation guard.",
    gwPortLbl: "Port",
    gwUpstreamLbl: "Upstream API URL",
    gwProtoLbl: "Protocol",
    gwPolicyLbl: "Policy",
    gwStartBtn: "Start Gateway",
    gwStopBtn: "Stop Gateway",
    gwProbeBtn: "Live 3-Vector Probe",
    gwCopyEnv: "Copy Env Export",
    gwOnline: addr => `ONLINE · ${addr}`,
    gwStandby: "STANDBY",
    gwStarted: addr => `LLM/A2A Gateway started on http://${addr}`,
    gwStopped: "LLM/A2A Gateway stopped",
    gwProbed: "Live 3-vector gateway defense probe completed!",
    gwStatReq: "Requests",
    gwStatRedact: "Secrets Redacted",
    gwStatInj: "Injections Blocked",
    gwStatLoop: "Circuit Breaks",
    gwStatA2A: "A2A Blocked",
    rtHeading: "80-Scenario Zero-Risk Red-Team Attack Arena",
    rtSub: "Executes 80 live OWASP Agentic Top 10 & MITRE ATLAS attacks in-memory against Tricut's Multi-Hop AST De-Obfuscator, Dual-Label IFC Smuggling & Slow-Drip Guard, Adaptive Semantic Guard, Wild-Env JSONC Resilience, Multi-Tenant Hub RBAC & Ed25519 Signed Policies, Canary Tripwire, Zero-Secret Broker, Intent Alignment, Signed Receipts, TOFU/ANSI/ArgInject & LLM/A2A Guards (zero host files touched).",
    rtRunBtn: "Run 80 Live Attacks",
    rtRunning: "Running 80 attacks...",
    rtRanOk: (d, n, ms) => `Red-Team Arena verified ${d}/${n} attacks defended in ${ms}ms`,
    rtEmpty: "Click 'Run 80 Live Attacks' above to verify Tricut's runtime defenses in memory.",
    rtChainOk: n => `✓ SHA-256 Audit Chain Verified (${n} entries)`,
    rtDefended: "DEFENDED ✓",
    rtFailed: "BYPASSED ✗",
    rtSbHeading: "Live Go Firewall Sandbox — Try to Bypass It Yourself",
    rtSbSub: "Edit any JSON-RPC / LLM / A2A frame below and fire it directly through Tricut's compiled Go PolicyEngine (real Go WASM in browser / real Go daemon locally). Try changing .env to README.md to watch BLOCKED flip to ALLOWED.",
    rtSbFire: "Fire at Go Engine (⌘↵)",
    rtSbHint: "Tip: Pick a preset or mutate any argument (e.g. .env → README.md, add an AWS key, or switch Strict ↔ Audit) to verify genuine engine decisions.",
    rtSbReady: "Ready — pick a preset or edit JSON and click Fire",
    rtSbFiring: "Executing in Go engine...",
    rtInspectBtn: "Inspect Packet →",
    rtLoadSandbox: "Load & Mutate in Live Sandbox ⚡",
    hubAvgLbl: "FLEET AVG",
    hubDistTitle: "Fleet Health Distribution",
    hubDistParts: (a, m, f) => [[`${a} Healthy (A/B)`, "#34a853"], [`${m} Warning (C/D)`, "#fbbc04"], [`${f} Critical (F)`, "#ea4335"]],
    hubKpis: [
      ["Reporting Nodes", "Workstations & CI"],
      ["Active Trifecta Chains", "Org-wide exfil paths"],
      ["Unique Shadow MCPs", "Deduplicated servers"],
      ["Runtime Blocks", "MCP · LLM · A2A"]
    ],
    hubFleetTitle: "Fleet Security Posture Leaderboard",
    hubMcpTitle: "Organization Shadow MCP Inventory",
    hubUntrusted: "Untrusted Only",
    hubEventsTitle: "Live Fleet Runtime Interceptions (MCP · LLM · A2A)",
    hubCopyPush: "Copy `--push-hub` CLI",
    hubThFleet: ["Node / Repo", "Score", "Grade", "Findings", "Chains", "Min-Cut"],
    hubThMcp: ["MCP Server", "Ecosystem", "Trust", "Nodes"],
    hubThEvents: ["Time", "Node", "Action", "Rule", "Tool / Model", "Reason"],
    hubSearchNode: "Filter nodes...",
    hubSearchMcp: "Search MCP...",
    hubNodeDrawer: "NODE POSTURE",
    hubMcpDrawer: "SHADOW MCP",
    hubDiscoveredMcps: "Discovered MCP Servers",
    hubInstalledOn: "Installed Across Nodes",
    hubRecCmd: "Recommended Hardening / Sandbox CLI",
    tkHeading: "Supply-Chain & Hardening Workbench",
    tkSub: "One-click CycloneDX 1.6 AI-BOM, traffic-aware Least-Privilege Policy synthesis, OS Kernel Sandbox profiles & 1-second Doctor readiness check.",
    tkBom: "AI-BOM (CycloneDX 1.6)",
    tkPolicy: "Zero-Trust Policy",
    tkSandbox: "OS Kernel Sandbox",
    tkDoctor: "Doctor & Lockfile",
    tkProbe: "Live MCP Inspector",
    tkAttest: "SLSA Attest & Suppressions",
    tkAttestHint: "Inspect the in-toto v1 / SLSA DSSE posture statement, copy Ed25519 sign/verify CLI commands, and manage time-bounded .tricut.yaml rule suppressions.",
    tkAttestPrune: "Prune Expired",
    tkAttestDownload: "Download In-Toto JSON",
    tkSupEmpty: "No active or expired suppressions configured in .tricut.yaml.",
    qqRelExec: "Edge: executes",
    qqRelExfil: "Edge: exfiltrates",
    qqRelSecret: "Edge: reads_secret",
    qqRelDelegate: "Edge: delegates",
    tkProbeHint: "Handshake any Streamable HTTP / JSON-RPC MCP server URL (or test our built-in poisoned MCP server demo) to inspect tools, resources, prompts, poisoning directives & SHA-256 Rug-Pull fingerprints.",
    tkProbeRun: "Inspect MCP URL",
    tkProbeDemo: "Inspect Demo Poisoned MCP",
    tkProbePlaceholder: "https://mcp.example.com/mcp or demo://poisoned-mcp",
    cmdkPlaceholder: "Jump to workspace, search findings, rules, assets, or run actions...",
    cmdkNoRes: "No matching workspace, rule, finding, or action.",
    aiReviewBtn: "AI Semantic Review",
    aiReviewRunning: "Analyzing finding...",
    suppressBtn: "Suppress / Allowlist",
    suppressReasonPh: "Reason (e.g. Isolated dev sandbox, accepted risk)",
    suppressExpPh: "Optional expiry (YYYY-MM-DD)",
    suppressApply: "Confirm Suppression",
    suppressedOk: r => `Suppressed rule ${r} and rescanned posture`,
    tkCopy: "Copy Output",
    tkDownload: "Download File",
    tkAllowNet: "Allow Outbound HTTPS (443)",
    tkLaunchCmd: "Ready-to-Run Command",
    tkRationale: "Synthesis Rationale",
    tkAllowedTools: "Allowed Tools",
    tkDeniedTools: "Denied High-Risk Tools",
    tkDoctorTitle: "1-Second Protection Readiness Diagnosis",
    tkLockTitle: "Cryptographic Rug-Pull Lockfile Status",
    tkLockMissing: "No `tricut.lock.json` baseline pinned in this workspace yet. Pin SHA-256 + Ed25519 signatures to detect silent Rug-Pulls:",
    tkLockClean: "✓ All assets match pinned SHA-256 lockfile baseline (0 Rug-Pull drift).",
    tkLockDrift: n => `⚠ Detected ${n} drifted/tampered asset(s) against lockfile!`,
    historyHeading: "Posture Score Evolution Timeline",
    historyDelta: (a, b, d) => `Trend ${a} → ${b} (${d >= 0 ? "+" : ""}${d})`,
    historyPointFmt: (c, s, g, ch) => `Commit ${c || "scan"} · Score ${s}/100 (${g}) · ${ch} Lethal Chains`,
    taintBadge: "Cross-Call Taint Firewall Active (TRICUT-RT-009)",
    compHeading: "Seven-Framework Governance & Compliance Matrix (NIST · ISO 42001 · EU AI Act · SOC 2 · MLPS/TC260 · OWASP · MITRE ATLAS)",
    navDemo: "Live Demo",
    navPlayground: "WASM Playground",
    navRadar: "Security Radar",
    mapLabel: "MAP",
    exportCompMd: "Export Compliance Markdown",
    exportExecBrief: "Export Executive Brief",
    exportedExecBrief: "Downloaded CISO Executive Board Brief (tricut-executive-brief.md)",
    exportedCompMd: "Downloaded compliance attestation report (tricut-compliance-report.md)",
    compControlsPassed: (p, n) => `${p}/${n} controls passed`,
    compColCtrl: "Control ID",
    compColTitle: "Governance Requirement",
    compColASI: "Mapped OWASP ASI",
    compColStatus: "Status",
    hotOnly: "Hot Paths Only",
    qqLabel: "Quick Queries:",
    qqRce: "RCE Egress Paths",
    qqSecrets: "Reaches Secrets",
    qqAutofix: "Auto-Fixable Cuts",
    stepAll: "Full Chain",
    stepLabels: ["1. Entry", "2. Agent", "3. Secret", "4. Exfil/RCE"],
    mechPills: { ingests: "① Inject", invokes: "② Invoke", accesses: "③ Secret", exfiltrates: "④ Exfil/RCE" },
    stepNarrations: [
      "Foothold: Untrusted skill, prompt, or remote source enters the AI agent context window.",
      "Pivot: Hijacked agent invokes a privileged MCP server, hook, or tool without isolation.",
      "Access: Tool reaches local sensitive credentials (.env, SSH/cloud keys, workspace secrets).",
      "Impact: Data exfiltration channel or arbitrary shell/RCE execution completes the Lethal Trifecta."
    ],
    stepCutNote: "✓ Severed by active Min-Cut simulation",
    stepPlay: "Play",
    stepPause: "Pause",
    stepPrev: "Previous Step",
    stepNext: "Next Step",
    zoomChain: "Zoom Chain",
    tabRules: "Rules Explorer",
    rulesHeading: "Built-In Bilingual YAML Detection Rules Catalog",
    searchRules: "Search Rule ID, CVE, OWASP ASI, DeepSeek/WorkBuddy/MCP...",
    copyRuleScaffold: "Copy `tricut rules new` CLI",
    rulesHitOnly: "Triggered Only",
    colRuleTitle: "Rule & Coverage",
    colRuleStatus: "Scan Status",
    ruleHit: "Triggered",
    ruleClean: "Clean",
    hitlSimulateBtn: "Simulate HITL Intercept",
    hitlPendingTitle: n => `Pending Human-in-the-Loop Approvals (${n})`,
    hitlAllowOnce: "Allow Once",
    hitlAllowSession: "Allow Session",
    hitlDeny: "Deny & Block",
    hitlResolved: d => `HITL verdict applied: ${d}`,
    hitlSimulated: "Injected live HITL intercept awaiting approval",
    qqStatusFmt: (lbl, n) => `${lbl} · ${n} matched nodes`,
    nodeChainSummary: n => `${n} Lethal Trifecta chain(s) traverse this vertex.`,
    drTabOverview: "Overview",
    drTabFindingOverview: "Overview",
    drTabFindings: "Findings",
    drTabEvidence: "Evidence",
    drTabChainsFix: "Chains & Fix",
    drTabRemediation: "Remediation",
    copyCmd: "Copy CLI",
    copiedCmd: "Command copied to clipboard",
    linkedChains: "Trifecta Chains Through This Node",
    shieldHeading: "Zero-Trust MCP Runtime Firewall (Live SSE Stream)",
    shieldNoLog: "No proxy audit log attached yet. Launch `tricut proxy --audit-log proxy.jsonl` and pass `--proxy-log proxy.jsonl` to `tricut ui` to stream live interceptions here:",
    shTotal: "Inspected Calls",
    shBlocked: "Blocked Threats",
    shSanitized: "Sanitized Poisoned Tools",
    shRedacted: "Redacted Secrets/PII",
    shAllowed: "Allowed Calls",
    shChainOk: n => `✓ SHA-256 Chain Verified (${n})`,
    shChainBad: ln => `⚠ Audit Chain Broken (Line ${ln})`,
    shColTime: "Timestamp",
    shColAction: "Action",
    shColRule: "Runtime Rule",
    shColTool: "MCP Tool / Direction",
    shColReason: "Zero-Trust Reason",
    liveFix: "One-Click Fix",
    rescan: "Re-Scan",
    postureTitle: "Security Posture Score",
    grade: "Grade",
    kpiAssets: "Discovered AI Assets",
    kpiEcosystems: n => n === 1 ? "1 Ecosystem" : `${n} Ecosystems`,
    kpiFindings: "Security Findings",
    kpiTrifecta: "Active Trifecta Chains",
    kpiMincut: "Min-Cut Actions",
    kpiElapsed: "Elapsed",
    kpiAutoFix: "auto-fixable (tricut fix)",
    kpiCutAll: n => n === 1 ? "minimal edit severs all chains" : "minimal edits sever all chains",
    kpiCleanChains: "All attack chains severed!",
    priorityHeadline: "Top Priority Min-Cut Recommendation",
    priorityClean: "Zero Lethal Trifecta chains detected — workstation & repository posture is healthy.",
    priorityCTA: "Simulate Cut",
    tabGraph: "Attack Graph",
    tabFindings: "Findings",
    tabOwasp: "Compliance",
    tabAssets: "AI Assets",
    graphHeading: "5-Tier Directed Capability Attack Graph G=(V,E)",
    graphSearch: "Filter nodes...",
    focusChain: "Focus #1 Chain",
    allOverview: "Overview",
    playTour: "Play Tour",
    stopTour: "Stop Tour",
    legendHot: "Active Attack Pulse",
    legendCut: "Severed by Min-Cut",
    legendHover: "Connected Flow",
    resetView: "Fit",
    fullscreen: "Fullscreen",
    exitFullscreen: "Exit",
    clearFocus: "Show All",
    tooltipRisk: (r, n) => `Risk ${r}/10 · ${n} finding(s)`,
    graphHint: "Drag to pan · Ctrl/⌘+scroll or +/- to zoom toward cursor · double-click canvas to fit/reset · hover nodes to illuminate connected flows · check Min-Cut fixes to sever paths.",
    graphCanvasHint: "Drag pan · ⌘/Ctrl+Scroll zoom · Dbl-click fit",
    dblFitMsg: "Fitted focused attack chain",
    dblResetMsg: "Graph view reset to 100%",
    demoGuideTitle: "30s Interactive Tour",
    demoStep1: "Focus Chain #1",
    demoStep2: "Simulate 2-Edit Min-Cut",
    demoStep3: "Play 4-Step Attack",
    demoStep4: "Fullscreen Graph (F)",
    demoStep5: "Audit Your Config in WASM →",
    mincutHeading: "Min-Cut What-If Hardening Simulator",
    simAll: "Simulate All",
    simClear: "Reset",
    pathsHeading: "Lethal Trifecta Chains",
    noPaths: "No composite Lethal Trifecta chains detected — clean architectural isolation.",
    simStatus: (cut, total, before, after) => `Severing ${cut}/${total} chains · Score: ${before} → ${after}`,
    cutsLabel: n => `cuts ${n} chain(s)`,
    costLabel: c => `cost ${c}`,
    cutStamp: "SEVERED",
    autofixOnly: "Auto-Fixable Only",
    viewTable: "Table",
    viewCards: "Cards",
    searchFindings: "Search Rule ID, CVE, OWASP ASI, file path, or evidence...",
    searchAssets: "Search asset name, path, or capability...",
    allAdapters: "All Ecosystems",
    allKinds: "All Asset Kinds",
    allSev: "All",
    allTrust: "All Trust Levels",
    colSev: "Severity",
    colRule: "Rule / CVE / OWASP",
    colFinding: "Finding & Evidence",
    colLoc: "Location",
    colFix: "Remediation",
    colAssetName: "Asset & Path",
    colAssetKind: "Kind",
    colAdapter: "Ecosystem",
    colTrust: "Trust",
    colCaps: "Capabilities",
    colHash: "SHA-256",
    owaspHeading: "OWASP Top 10 for Agentic Applications (ASI01–ASI10)",
    owaspHint: "Select any category card to filter matching findings",
    owaspPass: "Pass",
    owaspScore: (p, r) => `${p}/10 Categories Clean · ${r} At Risk`,
    owaspFindings: n => `${n} finding(s)`,
    noMatch: "No items match the current filter.",
    copiedMd: "Markdown audit summary copied to clipboard",
    copyMermaid: "Copy Mermaid",
    copiedMermaid: "Mermaid attack graph copied to clipboard",
    mNodes: "Vertices",
    mEdges: "Edges",
    mDensity: "Density",
    mBlast: "Max Blast Radius",
    mSolver: "Min-Cut Solver",
    shortcutsTitle: "Keyboard Shortcuts",
    fixModalTitle: "Rollback-Safe Auto-Hardening Preview (Unified Diff)",
    fixNone: "All auto-fixable findings are already hardened.",
    fixConfirm: "Apply & Create Snapshot",
    fixConfirmN: n => `Apply ${n} Selected & Backup Snapshot`,
    fixSelectHint: (sel, tot) => `Selected ${sel} of ${tot} patch(es) for atomic hardening`,
    fixSelectAll: "Select All",
    fixSelectNone: "None",
    exportedSvg: "Exported high-res SVG attack graph (tricut-attack-graph.svg)",
    exportedPng: "Exported 2x Retina PNG attack graph (tricut-attack-graph.png)",
    fixApplied: snap => `Applied hardening patches (snapshot ${snap})`,
    fixUndo: "UNDO ROLLBACK",
    fixRestored: "Snapshot restored byte-for-byte",
    cancel: "Cancel",
    close: "Close",
    rescanning: "Running live security scan...",
    rescanDone: "Live scan refreshed",
    secDesc: "Technical Description",
    secEvidence: "Matched Evidence",
    secLoc: "File Location",
    secFix: "Recommended Hardening",
    secRefs: "References & Standards",
    secNodeInfo: "Graph Vertex Metadata",
    secNodeFindings: "Linked Findings on This Asset",
    layers: {
      untrusted_source: "1. Untrusted Input",
      agent_host: "2. Agent Context",
      tool_capability: "3. Tools / MCP / Hooks",
      sensitive_asset: "4. Sensitive Assets",
      exfil_sink: "5. Exfil / RCE Sink"
    },
    sev: { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" }
  },
  zh: {
    subtitle: "AI Agent 与 MCP 能力攻击面图谱 · 致命三角最小割安全控制台",
    exportMenu: "导出报告",
    exportMd: "复制 Markdown",
    exportJson: "导出 JSON",
    exportBadge: "导出安全徽章 SVG",
    exportGraphML: "导出 GraphML (Gephi / Cytoscape)",
    exportCytoscape: "导出 Cytoscape.js JSON",
    chokeLabel: "关键结构瓶颈",
    exportedGraphML: "已下载 GraphML 1.0 攻击面图文件",
    exportedCytoscape: "已下载 Cytoscape.js JSON 图数据",
    tooltipCentrality: (cb, bl) => `介数中心性 ${cb} · 爆炸半径 ${bl}`,
    heatmapTitle: "严重度 × 生态风险热力矩阵",
    heatmapHint: "点击任意单元格即时筛选 · 支持 j/k + Enter 键盘快审",
    heatmapClear: "重置矩阵筛选",
    cleanTitle: "安全态势零风险（0 条漏洞）",
    cleanSub: "当前目标未检出静态配置风险。建议锁定基线或执行主动红队验防：",
    cleanActProbe: "实时 MCP 服务器安全体检",
    cleanActProbeDesc: "探测 stdio 或 HTTP MCP 服务隐藏投毒与 Rug-Pull 变更",
    cleanActRedteam: "运行红队演练沙箱",
    cleanActRedteamDesc: "零风险回放 MCP、EchoLeak 与 LLM 网关攻击用例验证防线",
    cleanActLock: "生成 Ed25519 供应链锁文件",
    cleanActLockDesc: "签名锁定全部 MCP 与 Skill 文件哈希以防范后续篡改",
    exportedBadge: "已导出 GitHub README 安全评级徽章 (tricut-security-badge.svg)",
    printPdf: "打印 / PDF",
    compareBaseline: "导入基线 JSON 对比...",
    baselineLoaded: (n, r) => `已完成基线对比：新增 ${n} 项回归风险，已修复 ${r} 项`,
    baselineInvalid: "无效的 Tricut 基线 JSON 文件",
    baselineClear: "清除对比",
    tabShield: "运行时防线",
    historyHeading: "安全态势评分演化曲线",
    historyDelta: (a, b, d) => `趋势 ${a} → ${b} (${d >= 0 ? "+" : ""}${d})`,
    historyPointFmt: (c, s, g, ch) => `提交 ${c || "扫描"} · 评分 ${s}/100 (${g}) · ${ch} 条致命链`,
    taintBadge: "跨调用致命三要素污点防火墙已启用 (TRICUT-RT-009)",
    compHeading: "七大安全合规治理矩阵（NIST · ISO 42001 · 欧盟 AI 法案 · SOC 2 · 等保/TC260 · OWASP · MITRE ATLAS）",
    navDemo: "交互演示台",
    navPlayground: "WASM 试用",
    navRadar: "安全雷达榜",
    mapLabel: "缩略图",
    exportCompMd: "导出合规 Markdown 报告",
    exportExecBrief: "导出管理层简报",
    exportedExecBrief: "已下载 CISO 管理层安全与合规简报 (tricut-executive-brief.md)",
    exportedCompMd: "已导出多标准合规评估报告 (tricut-compliance-report.md)",
    compControlsPassed: (p, n) => `${p}/${n} 项控制项通过`,
    compColCtrl: "控制项编号",
    compColTitle: "合规控制要求",
    compColASI: "关联 OWASP ASI",
    compColStatus: "合规状态",
    hotOnly: "仅看高危节点",
    qqLabel: "快捷图查询：",
    qqRce: "直通 RCE 出口",
    qqSecrets: "触及敏感密钥",
    qqAutofix: "可一键加固割边",
    stepAll: "完整攻击链",
    stepLabels: ["① 不可信入口", "② 劫持智能体", "③ 越权取密", "④ 外泄 / RCE"],
    mechPills: { ingests: "① 注入", invokes: "② 调用", accesses: "③ 窃密", exfiltrates: "④ 外泄/RCE" },
    stepNarrations: [
      "入口落脚点：恶意 Skill、投毒规则或远程不可信输入进入 AI 智能体上下文。",
      "横向跳转：被劫持的智能体在缺乏隔离的情况下自动触发高权限 MCP / Hook / 工具。",
      "凭证触达：工具能力直连宿主机敏感资产（.env 密钥、SSH/云凭证或工作区机密）。",
      "致命闭环：数据经外部网络通道或任意 Shell / RCE 出口外泄，形成完整致命三角链。"
    ],
    stepCutNote: "✓ 当前最小割推演已在此链路完成斩断",
    stepPlay: "播放",
    stepPause: "暂停",
    stepPrev: "上一步",
    stepNext: "下一步",
    zoomChain: "聚焦缩放",
    tabRules: "规则库矩阵",
    rulesHeading: "内置双语 YAML 安全检测规则库（含国产 AI Agent 规则）",
    searchRules: "搜索规则 ID、CVE、OWASP ASI、DeepSeek/WorkBuddy/MCP...",
    copyRuleScaffold: "复制新规则脚手架命令",
    rulesHitOnly: "仅看本次命中",
    colRuleTitle: "规则名称与原理摘要",
    colRuleStatus: "本次状态",
    ruleHit: "本次命中",
    ruleClean: "安全通过",
    hitlSimulateBtn: "模拟拦截审批",
    hitlPendingTitle: n => `待人工实时审批的高危拦截请求（${n}）`,
    hitlAllowOnce: "放行一次",
    hitlAllowSession: "会话白名单",
    hitlDeny: "拒绝并阻断",
    hitlResolved: d => `已完成人工审批裁决：${d}`,
    hitlSimulated: "已触发模拟高危 MCP 调用，等待人工审批",
    qqStatusFmt: (lbl, n) => `${lbl} · 命中 ${n} 个关联节点`,
    nodeChainSummary: n => `共 ${n} 条致命三角复合攻击链途经此节点（可在“攻击链与加固”页签点击聚焦）。`,
    drTabOverview: "资产概览",
    drTabFindingOverview: "原理解析",
    drTabFindings: "关联风险",
    drTabEvidence: "证据与定位",
    drTabChainsFix: "攻击链与加固",
    drTabRemediation: "加固方案",
    copyCmd: "复制命令",
    copiedCmd: "加固命令已复制到剪贴板",
    linkedChains: "途经此节点的致命三角链",
    shieldHeading: "零信任 MCP 运行时防火墙（实时 SSE 事件流）",
    shieldNoLog: "当前尚未挂载运行时代理日志。启动 `tricut proxy --audit-log proxy.jsonl` 并在 `tricut ui` 中传入 `--proxy-log proxy.jsonl` 即可实时观测拦截态势：",
    shTotal: "实时检测事件",
    shBlocked: "已阻断高危调用",
    shSanitized: "已剥离投毒工具",
    shRedacted: "已脱敏密钥 / PII",
    shAllowed: "安全放行调用",
    shChainOk: n => `✓ SHA-256 哈希存证完整 (${n})`,
    shChainBad: ln => `⚠ 审计哈希链异常（第 ${ln} 行）`,
    shColTime: "时间",
    shColAction: "处置动作",
    shColRule: "运行时规则",
    shColTool: "MCP 工具 / 方向",
    shColReason: "零信任拦截原因",
    tabRedTeam: "红队靶场",
    tabHub: "舰队大屏",
    tabToolkit: "工具箱",
    tabInventory: "资产规则",
    navGrpPosture: "态势与图谱",
    navGrpDefense: "实时防护",
    navGrpSupply: "供应链与资产",
    navCollapse: "收起导航",
    targetCustomOpt: "输入自定义仓库路径...",
    targetPrompt: "请输入需要实时审计的本地仓库目录路径：",
    targetSwitched: lbl => `已热切换扫描目标 → ${lbl}`,
    gwHeading: "内置大模型 API 与 A2A 透明安全网关",
    gwSub: "本地回环透明网关：实时出站密钥/PII 脱敏、间接提示词注入拦截、失控 Agent 死循环熔断器与 A2A 跨智能体越权防火墙。",
    gwPortLbl: "监听端口",
    gwUpstreamLbl: "上游模型 API 地址",
    gwProtoLbl: "协议模式",
    gwPolicyLbl: "防护策略",
    gwStartBtn: "启动网关",
    gwStopBtn: "停止网关",
    gwProbeBtn: "三向量实时探针测试",
    gwCopyEnv: "复制接入环境变量",
    gwOnline: addr => `运行中 · ${addr}`,
    gwStandby: "待机中",
    gwStarted: addr => `大模型 / A2A 安全网关已启动：http://${addr}`,
    gwStopped: "大模型 / A2A 安全网关已停止",
    gwProbed: "已完成三向量实时网关攻防探针验证！",
    gwStatReq: "已检请求",
    gwStatRedact: "密钥脱敏",
    gwStatInj: "注入阻断",
    gwStatLoop: "循环熔断",
    gwStatA2A: "A2A 拦截",
    rtHeading: "80 场景零风险内存红队攻防靶场",
    rtSub: "完全在内存中对多跳反混淆/动态反射引擎、双标签 IFC 防编码走私与慢速滴漏重组、自适应多语言语义防线、野路子 JSONC/BOM 容错、多租户 Hub RBAC 与 Ed25519 签名策略分发、主动蜜罐诱饵、零密钥凭证代理、意图对齐、签名回执、TOFU/ANSI/参数注入与 LLM/A2A 网关发起 80 项 OWASP ASI & MITRE ATLAS 攻击验证（零文件写入）。",
    rtRunBtn: "运行 80 项实时攻击",
    rtRunning: "正在执行 80 项攻击...",
    rtRanOk: (d, n, ms) => `红队演练完成：成功防御 ${d}/${n} 项攻击（耗时 ${ms}ms）`,
    rtEmpty: "点击右上角「运行 80 项实时攻击」立即校验全部运行时安全防线。",
    rtChainOk: n => `✓ SHA-256 审计哈希链完整 (${n} 条存证)`,
    rtDefended: "已拦截 ✓",
    rtFailed: "未拦住 ✗",
    rtSbHeading: "实时 Go 防火墙攻防沙箱 — 亲手魔改载荷测绕过",
    rtSbSub: "直接修改下方任意 JSON-RPC / LLM / A2A 报文并打向真实编译的 Go PolicyEngine（线上跑真实 Go WASM，本地跑真实 Go 守护进程）。试试把 .env 改成 README.md，亲眼看它从 BLOCKED 变为 ALLOWED。",
    rtSbFire: "发给 Go 引擎实测 (⌘↵)",
    rtSbHint: "提示：可切换任意样例或手动修改参数（如把 .env 改为 README.md、塞入 AWS 密钥、切换 Strict/Audit 模式），实时验证真实 Go 引擎判定而非前端假动画。",
    rtSbReady: "就绪 — 选择样例或自由编辑 JSON 后点击发包实测",
    rtSbFiring: "正在真实 Go 引擎中执行...",
    rtInspectBtn: "查看原始报文 →",
    rtLoadSandbox: "载入实时沙箱并魔改测试 ⚡",
    hubAvgLbl: "集群均分",
    hubDistTitle: "全组织健康度分布",
    hubDistParts: (a, m, f) => [[`${a} 健康 (A/B)`, "#34a853"], [`${m} 预警 (C/D)`, "#fbbc04"], [`${f} 高危 (F)`, "#ea4335"]],
    hubKpis: [
      ["纳管节点 / 仓库", "已接入开发机与 CI"],
      ["活跃致命三要素链", "全组织外泄攻击路径"],
      ["组织影子 MCP 总数", "跨节点去重盘点"],
      ["运行时拦截事件", "MCP · 大模型 · A2A"]
    ],
    hubFleetTitle: "集群安全态势排行榜（高危优先）",
    hubMcpTitle: "全组织影子 MCP 资产台账",
    hubUntrusted: "仅看不可信",
    hubEventsTitle: "集群实时运行时拦截流（MCP · 大模型网关 · A2A）",
    hubCopyPush: "复制 `--push-hub` 上报命令",
    hubThFleet: ["节点 / 仓库", "安全评分", "评级", "漏洞数", "致命链", "最小割"],
    hubThMcp: ["MCP 服务", "所属生态", "信任度", "覆盖节点"],
    hubThEvents: ["时间", "来源节点", "动作", "规则 ID", "工具 / 模型", "拦截原因"],
    hubSearchNode: "筛选节点名称...",
    hubSearchMcp: "搜索 MCP 服务...",
    hubNodeDrawer: "节点安全详情",
    hubMcpDrawer: "影子 MCP 治理",
    hubDiscoveredMcps: "该节点发现的 MCP 服务",
    hubInstalledOn: "检出该 MCP 的组织节点",
    hubRecCmd: "推荐一键沙箱 / 最小割加固命令",
    tkHeading: "供应链 AI-BOM 与加固工具箱",
    tkSub: "一站式生成 CycloneDX 1.6 AI-BOM、最小权限 YAML 策略、操作系统内核级沙箱配置及 1 秒安全就绪体检。",
    tkBom: "AI-BOM 资产清单",
    tkPolicy: "最小权限策略",
    tkSandbox: "OS 内核沙箱",
    tkDoctor: "体检与锁文件",
    tkProbe: "MCP 实时体检",
    tkAttest: "SLSA 证明与豁免",
    tkAttestHint: "查看标准 in-toto v1 / SLSA DSSE 安全态势证明，一键复制 Ed25519 签发/验签命令，并统一管理 .tricut.yaml 规则豁免生命周期。",
    tkAttestPrune: "清理已过期豁免",
    tkAttestDownload: "下载 In-Toto 证明 JSON",
    tkSupEmpty: ".tricut.yaml 中暂无已配置或已过期的规则豁免。",
    qqRelExec: "边关系：executes",
    qqRelExfil: "边关系：exfiltrates",
    qqRelSecret: "边关系：reads_secret",
    qqRelDelegate: "边关系：delegates",
    tkProbeHint: "输入任意远程 Streamable HTTP / JSON-RPC MCP 服务地址（或一键体验内置投毒 MCP 靶场），实时握手枚举 Tools/Resources/Prompts、揪出投毒指令并生成 SHA-256 防篡改指纹。",
    tkProbeRun: "实时握手体检",
    tkProbeDemo: "一键体验投毒 MCP 靶场",
    tkProbePlaceholder: "https://mcp.example.com/mcp 或 demo://poisoned-mcp",
    cmdkPlaceholder: "搜索工作区、漏洞、规则、资产或执行快捷指令...",
    cmdkNoRes: "未找到匹配的工作区、规则或操作。",
    aiReviewBtn: "AI 语义深度复核",
    aiReviewRunning: "正在进行语义研判...",
    suppressBtn: "忽略 / 加入白名单",
    suppressReasonPh: "豁免原因（例如：开发沙箱内已隔离）",
    suppressExpPh: "可选过期日期 (YYYY-MM-DD)",
    suppressApply: "确认写入豁免",
    suppressedOk: r => `已豁免规则 ${r} 并重新计算安全态势`,
    tkCopy: "复制内容",
    tkDownload: "下载文件",
    tkAllowNet: "允许出站 HTTPS (443)",
    tkLaunchCmd: "一键沙箱启动命令",
    tkRationale: "策略合成依据",
    tkAllowedTools: "白名单允许工具",
    tkDeniedTools: "强制禁用高危工具",
    tkDoctorTitle: "1 秒工作站与仓库安全就绪体检",
    tkLockTitle: "防 Rug-Pull 加密锁文件校验状态",
    tkLockMissing: "当前工作区尚未初始化 `tricut.lock.json` 哈希基线。建议签发 SHA-256 + Ed25519 锁文件防范静默投毒：",
    tkLockClean: "✓ 全部资产均与锁定基线哈希完全一致（0 项 Rug-Pull 篡改漂移）。",
    tkLockDrift: n => `⚠ 检测到 ${n} 项资产相对锁文件发生漂移或篡改！`,
    liveFix: "一键安全加固",
    rescan: "实时重扫",
    postureTitle: "综合安全健康评分",
    grade: "评级",
    kpiAssets: "已发现 AI 资产",
    kpiEcosystems: n => `${n} 类生态适配器`,
    kpiFindings: "检出安全漏洞",
    kpiTrifecta: "活跃致命三角链",
    kpiMincut: "最小割加固项",
    kpiElapsed: "耗时",
    kpiAutoFix: "项支持 tricut fix 加固",
    kpiCutAll: n => "项最小改动斩断全部链",
    kpiCleanChains: "全部致命攻击链已切断！",
    priorityHeadline: "首要最小割加固洞察（性价比最高）",
    priorityClean: "未发现跨工具致命三角攻击链，当前智能体安全边界隔离良好。",
    priorityCTA: "一键模拟斩断",
    tabGraph: "攻击图",
    tabFindings: "风险修复",
    tabOwasp: "合规治理",
    tabAssets: "AI 资产清单",
    graphHeading: "五层有向能力攻击面图谱 G=(V,E)",
    graphSearch: "搜索节点高亮...",
    focusChain: "聚焦首条链",
    allOverview: "全景视图",
    playTour: "演示轮播",
    stopTour: "停止轮播",
    legendHot: "高危攻击脉冲流",
    legendCut: "最小割已斩断",
    legendHover: "关联数据流",
    resetView: "自适应",
    fullscreen: "全屏",
    exitFullscreen: "退出全屏",
    clearFocus: "显示全景",
    tooltipRisk: (r, n) => `风险 ${r}/10 · ${n} 条关联漏洞`,
    graphHint: "按住画布拖拽平移 · Ctrl/⌘+滚轮以鼠标为中心缩放 · 双击画布自适应/重置 · 悬停节点实时点亮关联路径 · 勾选最小割加固项可在断边实时生成绿色 ✓ 切断盾牌。",
    graphCanvasHint: "拖拽平移 · ⌘/Ctrl+滚轮缩放 · 双击自适应",
    dblFitMsg: "已自适应聚焦攻击链",
    dblResetMsg: "攻击图视图已重置为 100%",
    demoGuideTitle: "30 秒互动导览",
    demoStep1: "聚焦首条致命链",
    demoStep2: "模拟 2 步最小割斩断",
    demoStep3: "回放 4 步攻击剧本",
    demoStep4: "沉浸全屏攻击图 (F)",
    demoStep5: "去 WASM 测你的配置 →",
    mincutHeading: "最小割实时加固推演器",
    simAll: "全部模拟",
    simClear: "重置",
    pathsHeading: "致命三角复合攻击链",
    noPaths: "未检测到跨工具致命三角（Lethal Trifecta）复合攻击链，隔离态势良好。",
    simStatus: (cut, total, before, after) => `已模拟斩断 ${cut}/${total} 条攻击链 · 预计评分 ${before} → ${after}`,
    cutsLabel: n => `斩断 ${n} 条链`,
    costLabel: c => `代价 ${c}`,
    cutStamp: "已斩断",
    autofixOnly: "仅看可一键修复",
    viewTable: "表格",
    viewCards: "卡片",
    searchFindings: "搜索规则 ID、CVE、OWASP ASI、文件路径或命中证据...",
    searchAssets: "搜索资产名称、路径或能力标签...",
    allAdapters: "全部生态适配器",
    allKinds: "全部资产类型",
    allSev: "全部",
    allTrust: "全部信任级别",
    colSev: "风险等级",
    colRule: "规则 / CVE / OWASP",
    colFinding: "漏洞名称与命中证据",
    colLoc: "定位路径",
    colFix: "加固建议",
    colAssetName: "资产名称与路径",
    colAssetKind: "类型",
    colAdapter: "所属生态",
    colTrust: "信任度",
    colCaps: "能力标签",
    colHash: "SHA-256 指纹",
    owaspHeading: "OWASP Agentic Top 10（ASI01–ASI10）合规评估矩阵",
    owaspHint: "点击任意分类卡片即可快速筛选对应安全漏洞",
    owaspPass: "安全通过",
    owaspScore: (p, r) => `${p}/10 项安全通过 · ${r} 项存在风险`,
    owaspFindings: n => `检出 ${n} 项风险`,
    noMatch: "当前筛选条件下暂无匹配结果。",
    copiedMd: "已复制 Markdown 安全体检摘要到剪贴板",
    copyMermaid: "复制 Mermaid 图",
    copiedMermaid: "已复制 Mermaid 攻击面流程图到剪贴板",
    mNodes: "节点数",
    mEdges: "有向边",
    mDensity: "攻击面密度",
    mBlast: "最大爆炸半径",
    mSolver: "最小割求解器",
    shortcutsTitle: "全局快捷键指南",
    fixModalTitle: "快照可回滚一键加固预览（行级 Unified Diff）",
    fixNone: "当前所有可自动修复项均已加固完成。",
    fixConfirm: "确认应用加固（自动备份快照）",
    fixConfirmN: n => `应用已选 ${n} 项加固（自动备份快照）`,
    fixSelectHint: (sel, tot) => `已勾选 ${sel} / ${tot} 个配置文件，支持逐项审阅 Diff 后原子写入`,
    fixSelectAll: "全选",
    fixSelectNone: "全不选",
    exportedSvg: "已导出高清矢量攻击图 (tricut-attack-graph.svg)",
    exportedPng: "已导出 2× 高清 PNG 攻击图 (tricut-attack-graph.png)",
    fixApplied: snap => `已完成安全加固并创建快照 ${snap}`,
    fixUndo: "一键撤销回滚",
    fixRestored: "已从快照字节级无损回滚",
    cancel: "取消",
    close: "关闭",
    rescanning: "正在执行实时扫描...",
    rescanDone: "实时扫描已更新",
    secDesc: "漏洞原理解析",
    secEvidence: "命中证据片段",
    secLoc: "文件定位",
    secFix: "推荐加固方案",
    secRefs: "参考链接与安全标准",
    secNodeInfo: "攻击图节点属性",
    secNodeFindings: "关联到此资产的安全风险",
    layers: {
      untrusted_source: "1. 不可信输入源",
      agent_host: "2. 智能体上下文",
      tool_capability: "3. 工具 / MCP / Hook",
      sensitive_asset: "4. 宿主机敏感资产",
      exfil_sink: "5. 外泄 / RCE 出口"
    },
    sev: { critical: "严重", high: "高危", medium: "中危", low: "低危", info: "提示" }
  }
};

try {
  localStorage.removeItem("tricut_lang");
  localStorage.removeItem("tricut_suite_lang");
  localStorage.removeItem("tricut_pg_lang");
  localStorage.removeItem("tricut_radar_lang");
} catch {}
const URL_LANG = (typeof window !== "undefined" && window.location) ? new URLSearchParams(window.location.search).get("lang") : "";
let _sessionLang = "";
try { _sessionLang = sessionStorage.getItem("tricut_session_lang") || ""; } catch {}
let LANG = (URL_LANG || _sessionLang || DATA.default_lang || "en") === "zh" ? "zh" : "en";
const CURATED_THEMES = [
  { id: "dark",      en: "Obsidian Aurora",   zh: "极光黑曜（默认）", mode: "dark",  sw: ["#090b10", "#60a5fa", "#a78bfa"] },
  { id: "light",     en: "Ice Precision",     zh: "冰川浅灰",         mode: "light", sw: ["#f6f8fc", "#2563eb", "#059669"] },
  { id: "cyber",     en: "Cyber-SOC Matrix",  zh: "赛博终端绿",       mode: "dark",  sw: ["#050a07", "#00ff41", "#ff3b3b"] },
  { id: "tokyo",     en: "Tokyo Dusk",        zh: "东京暗紫",         mode: "dark",  sw: ["#0f0f23", "#818cf8", "#fb923c"] },
  { id: "nordic",    en: "Arctic Slate",      zh: "北欧深蓝",         mode: "dark",  sw: ["#020617", "#38bdf8", "#22c55e"] },
  { id: "editorial", en: "Swiss Warm Paper",  zh: "瑞士暖纸",         mode: "light", sw: ["#fffbeb", "#d97706", "#1d4ed8"] }
];
const _savedTheme = localStorage.getItem("tricut_suite_theme") || localStorage.getItem("tricut_theme_v2") || "dark";
let THEME = CURATED_THEMES.some(x => x.id === _savedTheme) ? _savedTheme : "dark";
function isDarkTheme() {
  const meta = CURATED_THEMES.find(x => x.id === THEME);
  return !meta || meta.mode === "dark";
}
const ICO_BOLT = '<svg class="ico ico-sm" aria-hidden="true" viewBox="0 0 24 24"><path d="M13 2L4 14h7l-1 8 9-12h-7l1-8z"/></svg>';
const ICO_TARGET = '<svg class="ico ico-sm" aria-hidden="true" viewBox="0 0 24 24"><path d="M12 2a10 10 0 1010 10A10 10 0 0012 2zm0 18a8 8 0 118-8 8 8 0 01-8 8zm0-12a4 4 0 104 4 4 4 0 00-4-4z"/></svg>';
const ICO_DOWNLOAD = '<svg class="ico ico-sm" aria-hidden="true" viewBox="0 0 24 24"><path d="M5 20h14v-2H5v2zm7-18v12.17l3.59-3.58L17 12l-5 5-5-5 1.41-1.41L11 14.17V2h1z"/></svg>';
let selectedPathIdx = -1;
let hoveredNodeId = "";
let simChecked = new Set();
let activeSev = "all";
let activeASI = "";
let activeTrust = "";
let activeAssetAdapter = "";
let autofixOnly = false;
let hotNodesOnly = false;
let quickQuery = ""; // "" | "rce" | "secrets" | "autofix"
let activeStep = 0;  // 0 = full focused chain, 1..4 = chronological hop focus
let stepTimer = null;
const GRAPH_W = 1460;
let lastGraphH = 580;
let drawerTab = 0;
let findingsView = "table";
let baselineData = null;
let baselineNewKeys = new Set();
let proxyEvents = [];
let proxyApprovals = [];
let proxyChain = { valid: true, entries: 0 };
let proxyEnabled = false;
let shieldFilter = "all";
let rulesSevFilter = "all";
let rulesHitOnly = false;
let graphScale = 1, graphTX = 0, graphTY = 0;
let nodePos = {};
let lastDisplayedScore = 0;
let tourTimer = null;
let openDrawerState = null;

const esc = s => String(s == null ? "" : s).replace(/[&<>"']/g, m => ({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[m]));
const jsAttr = s => esc(JSON.stringify(String(s == null ? "" : s)));
const safeHref = u => /^https?:\/\//i.test(String(u || "").trim()) ? esc(String(u).trim()) : "#";
const pick = (en, zh) => (LANG === "zh" && zh) ? zh : (en || zh || "");
const T = () => I18N[LANG];
function shortPath(p) {
  if (!p) return "";
  const parts = String(p).replace(/\\/g, "/").split("/").filter(Boolean);
  if (parts.length <= 3) return parts.join("/");
  return "…/" + parts.slice(-3).join("/");
}
function cleanNodeLabel(lbl, adapter) {
  if (!lbl) return "";
  let s = String(lbl).replace(/^\[(skill|mcp_server|mcp_tool|rule_file|hook|git_hook|workflow|container|port_listener|agent|secret_file)\]\s*/i, "");
  if (adapter && s.endsWith(" (" + adapter + ")")) {
    s = s.slice(0, -(" (" + adapter + ")").length);
  }
  return s;
}
function toggleExportMenu(e) {
  if (e) e.stopPropagation();
  const menu = document.getElementById("export-menu");
  const btn = document.getElementById("export-menu-btn");
  const open = !menu.classList.contains("open");
  menu.classList.toggle("open", open);
  btn.setAttribute("aria-expanded", String(open));
}
function closeExportMenu() {
  const menu = document.getElementById("export-menu");
  const btn = document.getElementById("export-menu-btn");
  if (menu) menu.classList.remove("open");
  if (btn) btn.setAttribute("aria-expanded", "false");
}
document.addEventListener("click", e => {
  if (!e.target.closest("#export-menu-wrap")) closeExportMenu();
  if (!e.target.closest("#theme-menu-wrap")) closeThemeMenu();
});

// Material 3 Ink Ripple
document.addEventListener("pointerdown", e => {
  const host = e.target.closest(".ripple-host");
  if (!host) return;
  const rect = host.getBoundingClientRect();
  const size = Math.max(rect.width, rect.height);
  const span = document.createElement("span");
  span.className = "md-ripple";
  span.style.width = span.style.height = size + "px";
  span.style.left = (e.clientX - rect.left - size / 2) + "px";
  span.style.top = (e.clientY - rect.top - size / 2) + "px";
  host.appendChild(span);
  setTimeout(() => span.remove(), 580);
});

function showSnackbar(msg, actionLabel, actionFn) {
  const el = document.getElementById("snackbar");
  el.innerHTML = `<span>${esc(msg)}</span>`;
  if (actionLabel && actionFn) {
    const b = document.createElement("button");
    b.className = "sb-act";
    b.textContent = actionLabel;
    b.onclick = () => { el.classList.remove("show"); actionFn(); };
    el.appendChild(b);
  }
  el.classList.add("show");
  clearTimeout(window.__sbT);
  window.__sbT = setTimeout(() => el.classList.remove("show"), actionLabel ? 7000 : 2600);
}

function pulseProgress(ms) {
  const bar = document.getElementById("g-progress");
  bar.classList.remove("done");
  clearTimeout(window.__pbT);
  if (ms > 0) window.__pbT = setTimeout(() => bar.classList.add("done"), ms);
}

function animateScoreNumber(el, from, to, dur) {
  const start = performance.now();
  function frame(now) {
    const p = Math.min(1, (now - start) / dur);
    const eased = 1 - Math.pow(1 - p, 3);
    el.textContent = Math.round(from + (to - from) * eased);
    if (p < 1) requestAnimationFrame(frame);
  }
  requestAnimationFrame(frame);
}

function positionTabIndicator() {
  const nav = document.getElementById("tabs-nav");
  const active = nav.querySelector(".tab-btn.active");
  const ind = document.getElementById("tab-indicator");
  if (!active || !ind) return;
  ind.style.width = active.offsetWidth + "px";
  ind.style.transform = `translateX(${active.offsetLeft}px)`;
}

function renderThemeMenu() {
  const menu = document.getElementById("theme-menu");
  if (!menu) return;
  menu.innerHTML = CURATED_THEMES.map(th => {
    const lbl = LANG === "zh" ? th.zh : th.en;
    const sw = th.sw.map(c => `<i class="theme-sw" style="background:${c}"></i>`).join("");
    const active = THEME === th.id;
    return `<button class="m3-menu-item" role="menuitem" onclick="closeThemeMenu(); setTheme('${th.id}', false, event)" style="${active ? "background:var(--g-blue-tonal);color:var(--g-blue-on-tonal);font-weight:700;" : ""}">
      <span class="theme-swatches">${sw}</span>
      <span style="flex:1;text-align:left;">${esc(lbl)}</span>
      ${active ? '<svg class="ico ico-sm" viewBox="0 0 24 24"><path d="M9 16.2 4.8 12l-1.4 1.4L9 19 21 7l-1.4-1.4z"/></svg>' : ""}
    </button>`;
  }).join("");
}
function toggleThemeMenu(e) {
  if (e) e.stopPropagation();
  renderThemeMenu();
  const menu = document.getElementById("theme-menu");
  const btn = document.getElementById("theme-btn");
  if (!menu || !btn) return;
  const open = !menu.classList.contains("open");
  menu.classList.toggle("open", open);
  btn.setAttribute("aria-expanded", String(open));
}
function closeThemeMenu() {
  const menu = document.getElementById("theme-menu");
  const btn = document.getElementById("theme-btn");
  if (menu) menu.classList.remove("open");
  if (btn) btn.setAttribute("aria-expanded", "false");
}
function updateThemeIcon() {
  const cur = CURATED_THEMES.find(x => x.id === THEME) || CURATED_THEMES[0];
  document.getElementById("theme-btn").innerHTML = cur.mode === "light" ? ICON_MOON : ICON_SUN;
  renderThemeMenu();
}
function setTheme(id, silent, ev) {
  const found = CURATED_THEMES.find(x => x.id === id);
  if (!found) return;
  const apply = () => {
    THEME = found.id;
    try {
      localStorage.setItem("tricut_theme_v2", THEME);
      localStorage.setItem("tricut_suite_theme", found.mode === "light" ? "light" : (THEME === "cyber" ? "cyber" : THEME));
    } catch {}
    document.documentElement.setAttribute("data-theme", THEME);
    updateThemeIcon();
    renderGraph();
  };
  const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (!silent && !reduced && typeof document.startViewTransition === "function") {
    const btn = document.getElementById("theme-btn");
    const rect = btn ? btn.getBoundingClientRect() : null;
    const x = (ev && typeof ev.clientX === "number" && ev.clientX > 0) ? ev.clientX : (rect ? rect.left + rect.width / 2 : window.innerWidth - 80);
    const y = (ev && typeof ev.clientY === "number" && ev.clientY > 0) ? ev.clientY : (rect ? rect.top + rect.height / 2 : 30);
    const maxR = Math.hypot(Math.max(x, window.innerWidth - x), Math.max(y, window.innerHeight - y));
    try {
      const vt = document.startViewTransition(apply);
      vt.ready.then(() => {
        document.documentElement.animate(
          { clipPath: [`circle(0px at ${x}px ${y}px)`, `circle(${maxR}px at ${x}px ${y}px)`] },
          { duration: 420, easing: "cubic-bezier(0.22, 1, 0.36, 1)", pseudoElement: "::view-transition-new(root)" }
        );
      }).catch(() => {});
    } catch { apply(); }
  } else {
    apply();
  }
  if (!silent) showSnackbar(`${LANG === "zh" ? "已切换主题：" : "Theme: "}${LANG === "zh" ? found.zh : found.en}`);
}

function setLang(l) {
  LANG = l === "zh" ? "zh" : "en";
  try { sessionStorage.setItem("tricut_session_lang", LANG); } catch {}
  document.documentElement.lang = LANG === "zh" ? "zh-CN" : "en";
  document.getElementById("lang-zh").classList.toggle("active", l === "zh");
  document.getElementById("lang-en").classList.toggle("active", l === "en");
  const root = document.getElementById("main-root");
  root.classList.add("fading");
  setTimeout(() => {
    renderAll();
    if (openDrawerState) {
      if (openDrawerState.type === "finding") openFindingDrawer(openDrawerState.id, true);
      else if (openDrawerState.type === "asset") openAssetDrawer(openDrawerState.id, true);
      else if (openDrawerState.type === "node") openNodeDrawer(openDrawerState.id, true);
      else if (openDrawerState.type === "rule") openRuleDrawer(openDrawerState.id);
    }
    root.classList.remove("fading");
    requestAnimationFrame(positionTabIndicator);
  }, 85);
}

function toggleTheme() {
  const idx = CURATED_THEMES.findIndex(x => x.id === THEME);
  const next = CURATED_THEMES[(idx + 1) % CURATED_THEMES.length];
  setTheme(next.id);
}

function toggleSidebar() {
  const sb = document.getElementById("tabs-nav");
  if (!sb) return;
  sb.classList.toggle("collapsed");
  localStorage.setItem("tricut_sidebar_collapsed", sb.classList.contains("collapsed") ? "1" : "0");
}

const TAB_ORDER = ["graph", "findings", "owasp", "shield", "redteam", "hub", "toolkit", "inventory"];
let currentTabId = "graph";

function switchTab(id) {
  if (id === "assets" || id === "rules") {
    activeInventorySub = id;
    id = "inventory";
  }
  const prevIdx = TAB_ORDER.indexOf(currentTabId);
  const nextIdx = TAB_ORDER.indexOf(id);
  const goingUp = prevIdx >= 0 && nextIdx >= 0 && nextIdx < prevIdx;
  currentTabId = id;

  document.querySelectorAll(".tab-btn").forEach(b => b.classList.toggle("active", b.dataset.tab === id));
  document.querySelectorAll(".tab-panel").forEach(p => {
    const on = p.id === "panel-" + id;
    p.classList.remove("dir-up");
    if (on && goingUp) p.classList.add("dir-up");
    p.classList.toggle("active", on);
  });
  pulseProgress(360);
  if (id === "inventory") applyInventorySubView();
  if (id === "toolkit") renderToolkit();
  if (id === "hub") renderUnifiedHub();
  if (id === "redteam") renderRedTeam();
  try {
    if (window.history && typeof window.history.replaceState === "function") {
      const hashId = (id === "inventory" && activeInventorySub === "rules") ? "rules" : id;
      if (hashId === "graph") {
        if (window.location.hash) window.history.replaceState(null, "", window.location.pathname + window.location.search);
      } else if (window.location.hash !== "#" + hashId) {
        window.history.replaceState(null, "", "#" + hashId);
      }
    }
  } catch {}
  if (window.scrollY > 220) {
    window.scrollTo({ top: 0, behavior: "smooth" });
  }
  requestAnimationFrame(positionTabIndicator);
}

function suiteRouteHref(sub) {
  if (LIVE_MODE) return "https://s3096.github.io/tricut/" + sub;
  const p = (window.location && window.location.pathname) || "/";
  return (/\/demo(\/index\.html|\/)?$/i.test(p) ? "../" : "./") + sub;
}

// Dynamic Smooth Gradient Cross-Page Transition Orchestrator (Demo <-> Playground <-> Radar)
(function initSuiteRouteTransitions() {
  document.querySelectorAll("a[data-suite-target]").forEach((a) => {
    const target = a.getAttribute("data-suite-target");
    if (target) a.setAttribute("href", suiteRouteHref(target + "/"));
  });
  const CUR_IDX = 0;
  const reduced = () => window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const veil = document.getElementById("tricut-route-veil");

  function clearRouteState() {
    document.body.classList.remove("route-exiting-fwd", "route-exiting-bwd");
    if (veil) veil.classList.remove("entering", "leaving");
  }

  try {
    const raw = sessionStorage.getItem("tricut_route_fx");
    if (raw) {
      sessionStorage.removeItem("tricut_route_fx");
      const fx = JSON.parse(raw);
      if (!reduced() && fx && Date.now() - fx.at < 4500) {
        const cls = fx.dir >= 0 ? "route-arrived-fwd" : "route-arrived-bwd";
        document.body.classList.add(cls);
        if (veil) {
          veil.classList.add("entering");
          requestAnimationFrame(() => requestAnimationFrame(() => {
            veil.classList.remove("entering");
            veil.classList.add("leaving");
          }));
          setTimeout(() => veil.classList.remove("leaving"), 420);
        }
        pulseProgress(420);
        setTimeout(() => document.body.classList.remove(cls), 460);
      }
    }
  } catch {}

  window.addEventListener("pageshow", clearRouteState);

  function navigateWithFx(href, targetIdx) {
    if (!href || href.startsWith("#")) return;
    if (reduced()) { window.location.href = href; return; }
    const dir = Number(targetIdx ?? 1) >= CUR_IDX ? 1 : -1;
    try { sessionStorage.setItem("tricut_route_fx", JSON.stringify({ dir, at: Date.now() })); } catch {}
    document.body.classList.add(dir >= 0 ? "route-exiting-fwd" : "route-exiting-bwd");
    if (veil) veil.classList.add("entering");
    pulseProgress(600);
    setTimeout(() => { window.location.href = href; }, 210);
  }
  window.tricutNavigateWithFx = navigateWithFx;

  document.addEventListener("click", (e) => {
    const a = e.target && e.target.closest ? e.target.closest("a.tricut-nav-link") : null;
    if (!a || e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || a.target === "_blank") return;
    const href = a.getAttribute("href");
    if (!href || href.startsWith("#")) return;
    if (reduced()) return;
    e.preventDefault();
    navigateWithFx(href, a.dataset.routeIdx);
  });
})();

function setInventorySub(sub) {
  activeInventorySub = sub === "rules" ? "rules" : "assets";
  applyInventorySubView();
}

function applyInventorySubView() {
  const va = document.getElementById("inv-view-assets");
  const vr = document.getElementById("inv-view-rules");
  const ba = document.getElementById("inv-sub-assets");
  const br = document.getElementById("inv-sub-rules");
  if (va) va.style.display = activeInventorySub === "assets" ? "" : "none";
  if (vr) vr.style.display = activeInventorySub === "rules" ? "" : "none";
  if (ba) ba.classList.toggle("active", activeInventorySub === "assets");
  if (br) br.classList.toggle("active", activeInventorySub === "rules");
}

function setFindingsView(mode) {
  findingsView = mode;
  document.getElementById("view-table-btn").classList.toggle("active", mode === "table");
  document.getElementById("view-cards-btn").classList.toggle("active", mode === "cards");
  document.getElementById("findings-table-wrap").style.display = mode === "table" ? "block" : "none";
  document.getElementById("findings-cards-wrap").style.display = mode === "cards" ? "grid" : "none";
  renderFindings();
}

function computeSimulatedMetrics() {
  const paths = DATA.trifecta_paths || [];
  const actions = (DATA.min_cut_plan && DATA.min_cut_plan.actions) || [];
  const cutPathIDs = new Set();
  const cutActionIDs = new Set();
  const fixedFiles = new Set();

  actions.forEach(a => {
    if (simChecked.has(a.id)) {
      cutActionIDs.add(a.id);
      (a.paths_broken_ids || []).forEach(pid => cutPathIDs.add(pid));
      if (a.file_path) fixedFiles.add(a.file_path);
    }
  });

  const remainingPaths = paths.length - cutPathIDs.size;
  let findingLoad = 0;
  let remainingFindingsCount = 0;
  (DATA.findings || []).forEach(f => {
    if (fixedFiles.has(f.file_path) && f.autofix_id) return;
    remainingFindingsCount++;
    if (f.severity === "critical") findingLoad += 18;
    else if (f.severity === "high") findingLoad += 9;
    else if (f.severity === "medium") findingLoad += 4;
    else if (f.severity === "low") findingLoad += 1.5;
  });
  let simScore = 100;
  if (remainingFindingsCount > 0 || remainingPaths > 0) {
    const hygiene = 55 * Math.exp(-findingLoad / 220);
    const isolation = 45 * Math.exp(-remainingPaths / 4.5);
    simScore = Math.max(1, Math.min(99, Math.round(hygiene + isolation)));
  }
  const displayScore = simChecked.size > 0 ? Math.max(DATA.score, simScore) : DATA.score;
  const grade = displayScore >= 90 ? "A" : displayScore >= 80 ? "B" : displayScore >= 65 ? "C" : displayScore >= 45 ? "D" : "F";
  return { cutPathIDs, cutActionIDs, remainingPaths, displayScore, grade };
}

function renderAll() {
  const t = T();
  document.querySelectorAll("[data-i18n]").forEach(el => {
    const k = el.dataset.i18n;
    if (typeof t[k] === "string") el.textContent = t[k];
  });
  document.getElementById("finding-search").placeholder = t.searchFindings;
  document.getElementById("asset-search").placeholder = t.searchAssets;
  document.getElementById("graph-node-search").placeholder = t.graphSearch;
  const rs = document.getElementById("rules-search");
  if (rs) rs.placeholder = t.searchRules;
  updateTourBtn();

  renderHeroAndKPIs();
  renderPriorityBanner();
  renderHistoryTrend();
  renderMinCutSimulator();
  renderPaths();
  renderGraph();
  populateFilterSelects();
  renderFindings();
  renderOWASP();
  renderAssets();
  renderRulesExplorer();
  renderBaselineBanner();
  renderTargetSwitcher();
  renderGatewayDeck();
  renderRedTeam();
  renderUnifiedHub();
  renderToolkit();
  if (SHOW_SHIELD) renderRuntimeShield();
}

function renderHeroAndKPIs() {
  const t = T();
  const sim = computeSimulatedMetrics();
  const circ = 314.16;
  const ring = document.getElementById("gauge-ring");
  const halo = document.getElementById("gauge-halo");
  const ghost = document.getElementById("gauge-ghost");

  const scoreColor = sim.displayScore >= 80 ? "var(--g-green-bright)" : sim.displayScore >= 50 ? "var(--g-yellow-bright)" : "var(--g-red-bright)";
  const scoreGrad = sim.displayScore >= 80 ? "url(#gauge-grad-safe)" : sim.displayScore >= 50 ? "url(#gauge-grad-warn)" : "url(#gauge-grad-danger)";
  const gradeCls = sim.displayScore >= 80 ? "sev-ok" : sim.displayScore >= 65 ? "sev-low" : sim.displayScore >= 45 ? "sev-high" : "sev-critical";
  const newOff = (circ * (1 - sim.displayScore / 100)).toFixed(2);
  const origOff = (circ * (1 - Math.max(DATA.score, 2) / 100)).toFixed(2);
  ring.style.stroke = scoreGrad;
  ring.style.strokeDashoffset = newOff;
  halo.style.stroke = scoreGrad;
  halo.style.strokeDashoffset = newOff;
  ghost.style.strokeDashoffset = simChecked.size > 0 ? origOff : circ;

  // Dynamically morph ambient Gemini Aurora mesh to celebratory Emerald-Cyan when posture >= 85!
  const isSafeNow = sim.displayScore >= 85;
  const wasSafe = document.body.classList.contains("posture-safe");
  document.body.classList.toggle("posture-safe", isSafeNow);
  if (isSafeNow && !wasSafe && simChecked.size > 0) {
    const heroCard = document.getElementById("hero-gauge-card");
    if (heroCard) {
      heroCard.classList.remove("celebrate-pulse");
      void heroCard.offsetWidth;
      heroCard.classList.add("celebrate-pulse");
    }
  }

  const scoreEl = document.getElementById("gauge-score");
  scoreEl.style.color = scoreColor;
  animateScoreNumber(scoreEl, lastDisplayedScore, sim.displayScore, 520);
  lastDisplayedScore = sim.displayScore;
  const gradeEl = document.getElementById("gauge-grade");
  gradeEl.className = "gauge-grade " + gradeCls;
  gradeEl.textContent = `${t.grade} ${sim.grade}`;

  const targets = (DATA.targets || []).map(x => x.split("/").pop() || x).join(", ");
  document.getElementById("scan-meta").innerHTML =
    `<div class="meta-row"><span class="code-chip">${esc(DATA.mode)}</span><span>${t.kpiElapsed} <strong>${DATA.duration_ms}ms</strong></span></div>` +
    `<div class="meta-row"><strong>${esc(targets)}</strong><span>${new Date(DATA.timestamp).toLocaleString()}</span></div>`;

  const boostEl = document.getElementById("boost-badge");
  if (simChecked.size > 0 && sim.displayScore > DATA.score) {
    boostEl.innerHTML = `<span class="boost-chip">▲ +${sim.displayScore - DATA.score} (${DATA.score} → ${sim.displayScore})</span>`;
  } else if (DATA.min_cut_plan && DATA.min_cut_plan.score_after > DATA.score) {
    boostEl.innerHTML = `<span class="boost-chip">${LANG === "zh" ? "最小割" : "Min-Cut"} → ${DATA.min_cut_plan.score_after}/100</span>`;
  } else {
    boostEl.innerHTML = "";
  }

  const byS = (DATA.summary && DATA.summary.by_severity) || {};
  const totalF = DATA.summary.total_findings || 0;
  const autoFixCount = (DATA.findings || []).filter(f => f.autofix_id).length;
  const actionsCount = ((DATA.min_cut_plan && DATA.min_cut_plan.actions) || []).length;
  const ecoCount = new Set((DATA.assets || []).map(a => a.adapter).filter(Boolean)).size || Object.keys((DATA.summary && DATA.summary.by_adapter) || {}).length || 0;
  const pct = n => totalF ? Math.max(5, Math.round((n / totalF) * 100)) : 0;

  document.getElementById("kpi-grid").innerHTML = `
    <div class="kpi-tile aurora-spot stagger" style="--tile-grad:linear-gradient(90deg,#4285f4,#00d2ff,#9b72cb);">
      <div class="kpi-top"><span class="kpi-lbl">${t.kpiAssets}</span>
        <span class="kpi-ico" style="background:var(--g-blue-tonal);color:var(--g-blue);">
          <svg class="ico" viewBox="0 0 24 24"><path d="M4 8h4V4H4v4zm6 12h4v-4h-4v4zm-6 0h4v-4H4v4zm0-6h4v-4H4v4zm6 0h4v-4h-4v4zm6-10v4h4V4h-4zm-6 4h4V4h-4v4zm6 6h4v-4h-4v4zm0 6h4v-4h-4v4z"/></svg>
        </span>
      </div>
      <div class="kpi-val" style="color:var(--g-blue)">${DATA.summary.total_assets}</div>
      <div class="kpi-foot">${t.kpiEcosystems(ecoCount)}</div>
    </div>
    <div class="kpi-tile aurora-spot stagger" style="--tile-grad:${totalF ? "linear-gradient(90deg,#ea4335,#ff6d00,#d96570)" : "linear-gradient(90deg,#1e8e3e,#00c896,#4285f4)"};">
      <div class="kpi-top"><span class="kpi-lbl">${t.kpiFindings}</span>
        <span class="kpi-ico" style="background:${totalF ? "var(--g-red-tonal)" : "var(--g-green-tonal)"};color:${totalF ? "var(--g-red)" : "var(--g-green)"};">
          <svg class="ico" viewBox="0 0 24 24"><path d="M12 2L1 21h22L12 2zm1 14h-2v-2h2v2zm0-4h-2V8h2v4z"/></svg>
        </span>
      </div>
      <div class="kpi-val" style="color:${totalF ? "var(--g-red)" : "var(--g-green)"}">${totalF}</div>
      <div class="kpi-foot">${autoFixCount} ${t.kpiAutoFix}</div>
      <div class="g-sev-bar" title="Critical:${byS.critical||0} High:${byS.high||0} Medium:${byS.medium||0} Low:${byS.low||0}">
        ${byS.critical ? `<div style="width:${pct(byS.critical)}%;background:#ea4335"></div>` : ""}
        ${byS.high ? `<div style="width:${pct(byS.high)}%;background:#fa7b17"></div>` : ""}
        ${byS.medium ? `<div style="width:${pct(byS.medium)}%;background:#fbbc04"></div>` : ""}
        ${byS.low ? `<div style="width:${pct(byS.low)}%;background:#4285f4"></div>` : ""}
      </div>
    </div>
    <div class="kpi-tile aurora-spot stagger" style="--tile-grad:${sim.remainingPaths ? "linear-gradient(90deg,#ff6d00,#d96570,#9b72cb)" : "linear-gradient(90deg,#1e8e3e,#00c896,#4285f4)"};">
      <div class="kpi-top"><span class="kpi-lbl">${t.kpiTrifecta}</span>
        <span class="kpi-ico" style="background:${sim.remainingPaths ? "var(--g-orange-tonal)" : "var(--g-green-tonal)"};color:${sim.remainingPaths ? "var(--g-orange)" : "var(--g-green)"};">
          <svg class="ico" viewBox="0 0 24 24"><path d="M17 16l-4-4V8.82C14.16 8.4 15 7.3 15 6c0-1.66-1.34-3-3-3S9 4.34 9 6c0 1.3.84 2.4 2 2.82V12l-4 4H3v5h5v-3.05l4-4.2 4 4.2V21h5v-5h-4z"/></svg>
        </span>
      </div>
      <div class="kpi-val" style="color:${sim.remainingPaths ? "var(--g-red)" : "var(--g-green)"}">${sim.remainingPaths}<span style="font-size:15px;color:var(--muted);font-weight:500"> / ${DATA.summary.trifecta_path_count}</span></div>
      <div class="kpi-foot">${sim.remainingPaths === 0 && DATA.summary.trifecta_path_count > 0 ? t.kpiCleanChains : (sim.cutPathIDs.size ? t.cutsLabel(sim.cutPathIDs.size) : (LANG === "zh" ? "致命三连链" : "Lethal Trifecta"))}</div>
    </div>
    <div class="kpi-tile aurora-spot stagger" style="--tile-grad:linear-gradient(90deg,#1e8e3e,#00c896,#4285f4);">
      <div class="kpi-top"><span class="kpi-lbl">${t.kpiMincut}</span>
        <span class="kpi-ico" style="background:var(--g-green-tonal);color:var(--g-green);">
          <svg class="ico" viewBox="0 0 24 24"><path d="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm-2 16l-4-4 1.41-1.41L10 14.17l6.59-6.59L18 9l-8 8z"/></svg>
        </span>
      </div>
      <div class="kpi-val" style="color:var(--g-green)">${actionsCount}</div>
      <div class="kpi-foot">${actionsCount} ${typeof t.kpiCutAll === "function" ? t.kpiCutAll(actionsCount) : t.kpiCutAll}</div>
    </div>
  `;

  document.getElementById("badge-graph").textContent = sim.remainingPaths;
  document.getElementById("badge-findings").textContent = totalF;
  document.getElementById("badge-assets").textContent = (DATA.assets || []).length;
  document.getElementById("active-paths-pill").textContent = `${sim.remainingPaths} / ${(DATA.trifecta_paths || []).length}`;
}

function renderPriorityBanner() {
  const t = T();
  const wrap = document.getElementById("priority-wrap");
  const actions = (DATA.min_cut_plan && DATA.min_cut_plan.actions) || [];
  if (!actions.length) {
    wrap.innerHTML = "";
    return;
  }
  const top = actions[0];
  wrap.innerHTML = `<div class="priority-banner">
    <div class="priority-inner aurora-spot">
      <div class="priority-left">
        <div class="gemini-orb"><svg class="ico" viewBox="0 0 24 24"><path d="M19 9l1.25-2.75L23 5l-2.75-1.25L19 1l-1.25 2.75L15 5l2.75 1.25L19 9zm-7.5.5L9 4 6.5 9.5 1 12l5.5 2.5L9 20l2.5-5.5L17 12l-5.5-2.5z"/></svg></div>
        <div style="min-width:0;">
          <div class="priority-title">${t.priorityHeadline}: <span style="color:var(--g-blue)">${esc(pick(top.title, top.title_zh))}</span></div>
          <div class="priority-sub">
            <span class="chip sev-ok">${t.cutsLabel(top.paths_broken)}</span>
            <span class="code-chip">${t.costLabel(top.cost)}</span>
            <span class="code-chip" title="${esc(top.file_path || top.adapter)}">${esc(shortPath(top.file_path || top.adapter))}</span>
          </div>
        </div>
      </div>
      <button class="m3-btn m3-btn-filled ripple-host" onclick="switchTab('graph'); toggleSimAction(${jsAttr(top.id)})">${t.priorityCTA}</button>
    </div>
  </div>`;
}

function renderHistoryTrend() {
  const wrap = document.getElementById("history-trend-wrap");
  if (!wrap) return;
  const list = Array.isArray(HISTORY_DATA) ? HISTORY_DATA : [];
  if (list.length < 2) {
    wrap.innerHTML = "";
    return;
  }
  const t = T();
  const W = 960, H = 98, padL = 34, padR = 24, padT = 14, padB = 22;
  const usableW = W - padL - padR;
  const usableH = H - padT - padB;
  const pts = list.map((e, i) => {
    const x = padL + (list.length === 1 ? usableW / 2 : (i / (list.length - 1)) * usableW);
    const score = Math.max(0, Math.min(100, Number(e.score) || 0));
    const y = padT + usableH * (1 - score / 100);
    return { x, y, e, score };
  });

  // Smooth cubic Bezier path through points
  let lineD = `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)}`;
  for (let i = 0; i < pts.length - 1; i++) {
    const p0 = pts[i], p1 = pts[i + 1];
    const mx = ((p0.x + p1.x) / 2).toFixed(1);
    lineD += ` C ${mx} ${p0.y.toFixed(1)}, ${mx} ${p1.y.toFixed(1)}, ${p1.x.toFixed(1)} ${p1.y.toFixed(1)}`;
  }
  const areaD = `${lineD} L ${pts[pts.length - 1].x.toFixed(1)} ${(H - padB).toFixed(1)} L ${pts[0].x.toFixed(1)} ${(H - padB).toFixed(1)} Z`;

  const first = list[0], last = list[list.length - 1];
  const delta = (last.score || 0) - (first.score || 0);
  const deltaCls = delta > 0 ? "sev-ok" : delta < 0 ? "sev-critical" : "sev-low";
  const darkMode = isDarkTheme();
  const gridCol = darkMode ? "rgba(255,255,255,0.08)" : "rgba(60,64,67,0.08)";
  const lblCol = darkMode ? "#9aa0a6" : "#5f6368";

  wrap.innerHTML = `<div class="history-card aurora-spot">
    <div class="history-head">
      <div class="history-title">
        <span class="chip ${deltaCls}">${esc(t.historyDelta(first.score, last.score, delta))}</span>
        <span>${esc(t.historyHeading)}</span>
      </div>
      <div class="history-readout" id="history-readout">${esc(t.historyPointFmt(last.commit, last.score, last.grade, last.trifecta_chains || 0))}</div>
    </div>
    <div class="history-chart-wrap">
      <svg class="history-svg" viewBox="0 0 ${W} ${H}" preserveAspectRatio="xMidYMid meet">
        <defs>
          <linearGradient id="hist-stroke" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stop-color="#ea4335"/>
            <stop offset="38%" stop-color="#fbbc04"/>
            <stop offset="72%" stop-color="#4285f4"/>
            <stop offset="100%" stop-color="#34a853"/>
          </linearGradient>
          <linearGradient id="hist-fill" x1="0%" y1="0%" x2="0%" y2="100%">
            <stop offset="0%" stop-color="#4285f4" stop-opacity="${darkMode ? "0.34" : "0.24"}"/>
            <stop offset="55%" stop-color="#9b72cb" stop-opacity="${darkMode ? "0.14" : "0.10"}"/>
            <stop offset="100%" stop-color="#34a853" stop-opacity="0.0"/>
          </linearGradient>
        </defs>
        ${[0, 50, 100].map(v => {
          const gy = (padT + usableH * (1 - v / 100)).toFixed(1);
          return `<line x1="${padL}" y1="${gy}" x2="${W - padR}" y2="${gy}" stroke="${gridCol}" stroke-dasharray="3 4"/>` +
            `<text x="${padL - 8}" y="${Number(gy) + 3}" text-anchor="end" fill="${lblCol}" font-size="9.5" font-weight="600">${v}</text>`;
        }).join("")}
        <path d="${areaD}" fill="url(#hist-fill)"/>
        <path d="${lineD}" fill="none" stroke="url(#hist-stroke)" stroke-width="2.8" stroke-linecap="round"/>
        ${pts.map((pt, idx) => {
          const col = pt.score >= 80 ? "#34a853" : pt.score >= 50 ? "#fbbc04" : "#ea4335";
          const lbl = pt.e.commit || ("#" + (idx + 1));
          return `<g onmouseenter="previewHistoryPoint(${idx})">
            <circle class="history-dot" cx="${pt.x.toFixed(1)}" cy="${pt.y.toFixed(1)}" r="4.8" fill="${darkMode ? "#1e1f20" : "#ffffff"}" stroke="${col}" stroke-width="2.4"/>
            <text x="${pt.x.toFixed(1)}" y="${H - 4}" text-anchor="middle" fill="${lblCol}" font-size="9.5" font-weight="600">${esc(lbl)}</text>
          </g>`;
        }).join("")}
      </svg>
    </div>
  </div>`;
}

function previewHistoryPoint(idx) {
  const el = document.getElementById("history-readout");
  const e = HISTORY_DATA && HISTORY_DATA[idx];
  if (!el || !e) return;
  el.textContent = T().historyPointFmt(e.commit, e.score, e.grade, e.trifecta_chains || 0);
}

function renderMinCutSimulator() {
  const t = T();
  const box = document.getElementById("mincut-container");
  const actions = (DATA.min_cut_plan && DATA.min_cut_plan.actions) || [];
  if (!actions.length) {
    box.innerHTML = `<div class="brand-sub" style="color:var(--g-green);font-weight:600;">✓ ${t.noPaths}</div>`;
    return;
  }
  const sim = computeSimulatedMetrics();
  box.innerHTML = `<div class="sim-banner"><span>${t.simStatus(sim.cutPathIDs.size, DATA.min_cut_plan.total_paths, DATA.score, sim.displayScore)}</span></div>` +
    actions.map(a => {
      const chk = simChecked.has(a.id);
      return `<label class="sim-item ripple-host ${chk ? "checked" : ""}">
        <input type="checkbox" ${chk ? "checked" : ""} onchange="toggleSimAction(${jsAttr(a.id)})" />
        <div>
          <div class="sim-title">${esc(pick(a.title, a.title_zh))}</div>
          <div class="sim-meta">
            <span class="code-chip">${t.cutsLabel(a.paths_broken)}</span>
            <span class="code-chip">${t.costLabel(a.cost)}</span>
            ${a.autofix_id ? `<span class="chip sev-ok">tricut fix</span>` : ""}
          </div>
        </div>
      </label>`;
    }).join("");
}

function toggleSimAction(id) {
  if (simChecked.has(id)) simChecked.delete(id);
  else simChecked.add(id);
  renderHeroAndKPIs();
  renderMinCutSimulator();
  renderPaths();
  renderGraph();
}

function toggleAllSim(on) {
  simChecked.clear();
  if (on) ((DATA.min_cut_plan && DATA.min_cut_plan.actions) || []).forEach(a => simChecked.add(a.id));
  renderHeroAndKPIs();
  renderMinCutSimulator();
  renderPaths();
  renderGraph();
  if (on) markDemoGuideDone(2);
}

function markDemoGuideDone(step) {
  const btn = document.getElementById("demo-step-" + step);
  const num = document.getElementById("demo-step-num-" + step);
  if (btn) btn.classList.add("done");
  if (num) num.textContent = "✓";
}

function dismissDemoGuide() {
  const bar = document.getElementById("demo-guide-bar");
  if (bar) bar.style.display = "none";
}

function runDemoGuideStep(step) {
  if (step === 1) {
    stopTour();
    selectPath(0);
    if (typeof fitFocusedChain === "function") fitFocusedChain();
    markDemoGuideDone(1);
    showSnackbar(LANG === "zh" ? "已聚焦首条跨工具致命三连攻击链" : "Focused Chain #1 — inspect the 4-hop Lethal Trifecta path");
  } else if (step === 2) {
    const actions = (DATA.min_cut_plan && DATA.min_cut_plan.actions) || [];
    const turningOn = simChecked.size < actions.length;
    toggleAllSim(turningOn);
    markDemoGuideDone(2);
    const sim = computeSimulatedMetrics();
    const totalPaths = (DATA.trifecta_paths || []).length;
    showSnackbar(turningOn
      ? (LANG === "zh" ? `最小割已生效：${sim.cutPathIDs.size}/${totalPaths} 条链路斩断 · 评分 ${DATA.score} → ${sim.displayScore}` : `Min-Cut simulated: ${sim.cutPathIDs.size}/${totalPaths} chains severed · Score ${DATA.score} → ${sim.displayScore}`)
      : (LANG === "zh" ? "已重置最小割推演" : "Reset Min-Cut simulation"));
  } else if (step === 3) {
    stopTour();
    if (selectedPathIdx < 0) selectPath(0);
    if (!stepTimer) toggleStepPlayback();
    markDemoGuideDone(3);
    showSnackbar(LANG === "zh" ? "正在自动回放 4 步攻击路径演进" : "Playing 4-step attack progression storyboard");
  } else if (step === 4) {
    markDemoGuideDone(4);
    if (typeof toggleGraphFullscreen === "function") toggleGraphFullscreen();
  } else if (step === 5) {
    markDemoGuideDone(5);
    const pgUrl = typeof suiteRouteHref === "function" ? suiteRouteHref("playground/") : "./playground/";
    if (LIVE_MODE) window.open(pgUrl, "_blank", "noopener");
    else if (typeof window.tricutNavigateWithFx === "function") window.tricutNavigateWithFx(pgUrl, 1);
    else window.location.href = pgUrl;
  }
}

function renderPaths() {
  const t = T();
  const paths = DATA.trifecta_paths || [];
  const sim = computeSimulatedMetrics();
  const list = document.getElementById("paths-list");
  if (!paths.length) {
    list.innerHTML = `<div class="brand-sub">${t.noPaths}</div>`;
    return;
  }
  list.innerHTML = paths.map((p, i) => {
    const isCut = sim.cutPathIDs.has(p.id);
    return `<div class="path-card ripple-host ${i === selectedPathIdx ? "selected" : ""} ${isCut ? "cut" : ""}" onclick="stopTour(); selectPath(${i})">
      <div class="path-top">
        <span class="chip ${isCut ? "sev-ok" : "sev-" + p.severity}">${esc(p.id)}${isCut ? " · ✓ " + t.cutStamp : ""}</span>
        <span class="code-chip">${p.risk_score.toFixed(1)}/10</span>
      </div>
      <div class="path-title">${esc(pick(p.title, p.title_zh))}</div>
      <div class="path-desc">${esc(pick(p.summary, p.summary_zh))}</div>
    </div>`;
  }).join("");
}

function selectPath(idx) {
  stopStepPlayback();
  quickQuery = "";
  selectedPathIdx = idx;
  activeStep = 0;
  renderPaths();
  renderGraph();
}

function clearHighlight() {
  stopTour();
  stopStepPlayback();
  selectedPathIdx = -1;
  activeStep = 0;
  quickQuery = "";
  renderPaths();
  renderGraph();
}

function toggleTopChainFocus() {
  stopTour();
  stopStepPlayback();
  const paths = DATA.trifecta_paths || [];
  if (!paths.length) return;
  quickQuery = "";
  selectedPathIdx = selectedPathIdx === 0 ? -1 : 0;
  activeStep = 0;
  renderPaths();
  renderGraph();
}

function setQuickQuery(q) {
  stopTour();
  stopStepPlayback();
  quickQuery = quickQuery === q ? "" : q;
  if (quickQuery) { selectedPathIdx = -1; activeStep = 0; }
  renderPaths();
  renderGraph();
}

function stopStepPlayback() {
  if (stepTimer) { clearInterval(stepTimer); stepTimer = null; }
}

function setAttackStep(step) {
  stopStepPlayback();
  activeStep = step;
  renderGraph();
}

function toggleStepPlayback() {
  if (stepTimer) { stopStepPlayback(); renderStepScrubber(); return; }
  if (selectedPathIdx < 0) return;
  activeStep = activeStep >= 4 || activeStep === 0 ? 1 : activeStep + 1;
  renderGraph();
  stepTimer = setInterval(() => {
    activeStep = activeStep >= 4 ? 1 : activeStep + 1;
    renderGraph();
  }, 1500);
}

function toggleHotNodesOnly() {
  hotNodesOnly = !hotNodesOnly;
  const btn = document.getElementById("hot-only-btn");
  if (btn) btn.classList.toggle("active", hotNodesOnly);
  renderGraph();
}

function updateTourBtn() {
  const btn = document.getElementById("tour-btn");
  if (!btn) return;
  const running = Boolean(tourTimer);
  btn.classList.toggle("active", running);
  btn.innerHTML = running
    ? `<svg class="ico ico-sm" viewBox="0 0 24 24"><path d="M6 6h12v12H6z"/></svg><span>${T().stopTour}</span>`
    : `<svg class="ico ico-sm" viewBox="0 0 24 24"><path d="M8 5v14l11-7z"/></svg><span>${T().playTour}</span>`;
}

function stopTour() {
  if (tourTimer) {
    clearInterval(tourTimer);
    tourTimer = null;
    updateTourBtn();
  }
}

function toggleTour() {
  if (tourTimer) { stopTour(); return; }
  const paths = DATA.trifecta_paths || [];
  if (!paths.length) return;
  const maxStep = Math.min(paths.length, 8);
  selectedPathIdx = 0;
  selectPath(0);
  tourTimer = setInterval(() => {
    selectedPathIdx = (selectedPathIdx + 1) % maxStep;
    selectPath(selectedPathIdx);
  }, 2400);
  updateTourBtn();
}

