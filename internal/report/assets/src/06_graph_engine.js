function renderGraph() {
  const t = T();
  const svg = document.getElementById("graph-svg");
  const allNodes = (DATA.graph && DATA.graph.nodes) || [];
  const allEdges = (DATA.graph && DATA.graph.edges) || [];
  const sim = computeSimulatedMetrics();
  const nodeQuery = (document.getElementById("graph-node-search").value || "").toLowerCase().trim();

  const focusBtn = document.getElementById("focus-top-btn");
  if (focusBtn) focusBtn.classList.toggle("active", selectedPathIdx >= 0);
  const hotBtn = document.getElementById("hot-only-btn");
  if (hotBtn) hotBtn.classList.toggle("active", hotNodesOnly);

  const qqBar = document.getElementById("quick-queries-bar");
  if (qqBar) {
    const qDefs = [
      ["rce", t.qqRce],
      ["secrets", t.qqSecrets],
      ["autofix", t.qqAutofix]
    ];
    const relSet = new Set(allEdges.map(e => String(e.relation || "").toLowerCase()));
    if (relSet.has("executes")) qDefs.push(["rel:executes", t.qqRelExec]);
    if (relSet.has("exfiltrates")) qDefs.push(["rel:exfiltrates", t.qqRelExfil]);
    if (relSet.has("reads_secret")) qDefs.push(["rel:reads_secret", t.qqRelSecret]);
    if (relSet.has("delegates")) qDefs.push(["rel:delegates", t.qqRelDelegate]);
    qqBar.innerHTML = `<span style="display:inline-flex;align-items:center;gap:4px;font-weight:700;">${ICO_BOLT}${esc(t.qqLabel)}</span>` +
      qDefs.map(([k, lbl]) => `<button class="qq-chip ripple-host ${quickQuery === k ? "active" : ""}" onclick="setQuickQuery('${k}')">${quickQuery === k ? "✓ " : ""}${esc(lbl)}</button>`).join("");
  }

  let nodes = allNodes;
  let edges = allEdges;
  if (hotNodesOnly) {
    const hotSet = new Set();
    (DATA.trifecta_paths || []).forEach(p => (p.node_ids || []).forEach(id => hotSet.add(id)));
    allNodes.forEach(n => { if (n.risk_score >= 8.5) hotSet.add(n.id); });
    if (hotSet.size > 0) {
      nodes = allNodes.filter(n => hotSet.has(n.id));
      edges = allEdges.filter(e => hotSet.has(e.from) && hotSet.has(e.to));
    }
  }

  const layerDefs = [
    { key: "untrusted_source", color: "#fa7b17", x: 18 },
    { key: "agent_host",       color: "#4285f4", x: 306 },
    { key: "tool_capability",  color: "#a142f4", x: 594 },
    { key: "sensitive_asset",  color: "#fbbc04", x: 882 },
    { key: "exfil_sink",       color: "#ea4335", x: 1170 }
  ];
  const byLayer = {};
  layerDefs.forEach(l => byLayer[l.key] = []);
  nodes.forEach(n => { if (byLayer[n.layer]) byLayer[n.layer].push(n); });

  let maxRows = 1;
  layerDefs.forEach(l => maxRows = Math.max(maxRows, byLayer[l.key].length));
  const rowStep = maxRows > 12 ? 58 : 66;
  const nodeH = maxRows > 12 ? 52 : 56;
  const contentH = maxRows * rowStep;
  const H = Math.max(580, 116 + contentH);
  lastGraphH = H;
  svg.setAttribute("viewBox", `0 0 ${GRAPH_W} ${H}`);

  // Symmetrical vertical centering per column (Vertex AI Pipeline aesthetic)
  nodePos = {};
  layerDefs.forEach(l => {
    const list = byLayer[l.key];
    const colH = list.length * rowStep;
    const yStart = 56 + Math.max(0, (contentH - colH) / 2);
    list.forEach((n, idx) => {
      nodePos[n.id] = { x: l.x, y: yStart + idx * rowStep, w: 224, h: nodeH, color: l.color, node: n };
    });
  });

  // Compute Quick Graph Query subgraph (BloodHound-style preset queries)
  const qqNodes = new Set();
  const qqEdges = new Set();
  if (quickQuery) {
    if (quickQuery.startsWith("rel:")) {
      const wantRel = quickQuery.slice(4);
      edges.forEach(e => {
        if (String(e.relation || "").toLowerCase() === wantRel) {
          qqEdges.add(e.from + "->" + e.to);
          qqNodes.add(e.from);
          qqNodes.add(e.to);
        }
      });
    } else if (quickQuery === "autofix") {
      edges.forEach(e => {
        if (e.autofix_id) {
          qqEdges.add(e.from + "->" + e.to);
          qqNodes.add(e.from);
          qqNodes.add(e.to);
        }
      });
    } else {
      const targetMatch = p => {
        const ids = p.node_ids || [];
        if (quickQuery === "rce") return ids.some(id => id.includes("shell") || id.includes("exfil:shell"));
        if (quickQuery === "secrets") return ids.some(id => {
          const np = nodePos[id];
          return np && np.node.layer === "sensitive_asset";
        });
        return false;
      };
      (DATA.trifecta_paths || []).filter(targetMatch).forEach(p => {
        (p.node_ids || []).forEach(id => qqNodes.add(id));
        (p.edges || []).forEach(ed => qqEdges.add(ed.from + "->" + ed.to));
      });
    }
  }

  // Crown Jewel & Foothold reachability (from uncut active Trifecta paths)
  const activeUncutFootholds = new Set();
  const activeUncutCrowns = new Set();
  const allTrifectaCrowns = new Set();
  (DATA.trifecta_paths || []).forEach(p => {
    const cut = sim.cutPathIDs.has(p.id);
    (p.node_ids || []).forEach(id => {
      const np = nodePos[id];
      if (!np) return;
      if (np.node.layer === "sensitive_asset" || np.node.layer === "exfil_sink") {
        allTrifectaCrowns.add(id);
        if (!cut) activeUncutCrowns.add(id);
      }
      if (np.node.layer === "untrusted_source" && !cut) {
        activeUncutFootholds.add(id);
      }
    });
  });

  const activePath = selectedPathIdx >= 0 ? (DATA.trifecta_paths || [])[selectedPathIdx] : null;
  const activePathSevered = Boolean(activePath && sim.cutPathIDs.has(activePath.id));
  const pathEdgesArr = activePath ? (activePath.edges || []) : [];
  const activeNodes = new Set();
  const activeEdges = new Set();
  if (activePath) {
    if (activeStep > 0 && pathEdgesArr.length > 0) {
      // Semantic 4-step chronological highlight (handles 4-edge and 5-edge cross-tool chains cleanly)
      const stepRank = { ingests: 1, invokes: 2, accesses: 3, exfiltrates: 4 };
      pathEdgesArr.forEach((ed, idx) => {
        const rank = stepRank[ed.relation] || Math.min(4, idx + 1);
        if (rank <= activeStep) {
          activeEdges.add(ed.from + "->" + ed.to);
          activeNodes.add(ed.from);
          activeNodes.add(ed.to);
        }
      });
    } else {
      (activePath.node_ids || []).forEach(id => activeNodes.add(id));
      pathEdgesArr.forEach(e => activeEdges.add(e.from + "->" + e.to));
    }
  }

  // In Overview mode (no single chain or quick query focused), subtly pulse the top uncut Trifecta chain
  const overviewPath = (!activePath && !nodeQuery && !quickQuery) ? (DATA.trifecta_paths || []).find(p => !sim.cutPathIDs.has(p.id)) : null;
  const overviewEdges = new Set(overviewPath ? overviewPath.edges.map(e => e.from + "->" + e.to) : []);

  const darkMode = isDarkTheme();
  const nodeFill = darkMode ? "#1e1f20" : "#ffffff";
  const nodeStroke = darkMode ? "#3c4043" : "#d9e1ec";
  const textFill = darkMode ? "#e3e3e3" : "#1f1f1f";
  const subFill  = darkMode ? "#9aa0a6" : "#5f6368";
  const hdrBg    = darkMode ? "#282a2c" : "#eef3fa";
  const iconBg   = darkMode ? "#2d2f31" : "#f4f7fc";

  let out = `<defs>
    <filter id="g-shadow" x="-10%" y="-14%" width="120%" height="136%">
      <feDropShadow dx="0" dy="2" stdDeviation="3" flood-color="#000" flood-opacity="${darkMode ? "0.42" : "0.08"}"/>
    </filter>
    <filter id="photon-glow" x="-60%" y="-60%" width="220%" height="220%">
      <feGaussianBlur stdDeviation="2.4" result="blur"/>
      <feMerge><feMergeNode in="blur"/><feMergeNode in="SourceGraphic"/></feMerge>
    </filter>
    <linearGradient id="e-hot-grad" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#ea4335"/>
      <stop offset="50%" stop-color="#ff6d00"/>
      <stop offset="100%" stop-color="#f06292"/>
    </linearGradient>
    <linearGradient id="e-cut-grad" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#1e8e3e"/>
      <stop offset="55%" stop-color="#00c896"/>
      <stop offset="100%" stop-color="#4285f4"/>
    </linearGradient>
    <linearGradient id="e-hov-grad" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#4285f4"/>
      <stop offset="52%" stop-color="#9b72cb"/>
      <stop offset="100%" stop-color="#00d2ff"/>
    </linearGradient>
    <marker id="m-def" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0 1.2 L10 5 L0 8.8z" fill="${darkMode ? "#5f6368" : "#bdc1c6"}"/></marker>
    <marker id="m-hot" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path d="M0 1 L10 5 L0 9z" fill="#ea4335"/></marker>
    <marker id="m-cut" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0 1 L10 5 L0 9z" fill="#00c896"/></marker>
    <marker id="m-hov" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0 1 L10 5 L0 9z" fill="#4285f4"/></marker>
  </defs><g id="viewport" transform="translate(${graphTX},${graphTY}) scale(${graphScale})">`;

  layerDefs.forEach(l => {
    const cnt = byLayer[l.key].length;
    out += `<rect x="${l.x}" y="12" width="224" height="32" rx="16" fill="${hdrBg}"/>` +
      `<circle cx="${l.x + 16}" cy="28" r="4.5" fill="${l.color}"/>` +
      `<text x="${l.x + 28}" y="32" fill="${textFill}" font-size="12" font-weight="700">${esc(t.layers[l.key])}</text>` +
      `<text x="${l.x + 212}" y="32" text-anchor="end" fill="${subFill}" font-size="11" font-weight="700">${cnt}</text>`;
  });

  const cutBadges = [];
  const mechBadges = [];
  const miniEdges = [];
  edges.forEach((e, eIdx) => {
    const a = nodePos[e.from], b = nodePos[e.to];
    if (!a || !b) return;
    const x1 = a.x + a.w, y1 = a.y + a.h / 2, x2 = b.x, y2 = b.y + b.h / 2;
    const cx = (x1 + x2) / 2;
    const my = (y1 + y2) / 2;
    const key = e.from + "->" + e.to;
    const isCut = e.fix_action_id && sim.cutActionIDs.has(e.fix_action_id);
    const inFocused = activeEdges.has(key);
    const inQQ = quickQuery && qqEdges.has(key);
    const isNeutralized = !isCut && inFocused && activePathSevered;
    const isHot = !isCut && !isNeutralized && ((inFocused && !activePathSevered) || overviewEdges.has(key));
    const cls = isCut ? "edge severed" : (isNeutralized ? "edge neutralized" : (isHot ? "edge active" : (inQQ ? "edge neighbor" : "edge")));
    const marker = (isCut || isNeutralized) ? "url(#m-cut)" : (isHot ? "url(#m-hot)" : (inQQ ? "url(#m-hov)" : "url(#m-def)"));
    const dStr = `M${x1} ${y1} C${cx} ${y1},${cx} ${y2},${x2} ${y2}`;
    const pid = "ep-" + eIdx;

    if (isHot) {
      out += `<path class="edge-glow" d="${dStr}"/>`;
    }
    out += `<path id="${pid}" class="${cls}" data-from="${esc(e.from)}" data-to="${esc(e.to)}" data-marker="${marker}" d="${dStr}" marker-end="${marker}"/>`;
    if (isHot) {
      out += `<circle r="4.6" fill="#ff6d00" filter="url(#photon-glow)" opacity="0.92"><animateMotion dur="1.45s" repeatCount="indefinite"><mpath href="#${pid}"/></animateMotion></circle>`;
      out += `<circle r="2.1" fill="#ffffff"><animateMotion dur="1.45s" repeatCount="indefinite"><mpath href="#${pid}"/></animateMotion></circle>`;
    }
    if (isCut) {
      cutBadges.push({ x: cx, y: my });
    } else if (inFocused && !activePathSevered) {
      const mTxt = (t.mechPills && t.mechPills[e.relation]) || e.relation;
      if (mTxt) mechBadges.push({ x: cx, y: my, text: mTxt });
    }
    if (isCut || isHot || inQQ) {
      miniEdges.push({ x1, y1, x2, y2, col: isCut ? "#34a853" : (isHot ? "#ea4335" : "#4285f4") });
    }
  });

  Object.values(nodePos).forEach(p => {
    const n = p.node;
    const displayLbl = cleanNodeLabel(n.label, n.adapter);
    const shortLbl = displayLbl.length > 23 ? displayLbl.slice(0, 22) + "…" : displayLbl;
    const riskCol = n.risk_score >= 8 ? "#ea4335" : n.risk_score >= 5 ? "#fa7b17" : "#34a853";
    const isSearchHit = nodeQuery && (n.label.toLowerCase().includes(nodeQuery) || (n.adapter || "").toLowerCase().includes(nodeQuery) || (n.file_path || "").toLowerCase().includes(nodeQuery));
    let cls = "node";
    if (nodeQuery) cls += isSearchHit ? " search-hit" : " dim";
    else if (quickQuery) cls += qqNodes.has(n.id) ? " search-hit" : " dim";
    else if (activePath) cls += activeNodes.has(n.id) ? (activePathSevered ? " highlight-cut" : " highlight") : " dim";

    // Crown Jewel Target Ring (Tier 4/5) & Entry Foothold Dot (Tier 1)
    let crownDecoration = "";
    const cyIco = Math.round(p.y + p.h / 2);
    if (allTrifectaCrowns.has(n.id)) {
      if (activeUncutCrowns.has(n.id)) {
        crownDecoration = `<circle class="crown-pulse" cx="${p.x + 27}" cy="${cyIco}" r="18" fill="none" stroke="#ea4335" stroke-width="1.8" stroke-dasharray="4 3"/>`;
      } else {
        crownDecoration = `<circle cx="${p.x + 27}" cy="${cyIco}" r="17.5" fill="none" stroke="#34a853" stroke-width="2"/>`;
      }
    } else if (activeUncutFootholds.has(n.id)) {
      crownDecoration = `<circle class="crown-pulse" cx="${p.x + p.w - 13}" cy="${p.y + 13}" r="4.5" fill="#fa7b17"/>`;
    }

    const icoPath = LAYER_ICON_PATH[n.layer] || LAYER_ICON_PATH.tool_capability;
    out += `<g class="${cls}" filter="url(#g-shadow)" onclick="openNodeDrawer(${jsAttr(n.id)})" onmouseenter="hoverNode(event,${jsAttr(n.id)})" onmouseleave="leaveNode()">
      <rect class="n-card" x="${p.x}" y="${p.y}" width="${p.w}" height="${p.h}" fill="${nodeFill}" stroke="${nodeStroke}"/>
      <rect x="${p.x + 1}" y="${p.y + 8}" width="4" height="${p.h - 16}" rx="2" fill="${p.color}"/>
      <rect x="${p.x + 12}" y="${cyIco - 15}" width="30" height="30" rx="9" fill="${iconBg}"/>
      ${crownDecoration}
      <g transform="translate(${p.x + 18},${cyIco - 9}) scale(0.75)"><path d="${icoPath}" fill="${p.color}"/></g>
      <text x="${p.x + 50}" y="${cyIco - 4}" fill="${textFill}" font-size="12.5" font-weight="600">${esc(shortLbl)}</text>
      <circle cx="${p.x + 54}" cy="${cyIco + 11}" r="3.5" fill="${riskCol}"/>
      <text x="${p.x + 62}" y="${cyIco + 15}" fill="${subFill}" font-size="11">${esc(n.adapter || n.layer)} · ${n.risk_score.toFixed(1)}</text>
    </g>`;
  });

  // Render floating Green Shield ✓ Badges ON TOP of edges & node borders
  cutBadges.forEach(pt => {
    out += `<g class="cut-badge" transform="translate(${pt.x},${pt.y})">
      <circle r="12" fill="#34a853" stroke="${nodeFill}" stroke-width="2.4"/>
      <path d="M-4.4 0.3 L-1.2 3.6 L4.8 -3.2" fill="none" stroke="#fff" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"/>
    </g>`;
  });

  // Render Google SCC Edge Mechanism Pills ON TOP of nodes/edges, scale-compensated for crisp Fit-zoom legibility
  const pillScale = Math.min(1.85, Math.max(1.08, H / 720));
  const pillH = Math.round(23 * pillScale);
  const pillFont = Math.round(11.5 * pillScale);
  const usedPillPos = [];
  const seenMechRel = new Set();
  mechBadges.forEach(mb => {
    const dedupKey = `${Math.round(mb.x / 60)}:${mb.text}`;
    if (seenMechRel.has(dedupKey)) return;
    seenMechRel.add(dedupKey);
    let py = mb.y;
    const minSepY = pillH + 6;
    while (usedPillPos.some(prev => Math.abs(prev.x - mb.x) < 120 && Math.abs(prev.y - py) < minSepY)) {
      py -= minSepY;
    }
    usedPillPos.push({ x: mb.x, y: py });
    const pw = Math.max(Math.round(78 * pillScale), Math.round((mb.text.length * 9.2 + 22) * pillScale));
    out += `<g class="edge-mech-pill" filter="url(#g-shadow)" transform="translate(${mb.x},${py})">
      <rect x="${-pw/2}" y="${-pillH/2}" width="${pw}" height="${pillH}" rx="${pillH/2}" fill="${nodeFill}" stroke="#ea4335" stroke-width="${(1.6 * pillScale).toFixed(1)}"/>
      <text x="0" y="${Math.round(pillFont * 0.36)}" text-anchor="middle" fill="${darkMode ? "#fad2cf" : "#a50e0e"}" font-size="${pillFont}" font-weight="700">${esc(mb.text)}</text>
    </g>`;
  });

  out += "</g>";
  svg.innerHTML = out;
  document.getElementById("zoom-lbl").textContent = Math.round(graphScale * 100) + "%";
  if (typeof updateGraphFullscreenUI === "function") updateGraphFullscreenUI();

  renderMinimap(H, miniEdges);
  renderStepScrubber();

  const statusPill = document.getElementById("graph-status-pill");
  if (statusPill) {
    if (sim.remainingPaths === 0 && (DATA.trifecta_paths || []).length > 0) {
      statusPill.innerHTML = `<div class="graph-allcut-pill">✓ ${esc(t.kpiCleanChains)}</div>`;
    } else if (quickQuery) {
      const qNames = {
        rce: t.qqRce,
        secrets: t.qqSecrets,
        autofix: t.qqAutofix,
        "rel:executes": t.qqRelExec || "EXECUTES",
        "rel:exfiltrates": t.qqRelExfil || "EXFILTRATES",
        "rel:reads_secret": t.qqRelSecret || "READS_SECRET",
        "rel:delegates": t.qqRelDelegate || "DELEGATES"
      };
      statusPill.innerHTML = `<div class="graph-query-pill" style="display:inline-flex;align-items:center;gap:5px;">${ICO_BOLT}${esc(t.qqStatusFmt(qNames[quickQuery] || quickQuery, qqNodes.size))}</div>`;
    } else if (activePath) {
      const stepTag = activeStep > 0 ? t.stepLabels[Math.min(activeStep - 1, 3)] : t.stepAll;
      statusPill.innerHTML = `<div class="graph-focus-pill" style="display:inline-flex;align-items:center;gap:5px;">${ICO_TARGET}${esc(activePath.id)} · ${esc(stepTag)}</div>`;
    } else {
      statusPill.innerHTML = "";
    }
  }

  const gm = (DATA.graph && DATA.graph.metrics) || {};
  const mEl = document.getElementById("graph-metrics");
  if (mEl) {
    mEl.innerHTML = `<div class="metrics-items">
      <span class="m-kv">${t.mNodes}: <strong>${gm.node_count || nodes.length}</strong></span>
      <span class="m-kv">${t.mEdges}: <strong>${gm.edge_count || edges.length}</strong></span>
      <span class="m-kv">${t.mDensity}: <strong>${(gm.attack_surface_density || 0).toFixed(3)}</strong></span>
      <span class="m-kv">${t.mBlast}: <strong>${gm.max_blast_radius || 0}</strong></span>
      <span class="m-kv">${LANG === "zh" ? "信任越界边" : "Trust Crossings"}: <strong>${gm.trust_boundary_crossings || 0}</strong></span>
      ${(DATA.min_cut_plan && DATA.min_cut_plan.roi && DATA.min_cut_plan.roi.compression_ratio > 0) ? `<span class="m-kv">ROI: <strong>${Number(DATA.min_cut_plan.roi.compression_ratio).toFixed(1)}:1</strong> (${LANG === "zh" ? `降噪 ${Number(DATA.min_cut_plan.roi.effort_saved_pct || 0).toFixed(0)}%` : `${Number(DATA.min_cut_plan.roi.effort_saved_pct || 0).toFixed(0)}% saved`})</span>` : ""}
      <span class="m-kv">${t.mSolver}: <span class="code-chip">${esc(gm.solver_algorithm || "exact")} (${gm.solver_duration_us || 0}µs)</span></span>
    </div>
    <button class="m3-filter-chip ripple-host" style="flex-shrink:0;" onclick="copyMermaid()">${t.copyMermaid}</button>`;
  }
  const cpEl = document.getElementById("graph-chokepoints");
  if (cpEl) {
    const chokes = gm.choke_points || [];
    if (!chokes.length) {
      cpEl.innerHTML = "";
    } else {
      cpEl.innerHTML = `<span style="font-size:11.5px;font-weight:700;color:var(--muted);text-transform:uppercase;letter-spacing:.05em;">${esc(t.chokeLabel)}:</span>` +
        chokes.slice(0, 4).map(cp =>
          `<button class="m3-filter-chip ripple-host" style="font-size:11.5px;padding:4px 10px;" onclick="openNodeDrawer(${jsAttr(cp.node_id)})" title="Betweenness ${Number(cp.betweenness||0).toFixed(3)} · Blast ${cp.blast_radius||0}">
            <span style="font-weight:700;">${esc(cp.label.length > 26 ? cp.label.slice(0,25) + "…" : cp.label)}</span>
            <span class="code-chip" style="margin-left:4px;font-size:10.5px;">${Number(cp.choke_score||0).toFixed(0)}pt · ${cp.paths_covered||0}p · B${cp.blast_radius||0}</span>
          </button>`
        ).join("");
    }
  }
}

function hoverNode(ev, id) {
  hoveredNodeId = id;
  // 60fps direct DOM edge illumination without re-rendering SVG
  document.querySelectorAll("#graph-svg path.edge").forEach(el => {
    const match = el.dataset.from === id || el.dataset.to === id;
    el.classList.toggle("neighbor", match);
    el.setAttribute("marker-end", match ? "url(#m-hov)" : (el.dataset.marker || "url(#m-def)"));
  });
  const p = nodePos[id];
  const tip = document.getElementById("graph-tooltip");
  if (p && tip) {
    const stage = document.getElementById("graph-stage").getBoundingClientRect();
    const linked = (DATA.findings || []).filter(f => f.asset_id && f.asset_id === p.node.asset_id).length;
    tip.innerHTML = `<div style="font-weight:700;margin-bottom:4px;word-break:break-word;">${esc(p.node.label)}</div>` +
      `<div style="color:var(--muted);font-size:11.5px;">${esc(T().layers[p.node.layer] || p.node.layer)}</div>` +
      `<div style="color:var(--text-2);font-size:11.5px;margin-top:2px;font-weight:600;">${esc(T().tooltipRisk(p.node.risk_score.toFixed(1), linked))}</div>` +
      ((p.node.betweenness > 0 || p.node.blast_radius > 0) ? `<div style="color:var(--muted);font-size:11px;margin-top:2px;">${esc(T().tooltipCentrality(Number(p.node.betweenness || 0).toFixed(3), p.node.blast_radius || 0))}</div>` : "") +
      (p.node.file_path ? `<div style="margin-top:6px;"><span class="code-chip">${esc(shortPath(p.node.file_path))}</span></div>` : "");
    const rawX = ev.clientX - stage.left;
    const rawY = ev.clientY - stage.top;
    const left = rawX > stage.width - 305 ? Math.max(12, rawX - 292) : Math.min(stage.width - 290, rawX + 18);
    const top = rawY > stage.height - 130 ? Math.max(12, rawY - 108) : Math.max(12, rawY - 12);
    tip.style.left = left + "px";
    tip.style.top = top + "px";
    tip.classList.add("show");
  }
}
function leaveNode() {
  hoveredNodeId = "";
  document.querySelectorAll("#graph-svg path.edge.neighbor").forEach(el => {
    el.classList.remove("neighbor");
    el.setAttribute("marker-end", el.dataset.marker || "url(#m-def)");
  });
  const tip = document.getElementById("graph-tooltip");
  if (tip) tip.classList.remove("show");
}

function applyGraphTransformFast() {
  const vp = document.getElementById("viewport");
  if (!vp) { renderGraph(); return; }
  vp.setAttribute("transform", `translate(${graphTX},${graphTY}) scale(${graphScale})`);
  const zLbl = document.getElementById("zoom-lbl");
  if (zLbl) zLbl.textContent = Math.round(graphScale * 100) + "%";
  updateMinimapViewport();
}

function zoomGraphAt(factor, clientX, clientY) {
  const svg = document.getElementById("graph-svg");
  const nextScale = Math.max(0.5, Math.min(2.6, graphScale * factor));
  if (Math.abs(nextScale - graphScale) < 1e-4) return;
  let vbX = GRAPH_W / 2;
  let vbY = lastGraphH / 2;
  if (svg && typeof clientX === "number" && typeof clientY === "number") {
    const rect = svg.getBoundingClientRect();
    const scaleToPx = Math.min(rect.width / GRAPH_W, rect.height / lastGraphH);
    if (scaleToPx > 0) {
      const offX = (rect.width - GRAPH_W * scaleToPx) / 2;
      const offY = (rect.height - lastGraphH * scaleToPx) / 2;
      vbX = (clientX - rect.left - offX) / scaleToPx;
      vbY = (clientY - rect.top - offY) / scaleToPx;
    }
  }
  const worldX = (vbX - graphTX) / graphScale;
  const worldY = (vbY - graphTY) / graphScale;
  graphScale = nextScale;
  graphTX = vbX - worldX * graphScale;
  graphTY = vbY - worldY * graphScale;
  applyGraphTransformFast();
}

function zoomGraph(factor) {
  zoomGraphAt(factor);
}
function resetView() { graphScale = 1; graphTX = 0; graphTY = 0; renderGraph(); }

const ICO_FS_ENTER = `<path d="M7 14H5v5h5v-2H7v-3zm-2-4h2V7h3V5H5v5zm12 7h-3v2h5v-5h-2v3zM14 5v2h3v3h2V5h-5z"/>`;
const ICO_FS_EXIT = `<path d="M5 16h3v3h2v-5H5v2zm3-8H5v2h5V5H8v3zm6 11h2v-3h3v-2h-5v5zm2-11V5h-2v5h5V8h-3z"/>`;

function isGraphFullscreen() {
  const card = document.getElementById("graph-studio-card");
  return !!(card && card.classList.contains("graph-fullscreen"));
}

function updateGraphFullscreenUI() {
  const fs = isGraphFullscreen();
  const btn = document.getElementById("graph-fs-btn");
  const ico = document.getElementById("graph-fs-ico");
  const lbl = document.getElementById("graph-fs-lbl");
  const t = T();
  if (btn) {
    btn.classList.toggle("active", fs);
    btn.setAttribute("aria-pressed", fs ? "true" : "false");
    btn.title = fs ? `${t.exitFullscreen} (Esc / F)` : `${t.fullscreen} (F)`;
  }
  if (ico) ico.innerHTML = fs ? ICO_FS_EXIT : ICO_FS_ENTER;
  if (lbl) lbl.textContent = fs ? t.exitFullscreen : t.fullscreen;
}

function setGraphFullscreen(enable) {
  const card = document.getElementById("graph-studio-card");
  if (!card) return;
  const want = !!enable;
  if (want && !document.getElementById("panel-graph")?.classList.contains("active")) {
    switchTab("graph");
  }
  card.classList.toggle("graph-fullscreen", want);
  document.body.classList.toggle("graph-fs-active", want);
  updateGraphFullscreenUI();
  if (want) {
    try {
      if (!document.fullscreenElement && document.documentElement.requestFullscreen) {
        const p = document.documentElement.requestFullscreen();
        if (p && typeof p.catch === "function") p.catch(() => {});
      }
    } catch {}
  } else {
    try {
      if (document.fullscreenElement && document.exitFullscreen) {
        const p = document.exitFullscreen();
        if (p && typeof p.catch === "function") p.catch(() => {});
      }
    } catch {}
  }
  requestAnimationFrame(() => renderGraph());
}

function toggleGraphFullscreen() {
  setGraphFullscreen(!isGraphFullscreen());
}

document.addEventListener("fullscreenchange", () => {
  if (!document.fullscreenElement && isGraphFullscreen()) {
    setGraphFullscreen(false);
  }
});

function fitFocusedChain() {
  const activePath = selectedPathIdx >= 0 ? (DATA.trifecta_paths || [])[selectedPathIdx] : null;
  if (!activePath) { resetView(); return; }
  const pts = (activePath.node_ids || []).map(id => nodePos[id]).filter(Boolean);
  if (!pts.length) return;
  let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
  pts.forEach(p => {
    minX = Math.min(minX, p.x);
    minY = Math.min(minY, p.y);
    maxX = Math.max(maxX, p.x + p.w);
    maxY = Math.max(maxY, p.y + p.h);
  });
  const padX = 56, padY = 64;
  const boxW = Math.max(300, (maxX - minX) + padX * 2);
  const boxH = Math.max(220, (maxY - minY) + padY * 2);
  const fitS = Math.min(GRAPH_W / boxW, lastGraphH / boxH);
  const s = Math.max(1.28, Math.min(2.0, fitS));
  const cx = (minX + maxX) / 2;
  const cy = (minY + maxY) / 2;
  graphScale = s;
  graphTX = (GRAPH_W / 2) - cx * s;
  graphTY = (lastGraphH / 2) - cy * s;
  const vp = document.getElementById("viewport");
  if (vp) vp.setAttribute("transform", `translate(${graphTX},${graphTY}) scale(${graphScale})`);
  const zLbl = document.getElementById("zoom-lbl");
  if (zLbl) zLbl.textContent = Math.round(graphScale * 100) + "%";
  updateMinimapViewport();
}

function renderMinimap(H, miniEdges) {
  const mm = document.getElementById("minimap-svg");
  if (!mm) return;
  const NS = "http://www.w3.org/2000/svg";
  mm.setAttribute("viewBox", `0 0 ${GRAPH_W} ${H}`);
  mm.setAttribute("preserveAspectRatio", "xMidYMid meet");
  while (mm.firstChild) mm.removeChild(mm.firstChild);

  const frag = document.createDocumentFragment();
  (miniEdges || []).forEach(ed => {
    const ln = document.createElementNS(NS, "line");
    ln.setAttribute("x1", String(ed.x1));
    ln.setAttribute("y1", String(ed.y1));
    ln.setAttribute("x2", String(ed.x2));
    ln.setAttribute("y2", String(ed.y2));
    ln.setAttribute("stroke", ed.col);
    ln.setAttribute("stroke-width", "12");
    ln.setAttribute("opacity", "0.78");
    frag.appendChild(ln);
  });
  Object.values(nodePos).forEach(p => {
    const rc = document.createElementNS(NS, "rect");
    rc.setAttribute("x", String(p.x));
    rc.setAttribute("y", String(p.y));
    rc.setAttribute("width", String(p.w));
    rc.setAttribute("height", String(p.h));
    rc.setAttribute("rx", "12");
    rc.setAttribute("fill", p.color);
    rc.setAttribute("opacity", "0.86");
    frag.appendChild(rc);
  });
  const vp = document.createElementNS(NS, "rect");
  vp.setAttribute("id", "mm-vp");
  vp.setAttribute("x", String(-graphTX / graphScale));
  vp.setAttribute("y", String(-graphTY / graphScale));
  vp.setAttribute("width", String(GRAPH_W / graphScale));
  vp.setAttribute("height", String(H / graphScale));
  vp.setAttribute("rx", "18");
  vp.setAttribute("fill", "rgba(66,133,244,0.14)");
  vp.setAttribute("stroke", "#4285f4");
  vp.setAttribute("stroke-width", "18");
  frag.appendChild(vp);
  mm.appendChild(frag);
}

function updateMinimapViewport() {
  const vpRect = document.getElementById("mm-vp");
  if (!vpRect) return;
  vpRect.setAttribute("x", String(-graphTX / graphScale));
  vpRect.setAttribute("y", String(-graphTY / graphScale));
  vpRect.setAttribute("width", String(GRAPH_W / graphScale));
  vpRect.setAttribute("height", String(lastGraphH / graphScale));
}

function renderStepScrubber() {
  const wrap = document.getElementById("step-scrubber-wrap");
  if (!wrap) return;
  const activePath = selectedPathIdx >= 0 ? (DATA.trifecta_paths || [])[selectedPathIdx] : null;
  if (!activePath) { wrap.innerHTML = ""; return; }
  const t = T();
  const sim = computeSimulatedMetrics();
  const isCut = sim.cutPathIDs.has(activePath.id);
  const actCls = isCut ? "active-cut" : "active";
  const narr = activeStep > 0 ? t.stepNarrations[Math.min(activeStep - 1, 3)] : pick(activePath.summary, activePath.summary_zh);

  wrap.innerHTML = `<div class="step-scrubber">
    <div class="scrubber-top">
      <div class="scrubber-pills">
        <span class="chip ${isCut ? "sev-ok" : "sev-critical"}">${esc(activePath.id)}</span>
        <button class="step-pill ${activeStep === 0 ? actCls : ""}" onclick="setAttackStep(0)">${esc(t.stepAll)}</button>
        ${t.stepLabels.map((lbl, idx) => `<button class="step-pill ${activeStep === idx + 1 ? actCls : ""}" onclick="setAttackStep(${idx + 1})">${esc(lbl)}</button>`).join("")}
      </div>
      <div style="display:flex;gap:4px;align-items:center;">
        <button class="step-pill" onclick="fitFocusedChain()" title="${esc(t.zoomChain)}">⌖ ${esc(t.zoomChain)}</button>
        <button class="step-pill" onclick="setAttackStep(activeStep <= 1 ? 4 : activeStep - 1)" title="${esc(t.stepPrev)}" aria-label="${esc(t.stepPrev)}">‹</button>
        <button class="step-pill ${stepTimer ? actCls : ""}" onclick="toggleStepPlayback()">${stepTimer ? "⏸ " + esc(t.stepPause) : "▶ " + esc(t.stepPlay)}</button>
        <button class="step-pill" onclick="setAttackStep(activeStep >= 4 ? 1 : activeStep + 1)" title="${esc(t.stepNext)}" aria-label="${esc(t.stepNext)}">›</button>
      </div>
    </div>
    <div class="scrubber-narrative">
      <span>${esc(narr)}</span>
      ${isCut ? `<span class="chip sev-ok">${esc(t.stepCutNote)}</span>` : ""}
    </div>
  </div>`;
}

(() => {
  const stage = document.getElementById("graph-stage");
  const minimap = document.getElementById("graph-minimap");
  let dragging = false, mmDragging = false, sx = 0, sy = 0, ox = 0, oy = 0;

  function panFromMinimap(e) {
    const r = minimap.getBoundingClientRect();
    const rx = Math.max(0, Math.min(1, (e.clientX - r.left) / r.width));
    const ry = Math.max(0, Math.min(1, (e.clientY - r.top) / r.height));
    const targetX = rx * GRAPH_W;
    const targetY = ry * lastGraphH;
    graphTX = (GRAPH_W / 2) - targetX * graphScale;
    graphTY = (lastGraphH / 2) - targetY * graphScale;
    const vp = document.getElementById("viewport");
    if (vp) vp.setAttribute("transform", `translate(${graphTX},${graphTY}) scale(${graphScale})`);
    updateMinimapViewport();
  }

  if (minimap) {
    minimap.addEventListener("mousedown", e => {
      e.stopPropagation();
      mmDragging = true;
      panFromMinimap(e);
    });
  }

  stage.addEventListener("mousedown", e => {
    if (e.target.closest(".node") || e.target.closest(".graph-minimap") || e.target.closest(".graph-bottom-left")) return;
    dragging = true; sx = e.clientX; sy = e.clientY; ox = graphTX; oy = graphTY;
  });
  window.addEventListener("mousemove", e => {
    if (mmDragging) { panFromMinimap(e); return; }
    if (!dragging) return;
    const svg = document.getElementById("graph-svg");
    let pxRatio = 1;
    if (svg) {
      const rect = svg.getBoundingClientRect();
      const s = Math.min(rect.width / GRAPH_W, rect.height / lastGraphH);
      if (s > 0) pxRatio = 1 / s;
    }
    graphTX = ox + (e.clientX - sx) * pxRatio;
    graphTY = oy + (e.clientY - sy) * pxRatio;
    applyGraphTransformFast();
  });
  window.addEventListener("mouseup", () => { dragging = false; mmDragging = false; });
  stage.addEventListener("wheel", e => {
    if (!e.ctrlKey && !e.metaKey) return;
    e.preventDefault();
    const factor = e.deltaY < 0 ? 1.1 : 0.91;
    zoomGraphAt(factor, e.clientX, e.clientY);
  }, { passive: false });
  stage.addEventListener("dblclick", e => {
    if (e.target.closest(".node") || e.target.closest(".graph-minimap") || e.target.closest(".graph-bottom-left")) return;
    const atDefault = Math.abs(graphScale - 1) < 0.08 && Math.abs(graphTX) < 12 && Math.abs(graphTY) < 12;
    if (selectedPathIdx >= 0 && atDefault) {
      fitFocusedChain();
      showSnackbar(T().dblFitMsg);
    } else {
      resetView();
      showSnackbar(T().dblResetMsg);
    }
  });
})();

function populateFilterSelects() {
  const t = T();
  const adapters = Array.from(new Set((DATA.findings || []).map(f => f.adapter).filter(Boolean))).sort();
  const selA = document.getElementById("adapter-filter");
  const prevA = selA.value;
  selA.innerHTML = `<option value="">${t.allAdapters}</option>` + adapters.map(a => `<option value="${esc(a)}">${esc(a)}</option>`).join("");
  selA.value = prevA;

  const kinds = Array.from(new Set((DATA.assets || []).map(a => a.kind).filter(Boolean))).sort();
  const selK = document.getElementById("asset-kind-filter");
  const prevK = selK.value;
  selK.innerHTML = `<option value="">${t.allKinds}</option>` + kinds.map(k => `<option value="${esc(k)}">${esc(k)}</option>`).join("");
  selK.value = prevK;

  const byS = (DATA.summary && DATA.summary.by_severity) || {};
  const sevs = ["all", "critical", "high", "medium", "low"];
  document.getElementById("sev-filters").innerHTML = sevs.map(s => {
    const act = activeSev === s;
    const cnt = s === "all" ? (DATA.summary.total_findings || 0) : (byS[s] || 0);
    const lbl = s === "all" ? t.allSev : t.sev[s];
    return `<button class="m3-filter-chip ripple-host ${act ? "active" : ""}" onclick="setSevFilter('${s}')">${act ? "✓ " : ""}${lbl} <span style="opacity:.7">(${cnt})</span></button>`;
  }).join("");

  const trusts = ["", "untrusted", "remote", "project", "trusted"];
  document.getElementById("trust-filters").innerHTML = trusts.map(tr => {
    const act = activeTrust === tr;
    return `<button class="m3-filter-chip ripple-host ${act ? "active" : ""}" onclick="setTrustFilter('${tr}')">${act ? "✓ " : ""}${tr || t.allTrust}</button>`;
  }).join("");
}

function setSevFilter(s) { activeSev = s; populateFilterSelects(); renderFindings(); }
function setTrustFilter(tr) { activeTrust = tr; populateFilterSelects(); renderAssets(); }
function toggleAutofixFilter() {
  autofixOnly = !autofixOnly;
  document.getElementById("autofix-flt").classList.toggle("active", autofixOnly);
  renderFindings();
}
function filterByASI(asi) {
  activeASI = asi;
  const btn = document.getElementById("asi-clear-btn");
  btn.style.display = "inline-flex";
  btn.textContent = `✓ OWASP: ${asi} ✕`;
  switchTab("findings");
  renderFindings();
}
function clearASIFilter() {
  activeASI = "";
  document.getElementById("asi-clear-btn").style.display = "none";
  renderFindings();
}

let visibleFindingsList = [];
let kbdFindingIdx = -1;

function renderRiskHeatmap() {
  const wrap = document.getElementById("findings-heatmap");
  if (!wrap) return;
  const t = T();
  const all = DATA.findings || [];
  if (!all.length) {
    const triCount = (DATA.trifecta_paths || []).length;
    const score = typeof DATA.score === "number" ? DATA.score : 100;
    const grade = DATA.grade || "A";
    const isClean = triCount === 0 && score >= 90;
    const badgeCls = isClean ? "sev-ok" : (score >= 65 ? "sev-medium" : "sev-high");
    const headline = isClean
      ? t.cleanTitle
      : (LANG === "zh"
        ? `单文件 0 告警，但检测到 ${triCount} 条跨工具致命三连攻击链`
        : `0 Single-File Findings — ${triCount} Compositional Lethal Trifecta Chain(s) Active`);
    const subline = isClean
      ? t.cleanSub
      : (LANG === "zh"
        ? "每个文件单独静态扫描均为 0 CVE，但跨工具组合后形成了完整外泄路径，请在攻击图与最小割面板中阻断。"
        : "Each file passed single-file static rules individually, yet cross-tool composition forms active exfiltration chains. Sever them in the Attack Graph & Min-Cut tab.");
    wrap.innerHTML = `<div style="display:flex;align-items:center;gap:10px;margin-bottom:4px;">
        <span class="chip ${badgeCls}">${esc(String(score))}/100 · Grade ${esc(grade)}</span>
        <strong>${esc(headline)}</strong>
      </div>
      <div class="brand-sub">${esc(subline)}</div>
      <div class="clean-hero-grid">
        <button class="clean-action-card" onclick="if(LIVE_MODE){switchTab('toolkit');selectToolkitTab('probe');}else{switchTab('${triCount > 0 ? "graph" : "assets"}');}">
          <strong style="font-size:13px;">${esc(t.cleanActProbe)}</strong>
          <span class="brand-sub" style="font-size:11.5px;">${esc(t.cleanActProbeDesc)}</span>
        </button>
        <button class="clean-action-card" onclick="switchTab('redteam')">
          <strong style="font-size:13px;">${esc(t.cleanActRedteam)}</strong>
          <span class="brand-sub" style="font-size:11.5px;">${esc(t.cleanActRedteamDesc)}</span>
        </button>
        <button class="clean-action-card" onclick="if(LIVE_MODE){switchTab('toolkit');selectToolkitTab('doctor');}else{exportJSON();}">
          <strong style="font-size:13px;">${esc(t.cleanActLock)}</strong>
          <span class="brand-sub" style="font-size:11.5px;">${esc(t.cleanActLockDesc)}</span>
        </button>
      </div>`;
    return;
  }

  const sevs = ["critical", "high", "medium", "low"];
  const matrix = {};
  let maxCell = 1;
  all.forEach(f => {
    const ad = f.adapter || "generic";
    const sv = sevs.includes(f.severity) ? f.severity : "low";
    if (!matrix[ad]) matrix[ad] = { critical: 0, high: 0, medium: 0, low: 0, weight: 0 };
    matrix[ad][sv]++;
    matrix[ad].weight += sv === "critical" ? 10 : sv === "high" ? 5 : sv === "medium" ? 2 : 1;
    if (matrix[ad][sv] > maxCell) maxCell = matrix[ad][sv];
  });
  const adapters = Object.keys(matrix).sort((a, b) => matrix[b].weight - matrix[a].weight || a.localeCompare(b));
  const curAd = document.getElementById("adapter-filter").value;
  const hasCellFilter = curAd !== "" || activeSev !== "all";

  wrap.innerHTML = `<div class="hm-head">
      <div class="hm-title">
        <svg class="ico ico-sm" viewBox="0 0 24 24"><path d="M3 3h8v8H3V3zm10 0h8v8h-8V3zM3 13h8v8H3v-8zm10 0h8v8h-8v-8z"/></svg>
        <span>${esc(t.heatmapTitle)}</span>
      </div>
      <div class="hm-legend">
        <span>${esc(t.heatmapHint)}</span>
        ${hasCellFilter ? `<button class="m3-filter-chip active" style="padding:3px 10px;font-size:11px;" onclick="clearHeatmapFilter()">${esc(t.heatmapClear)}</button>` : ""}
      </div>
    </div>
    <div class="hm-table-scroll">
      <table class="hm-grid" aria-label="${esc(t.heatmapTitle)}">
        <thead>
          <tr>
            <th>Ecosystem</th>
            ${sevs.map(s => `<th>${esc(t.sev[s] || s)}</th>`).join("")}
          </tr>
        </thead>
        <tbody>
          ${adapters.map(ad => `<tr>
            <td class="hm-row-lbl">${esc(ad)}</td>
            ${sevs.map(sv => {
              const cnt = matrix[ad][sv];
              const isActive = curAd === ad && activeSev === sv;
              if (!cnt) return `<td><span class="hm-cell zero" aria-label="${esc(ad)} ${esc(sv)}: 0">0</span></td>`;
              const alpha = (0.14 + 0.42 * (cnt / maxCell)).toFixed(2);
              return `<td><button type="button" class="hm-cell hm-sev-${sv}${isActive ? " active" : ""}" style="--hm-a:${alpha}" onclick="toggleHeatmapCell(${jsAttr(ad)},${jsAttr(sv)})" title="${esc(ad)} · ${esc(t.sev[sv] || sv)}: ${cnt}">${cnt}</button></td>`;
            }).join("")}
          </tr>`).join("")}
        </tbody>
      </table>
    </div>`;
}

function toggleHeatmapCell(adapter, sev) {
  const adSel = document.getElementById("adapter-filter");
  if (adSel.value === adapter && activeSev === sev) {
    clearHeatmapFilter();
    return;
  }
  adSel.value = adapter;
  activeSev = sev;
  populateFilterSelects();
  renderFindings();
}

function clearHeatmapFilter() {
  document.getElementById("adapter-filter").value = "";
  activeSev = "all";
  populateFilterSelects();
  renderFindings();
}

function highlightKbdFinding(idx) {
  if (!visibleFindingsList.length) { kbdFindingIdx = -1; return; }
  kbdFindingIdx = Math.max(0, Math.min(visibleFindingsList.length - 1, idx));
  document.querySelectorAll("#findings-tbody tr.kbd-focus, #findings-cards-wrap .f-card.kbd-focus").forEach(el => el.classList.remove("kbd-focus"));
  const row = document.querySelector(`#findings-tbody tr[data-fidx="${kbdFindingIdx}"]`);
  const card = document.querySelector(`#findings-cards-wrap .f-card[data-fidx="${kbdFindingIdx}"]`);
  const target = findingsView === "cards" ? card : row;
  if (row) row.classList.add("kbd-focus");
  if (card) card.classList.add("kbd-focus");
  if (target && target.scrollIntoView) target.scrollIntoView({ block: "nearest", behavior: "smooth" });
}

