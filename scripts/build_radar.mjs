#!/usr/bin/env node
// Zero-dependency Live MCP Security Radar builder for GitHub Pages (`docs/radar/`).
// Modes:
//   1. `--from-markdown docs/STATE_OF_MCP_SECURITY.md`: builds radar-data.json + index.html from the verified 50-repo empirical study.
//   2. `--scan-repos benchmarks/realworld-audit/radar-repos.json --bin ./bin/tricut [--limit N]`: shallow-clones and audits live GitHub repos.
import { execFile, execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const flagVal = (name, fallback = "") => {
  const i = args.indexOf(name);
  return i >= 0 && i + 1 < args.length ? args[i + 1] : fallback;
};

const outDir = path.resolve(flagVal("--out", "docs/radar"));
const reposCfgPath = path.resolve(flagVal("--repos-cfg", "benchmarks/realworld-audit/radar-repos.json"));
const fromMd = flagVal("--from-markdown", "");
const fromJson = flagVal("--from-json", "");
const scanRepos = flagVal("--scan-repos", "");
const tricutBin = path.resolve(flagVal("--bin", "bin/tricut"));
const limit = parseInt(flagVal("--limit", "0"), 10) || 0;
const concurrency = Math.max(1, Math.min(8, parseInt(flagVal("--concurrency", "4"), 10) || 4));

function loadCategories() {
  const m = new Map();
  if (fs.existsSync(reposCfgPath)) {
    const arr = JSON.parse(fs.readFileSync(reposCfgPath, "utf8"));
    for (const item of arr) m.set(item.repo, item.category || "MCP / Agent");
  }
  return m;
}

function cleanCell(s) {
  return s.replace(/\*\*/g, "").replace(/`/g, "").trim();
}

function parseIntCell(s) {
  const n = parseInt(cleanCell(s).replace(/[^\d]/g, ""), 10);
  return Number.isFinite(n) ? n : 0;
}

function splitMarkdownRow(line) {
  // Split on unescaped `|` only so `curl \| bash` stays intact inside the cell.
  const trimmed = line.trim().replace(/^\|/, "").replace(/\|$/, "");
  const cols = [];
  let cur = "";
  for (let i = 0; i < trimmed.length; i++) {
    if (trimmed[i] === "\\" && trimmed[i + 1] === "|") {
      cur += "|";
      i++;
      continue;
    }
    if (trimmed[i] === "|") {
      cols.push(cur.trim());
      cur = "";
      continue;
    }
    cur += trimmed[i];
  }
  cols.push(cur.trim());
  return cols;
}

function extractRules(text) {
  const out = new Set();
  const str = String(text || "");
  // Match any TRICUT-<FAMILY>-<NNN> ID plus known unprefixed shorthands like SKILL-002/003 or CICD-001/002/003
  const rePrefixed = /\bTRICUT-([A-Z0-9]+)-(\d{3}(?:\/\d{3})*)\b/g;
  let m;
  while ((m = rePrefixed.exec(str)) !== null) {
    const fam = m[1];
    for (const num of m[2].split("/")) {
      out.add(`${fam}-${num}`);
    }
  }
  const reRule = /\b(MCP|CICD|SKILL|DOCKER|DEVCON|OAUTH|TRANS|RAG|GUARD|BROWSER|HARDEN|TAINT|EXT|K8S|PERM|WF|AGENT|SEC|DEOBF|MEM|SUPPLY|DRIFT|XSS|SQUAT|RT|UNI|SCRIPT|SCHEMA)-(\d{3}(?:\/\d{3})*)\b/g;
  while ((m = reRule.exec(str)) !== null) {
    const fam = m[1];
    for (const num of m[2].split("/")) {
      out.add(`${fam}-${num}`);
    }
  }
  const reCVE = /\bCVE-\d{4}-\d{4,7}\b/g;
  while ((m = reCVE.exec(str)) !== null) {
    out.add(m[0]);
  }
  return [...out];
}

function parseFromMarkdown(mdPath) {
  const cats = loadCategories();
  const raw = fs.readFileSync(mdPath, "utf8");
  const lines = raw.split("\n");
  const repos = [];
  for (const line of lines) {
    if (!line.startsWith("|")) continue;
    const cols = splitMarkdownRow(line);
    if (cols.length < 11) continue;
    const rank = parseInt(cols[0], 10);
    if (!Number.isFinite(rank)) continue;
    const repo = cleanCell(cols[1]);
    if (!repo.includes("/")) continue;
    const stars = parseIntCell(cols[2]);
    const commit = cleanCell(cols[3]);
    const wallMs = parseIntCell(cols[4]);
    const assets = parseIntCell(cols[5]);
    const findings = parseIntCell(cols[6]);
    const chains = parseIntCell(cols[7]);
    const minCut = parseIntCell(cols[8]);
    const scoreRaw = cleanCell(cols[9]);
    const sm = scoreRaw.match(/(\d+)\s*\(([A-F])\)/);
    const score = sm ? parseInt(sm[1], 10) : parseIntCell(scoreRaw);
    const grade = sm ? sm[2] : (score >= 90 ? "A" : score >= 80 ? "B" : score >= 65 ? "C" : score >= 45 ? "D" : "F");
    const notes = cols[10].replace(/\\\|/g, "|").replace(/\*\*/g, "").trim();
    const rules = extractRules(notes);
    repos.push({
      rank,
      repo,
      url: `https://github.com/${repo}`,
      category: cats.get(repo) || "MCP / Agent",
      stars,
      commit,
      wall_ms: wallMs,
      assets,
      findings,
      trifecta_chains: chains,
      min_cut: minCut,
      score,
      grade,
      trifecta_only: findings === 0 && chains > 0,
      rules,
      notes,
    });
  }
  return repos;
}

async function fetchRepoStars(repo) {
  const headers = { "User-Agent": "tricut-security-radar", Accept: "application/vnd.github+json" };
  if (process.env.GITHUB_TOKEN) headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  try {
    const res = await fetch(`https://api.github.com/repos/${repo}`, { headers });
    if (!res.ok) return 0;
    const j = await res.json();
    return Number(j.stargazers_count) || 0;
  } catch {
    return 0;
  }
}

async function scanLiveCorpus(listPath) {
  const items = JSON.parse(fs.readFileSync(listPath, "utf8"));
  const targets = limit > 0 ? items.slice(0, limit) : items;
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "tricut-radar-"));
  const results = [];
  const hardenedGitFlags = [
    "-c", "core.hooksPath=/dev/null",
    "-c", "core.fsmonitor=",
    "-c", "core.sshCommand=false",
    "-c", "protocol.ext.allow=never",
  ];
  const gitEnv = { ...process.env, GIT_CONFIG_NOSYSTEM: "1" };

  let cursor = 0;
  const worker = async () => {
    while (true) {
      const idx = cursor++;
      if (idx >= targets.length) break;
      const item = targets[idx];
      const repo = item.repo;
      const slug = repo.replace("/", "__");
      const dir = path.join(workDir, slug);
      try {
        await execFileAsync("git", [...hardenedGitFlags, "clone", "--depth=1", "--quiet", `https://github.com/${repo}.git`, dir], {
          timeout: 90_000,
          maxBuffer: 8 * 1024 * 1024,
          env: gitEnv,
        });
        const { stdout: commitOut } = await execFileAsync("git", [...hardenedGitFlags, "-C", dir, "rev-parse", "--short=7", "HEAD"], {
          encoding: "utf8",
          timeout: 15_000,
          env: gitEnv,
        });
        const commit = commitOut.trim();
        const t0 = Date.now();
        const { stdout: jsonOut } = await execFileAsync(tricutBin, ["scan", "--repo", dir, "--format", "json", "--no-color"], {
          encoding: "utf8",
          maxBuffer: 64 * 1024 * 1024,
          timeout: 90_000,
        });
        const wallMs = Date.now() - t0;
        const parsed = JSON.parse(jsonOut);
        const stars = await fetchRepoStars(repo);
        const findings = (parsed.findings || []).length;
        const chains = (parsed.trifecta_paths || []).length;
        const minCut = (parsed.min_cut_plan && parsed.min_cut_plan.actions ? parsed.min_cut_plan.actions.length : 0);
        const uniqueRules = [...new Set((parsed.findings || []).map(f => f.rule_id).filter(Boolean))];
        const topRules = uniqueRules.slice(0, 4);
        const notes = findings === 0 && chains === 0
          ? "Clean (0.0% FPR)"
          : findings === 0 && chains > 0
            ? "0 single-file CVEs, architectural cross-tool Lethal Trifecta exposure"
            : topRules.map(r => `\`${r}\``).join(", ");
        results.push({
          rank: 0,
          repo,
          url: `https://github.com/${repo}`,
          category: item.category || "MCP / Agent",
          stars,
          commit,
          wall_ms: wallMs,
          assets: (parsed.assets || []).length,
          findings,
          trifecta_chains: chains,
          min_cut: minCut,
          score: parsed.score ?? 0,
          grade: parsed.grade || "F",
          trifecta_only: findings === 0 && chains > 0,
          rules: extractRules(uniqueRules.slice(0, 8).join(", ")),
          notes,
        });
        console.log(`[radar] ${results.length}/${targets.length} ${repo} -> score=${parsed.score ?? 0} (${parsed.grade || "F"}) findings=${findings} chains=${chains} (${wallMs}ms)`);
      } catch (err) {
        console.error(`[radar] skipped ${repo}: ${err.message}`);
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  };

  try {
    await Promise.all(Array.from({ length: Math.min(concurrency, targets.length) }, () => worker()));
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
  results.sort((a, b) => b.stars - a.stars || a.repo.localeCompare(b.repo));
  results.forEach((r, idx) => { r.rank = idx + 1; });
  return results;
}

function calcMedian(sortedNums) {
  const n = sortedNums.length;
  if (!n) return 0;
  const mid = Math.floor(n / 2);
  return n % 2 === 1 ? sortedNums[mid] : Math.round((sortedNums[mid - 1] + sortedNums[mid]) / 2);
}

function summarize(repos) {
  const totalStars = repos.reduce((s, r) => s + r.stars, 0);
  const totalAssets = repos.reduce((s, r) => s + r.assets, 0);
  const totalFindings = repos.reduce((s, r) => s + r.findings, 0);
  const totalChains = repos.reduce((s, r) => s + r.trifecta_chains, 0);
  const totalMinCut = repos.reduce((s, r) => s + r.min_cut, 0);
  const cleanA = repos.filter(r => r.score === 100 && r.findings === 0).length;
  const trifectaOnly = repos.filter(r => r.trifecta_only).length;
  const withChains = repos.filter(r => r.trifecta_chains > 0).length;
  const times = repos.map(r => r.wall_ms).sort((a, b) => a - b);
  const scores = repos.map(r => r.score).sort((a, b) => a - b);
  const medianMs = calcMedian(times);
  const medianScore = calcMedian(scores);
  const avgScore = repos.length ? Math.round((repos.reduce((s, r) => s + r.score, 0) / repos.length) * 10) / 10 : 0;

  const gradeCounts = { A: 0, B: 0, C: 0, D: 0, F: 0 };
  const catMap = new Map();
  const ruleMap = new Map();
  for (const r of repos) {
    if (gradeCounts[r.grade] !== undefined) gradeCounts[r.grade]++;
    const c = catMap.get(r.category) || { category: r.category, count: 0, stars: 0, assets: 0, findings: 0, with_trifecta: 0, score_sum: 0 };
    c.count++;
    c.stars += r.stars;
    c.assets += r.assets;
    c.findings += r.findings;
    if (r.trifecta_chains > 0) c.with_trifecta++;
    c.score_sum += r.score;
    catMap.set(r.category, c);
    for (const rule of (r.rules || extractRules(r.notes))) {
      ruleMap.set(rule, (ruleMap.get(rule) || 0) + 1);
    }
  }
  const categoryStats = [...catMap.values()]
    .map(c => ({
      category: c.category,
      count: c.count,
      stars: c.stars,
      assets: c.assets,
      findings: c.findings,
      with_trifecta: c.with_trifecta,
      trifecta_pct: Math.round((c.with_trifecta * 100) / Math.max(1, c.count)),
      avg_score: Math.round((c.score_sum / Math.max(1, c.count)) * 10) / 10,
    }))
    .sort((a, b) => b.count - a.count || b.stars - a.stars);
  const topRules = [...ruleMap.entries()]
    .map(([rule, count]) => ({ rule, count }))
    .sort((a, b) => b.count - a.count || a.rule.localeCompare(b.rule))
    .slice(0, 12);

  return {
    total_repos: repos.length,
    total_stars: totalStars,
    total_assets: totalAssets,
    total_findings: totalFindings,
    total_trifecta_chains: totalChains,
    total_min_cut_edits: totalMinCut,
    clean_grade_a: cleanA,
    trifecta_only_count: trifectaOnly,
    repos_with_trifecta: withChains,
    median_wall_ms: medianMs,
    avg_score: avgScore,
    median_score: medianScore,
    grade_counts: gradeCounts,
    category_stats: categoryStats,
    top_rules: topRules,
  };
}

function renderHTML(dataset) {
  const tpl = fs.readFileSync(path.join(__dirname, "radar-template.html"), "utf8");
  const safeJSON = JSON.stringify(dataset)
    .replace(/</g, "\\u003c")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
  return tpl.replace("/*__RADAR_DATA__*/{}", () => safeJSON);
}

function detectEngineVersion() {
  if (fs.existsSync(tricutBin)) {
    try {
      const v = execFileSync(tricutBin, ["version"], { encoding: "utf8", timeout: 5000 }).trim();
      if (v) return v.split(" ")[0] + " v" + (v.split(" ")[1] || "1.2.2");
    } catch {}
  }
  return "tricut v1.2.2";
}

async function main() {
  let repos = [];
  let preserveGeneratedAt = "";
  if (scanRepos) {
    repos = await scanLiveCorpus(path.resolve(scanRepos));
    if (repos.length === 0) {
      throw new Error("Live corpus scan produced 0 successful repos — aborting instead of publishing stale cache");
    }
    // Preserve previous cached entries and star counts if transient network/API errors occurred during weekly cron.
    const prevPath = path.join(outDir, "radar-data.json");
    if (fs.existsSync(prevPath)) {
      try {
        const prev = JSON.parse(fs.readFileSync(prevPath, "utf8"));
        const prevByRepo = new Map((prev.repos || []).map(r => [r.repo, r]));
        for (const r of repos) {
          const old = prevByRepo.get(r.repo);
          if ((!r.stars || r.stars === 0) && old && old.stars > 0) {
            r.stars = old.stars;
          }
        }
        if (limit === 0) {
          const seen = new Set(repos.map(r => r.repo));
          for (const old of (prev.repos || [])) {
            if (!seen.has(old.repo)) repos.push(old);
          }
        }
        repos.sort((a, b) => b.stars - a.stars || a.repo.localeCompare(b.repo));
        repos.forEach((r, idx) => { r.rank = idx + 1; });
      } catch {}
    }
  } else if (fromJson) {
    const existing = JSON.parse(fs.readFileSync(path.resolve(fromJson), "utf8"));
    repos = existing.repos || [];
    preserveGeneratedAt = existing.generated_at || "";
  } else if (fromMd) {
    repos = parseFromMarkdown(path.resolve(fromMd));
  } else {
    throw new Error("Specify --from-markdown <path>, --from-json <path>, or --scan-repos <json>");
  }
  if (repos.length === 0) {
    throw new Error("No repositories parsed or scanned");
  }
  const dataset = {
    schema_version: "1.0",
    engine_version: detectEngineVersion(),
    generated_at: preserveGeneratedAt || new Date().toISOString(),
    summary: summarize(repos),
    repos,
  };
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, "radar-data.json"), JSON.stringify(dataset, null, 2) + "\n", "utf8");
  fs.writeFileSync(path.join(outDir, "index.html"), renderHTML(dataset), "utf8");
  console.log(`[OK] Generated Live MCP Security Radar (${repos.length} repos, ${dataset.summary.total_stars.toLocaleString()} stars) -> ${outDir}`);
}

main().catch(err => {
  console.error(err);
  process.exit(1);
});
