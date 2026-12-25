#!/usr/bin/env node
// Zero-dependency Live MCP Security Radar builder for GitHub Pages (`docs/radar/`).
// Modes:
//   1. `--from-markdown docs/STATE_OF_MCP_SECURITY.md`: builds radar-data.json + index.html from the verified 50-repo empirical study.
//   2. `--scan-repos benchmarks/realworld-audit/radar-repos.json --bin ./bin/tricut [--limit N]`: shallow-clones and audits live GitHub repos.
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const flagVal = (name, fallback = "") => {
  const i = args.indexOf(name);
  return i >= 0 && i + 1 < args.length ? args[i + 1] : fallback;
};

const outDir = path.resolve(flagVal("--out", "docs/radar"));
const reposCfgPath = path.resolve(flagVal("--repos-cfg", "benchmarks/realworld-audit/radar-repos.json"));
const fromMd = flagVal("--from-markdown", "");
const scanRepos = flagVal("--scan-repos", "");
const tricutBin = path.resolve(flagVal("--bin", "bin/tricut"));
const limit = parseInt(flagVal("--limit", "0"), 10) || 0;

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

function parseFromMarkdown(mdPath) {
  const cats = loadCategories();
  const raw = fs.readFileSync(mdPath, "utf8");
  const lines = raw.split("\n");
  const repos = [];
  for (const line of lines) {
    if (!line.startsWith("|")) continue;
    const cols = line.split("|").slice(1, -1).map(s => s.trim());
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
    const grade = sm ? sm[2] : (score >= 90 ? "A" : score >= 80 ? "B" : score >= 70 ? "C" : score >= 45 ? "D" : "F");
    const notes = cols[10].replace(/\\\|/g, "|").replace(/\*\*/g, "").trim();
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
  try {
    for (const item of targets) {
      const repo = item.repo;
      const slug = repo.replace("/", "__");
      const dir = path.join(workDir, slug);
      try {
        execFileSync("git", ["clone", "--depth=1", "--quiet", `https://github.com/${repo}.git`, dir], {
          stdio: "pipe",
          timeout: 60_000,
        });
        const commit = execFileSync("git", ["-C", dir, "rev-parse", "--short=7", "HEAD"], { encoding: "utf8" }).trim();
        const t0 = Date.now();
        const jsonOut = execFileSync(tricutBin, ["scan", "--repo", dir, "--json"], {
          encoding: "utf8",
          maxBuffer: 64 * 1024 * 1024,
          timeout: 60_000,
        });
        const wallMs = Date.now() - t0;
        const parsed = JSON.parse(jsonOut);
        const stars = await fetchRepoStars(repo);
        const findings = (parsed.findings || []).length;
        const chains = (parsed.trifecta_paths || []).length;
        const minCut = (parsed.min_cut_plan && parsed.min_cut_plan.actions ? parsed.min_cut_plan.actions.length : 0);
        const topRules = [...new Set((parsed.findings || []).slice(0, 8).map(f => f.rule_id))].slice(0, 4);
        const notes = findings === 0 && chains === 0
          ? "Clean (0.0% FPR)"
          : findings === 0 && chains > 0
            ? "0 single-file CVEs, architectural cross-tool Lethal Trifecta exposure"
            : topRules.join(", ");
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
          notes,
        });
      } catch (err) {
        console.error(`[radar] skipped ${repo}: ${err.message}`);
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
  results.sort((a, b) => b.stars - a.stars || a.repo.localeCompare(b.repo));
  results.forEach((r, idx) => { r.rank = idx + 1; });
  return results;
}

function summarize(repos) {
  const totalStars = repos.reduce((s, r) => s + r.stars, 0);
  const totalAssets = repos.reduce((s, r) => s + r.assets, 0);
  const totalFindings = repos.reduce((s, r) => s + r.findings, 0);
  const cleanA = repos.filter(r => r.score === 100 && r.findings === 0).length;
  const trifectaOnly = repos.filter(r => r.trifecta_only).length;
  const withChains = repos.filter(r => r.trifecta_chains > 0).length;
  const times = repos.map(r => r.wall_ms).sort((a, b) => a - b);
  const medianMs = times.length ? times[Math.floor(times.length / 2)] : 0;
  return {
    total_repos: repos.length,
    total_stars: totalStars,
    total_assets: totalAssets,
    total_findings: totalFindings,
    clean_grade_a: cleanA,
    trifecta_only_count: trifectaOnly,
    repos_with_trifecta: withChains,
    median_wall_ms: medianMs,
  };
}

function renderHTML(dataset) {
  const tpl = fs.readFileSync(path.join(__dirname, "radar-template.html"), "utf8");
  const safeJSON = JSON.stringify(dataset).replace(/<\/script>/gi, "<\\/script>");
  return tpl.replace("/*__RADAR_DATA__*/{}", () => safeJSON);
}

function detectEngineVersion() {
  if (fs.existsSync(tricutBin)) {
    try {
      const v = execFileSync(tricutBin, ["version"], { encoding: "utf8", timeout: 5000 }).trim();
      if (v) return v.split(" ")[0] + " v" + (v.split(" ")[1] || "1.1.0");
    } catch {}
  }
  return "tricut v1.1.0";
}

async function main() {
  let repos = [];
  if (scanRepos) {
    repos = await scanLiveCorpus(path.resolve(scanRepos));
    // Preserve previous cached entries if transient network errors skipped any repo during weekly cron.
    const prevPath = path.join(outDir, "radar-data.json");
    if (limit === 0 && fs.existsSync(prevPath)) {
      try {
        const prev = JSON.parse(fs.readFileSync(prevPath, "utf8"));
        const seen = new Set(repos.map(r => r.repo));
        for (const old of (prev.repos || [])) {
          if (!seen.has(old.repo)) repos.push(old);
        }
        repos.sort((a, b) => b.stars - a.stars || a.repo.localeCompare(b.repo));
        repos.forEach((r, idx) => { r.rank = idx + 1; });
      } catch {}
    }
  } else if (fromMd) {
    repos = parseFromMarkdown(path.resolve(fromMd));
  } else {
    throw new Error("Specify --from-markdown <path> or --scan-repos <json>");
  }
  if (repos.length === 0) {
    throw new Error("No repositories parsed or scanned");
  }
  const dataset = {
    schema_version: "1.0",
    engine_version: detectEngineVersion(),
    generated_at: new Date().toISOString(),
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
