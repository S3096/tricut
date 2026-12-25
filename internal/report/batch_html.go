package report

import (
	"bytes"
	"encoding/json"
	"html/template"
	"time"

	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/version"
)

// BatchRow summarizes one audited repository in a multi-repo organization scan.
type BatchRow struct {
	Repo      string `json:"repo"`
	Score     int    `json:"score"`
	Grade     string `json:"grade"`
	Assets    int    `json:"assets"`
	Findings  int    `json:"findings"`
	Critical  int    `json:"critical"`
	High      int    `json:"high"`
	Medium    int    `json:"medium"`
	Low       int    `json:"low"`
	Trifectas int    `json:"trifecta_paths"`
	MinCut    int    `json:"min_cut_actions"`
}

const batchHTMLTemplate = `<!DOCTYPE html>
<html lang="en" data-theme="light">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Tricut — Organization AI Security Leaderboard</title>
<style>
  :root, [data-theme="light"] {
    --bg: #f8fafd; --surface: #ffffff; --surface-2: #f0f4f9; --outline: #d2d9e4; --outline-sub: #e5eaf1;
    --text: #1f1f1f; --muted: #5f6368; --blue: #1a73e8; --blue-t: #e8f0fe; --blue-ot: #174ea6;
    --red: #d93025; --red-t: #fce8e6; --red-ot: #a50e0e;
    --orange: #e37400; --orange-t: #feefe3; --orange-ot: #b06000;
    --green: #1e8e3e; --green-t: #e6f4ea; --green-ot: #137333;
    --elev: 0 1px 2px rgba(60,64,67,.08), 0 2px 6px 1px rgba(60,64,67,.04);
  }
  [data-theme="dark"] {
    --bg: #131314; --surface: #1e1f20; --surface-2: #282a2c; --outline: #444746; --outline-sub: #2e3032;
    --text: #e3e3e3; --muted: #9aa0a6; --blue: #8ab4f8; --blue-t: rgba(138,180,248,.16); --blue-ot: #d2e3fc;
    --red: #f28b82; --red-t: rgba(242,139,130,.16); --red-ot: #fad2cf;
    --orange: #fcad70; --orange-t: rgba(252,173,112,.16); --orange-ot: #fed7aa;
    --green: #81c995; --green-t: rgba(129,201,149,.16); --green-ot: #ceead6;
    --elev: 0 2px 8px rgba(0,0,0,.38);
  }
  [data-theme="cyber"] {
    --bg: #050a07; --surface: #0c130e; --surface-2: #101c15; --outline: rgba(0,255,65,.24); --outline-sub: rgba(0,255,65,.12);
    --text: #e6f4ea; --muted: #82a88e; --blue: #00ff41; --blue-t: rgba(0,255,65,.14); --blue-ot: #d1fae5;
    --red: #ff3b3b; --red-t: rgba(255,59,59,.16); --red-ot: #fee2e2;
    --orange: #f59e0b; --orange-t: rgba(245,158,11,.16); --orange-ot: #fef3c7;
    --green: #00e676; --green-t: rgba(0,230,118,.15); --green-ot: #d1fae5;
    --elev: 0 2px 10px rgba(0,0,0,.55);
  }
  [data-theme="tokyo"] {
    --bg: #0f0f23; --surface: #1b1b30; --surface-2: #222242; --outline: rgba(165,180,252,.2); --outline-sub: rgba(165,180,252,.11);
    --text: #f8fafc; --muted: #a3a8d4; --blue: #818cf8; --blue-t: rgba(129,140,248,.16); --blue-ot: #e0e7ff;
    --red: #fb7185; --red-t: rgba(251,113,133,.16); --red-ot: #ffe4e6;
    --orange: #fb923c; --orange-t: rgba(251,146,60,.16); --orange-ot: #ffedd5;
    --green: #2dd4bf; --green-t: rgba(45,212,191,.15); --green-ot: #ccfbf1;
    --elev: 0 2px 10px rgba(5,5,18,.55);
  }
  [data-theme="nordic"] {
    --bg: #020617; --surface: #0e1223; --surface-2: #151e34; --outline: rgba(148,163,184,.24); --outline-sub: rgba(148,163,184,.12);
    --text: #f8fafc; --muted: #94a3b8; --blue: #38bdf8; --blue-t: rgba(56,189,248,.15); --blue-ot: #e0f2fe;
    --red: #f87171; --red-t: rgba(248,113,113,.15); --red-ot: #fee2e2;
    --orange: #fbbf24; --orange-t: rgba(251,191,36,.15); --orange-ot: #fef3c7;
    --green: #22c55e; --green-t: rgba(34,197,94,.15); --green-ot: #dcfce7;
    --elev: 0 2px 10px rgba(0,0,0,.55);
  }
  [data-theme="editorial"] {
    --bg: #fffbeb; --surface: #ffffff; --surface-2: #f8f2e8; --outline: rgba(24,24,27,.16); --outline-sub: rgba(24,24,27,.09);
    --text: #18181b; --muted: #52525b; --blue: #1d4ed8; --blue-t: rgba(37,99,235,.11); --blue-ot: #1e3a8a;
    --red: #b91c1c; --red-t: rgba(185,28,28,.10); --red-ot: #7f1d1d;
    --orange: #b45309; --orange-t: rgba(180,83,9,.13); --orange-ot: #78350f;
    --green: #047857; --green-t: rgba(4,120,87,.11); --green-ot: #064e3b;
    --elev: 0 1px 4px rgba(24,24,27,.08);
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: "Google Sans","Inter","PingFang SC",-apple-system,sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }
  .bar { position: sticky; top: 0; z-index: 20; background: var(--surface); border-bottom: 1px solid var(--outline-sub); }
  .bar-in { max-width: 1280px; margin: 0 auto; padding: 12px 24px; display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 18px; }
  .pill { font-size: 11px; font-weight: 700; padding: 2px 9px; border-radius: 999px; background: var(--blue-t); color: var(--blue-ot); }
  .wrap { max-width: 1280px; margin: 0 auto; padding: 24px; }
  .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-bottom: 20px; }
  @media (max-width: 820px) { .kpis { grid-template-columns: repeat(2, 1fr); } }
  .card { background: var(--surface); border: 1px solid var(--outline-sub); border-radius: 20px; padding: 18px 20px; box-shadow: var(--elev); }
  .kpi-l { font-size: 12.5px; font-weight: 600; color: var(--muted); }
  .kpi-v { font-size: 30px; font-weight: 700; margin-top: 6px; font-variant-numeric: tabular-nums; }
  .btn { height: 32px; padding: 0 12px; border-radius: 999px; border: 1px solid var(--outline); background: var(--surface); color: var(--text); font-size: 12px; font-weight: 600; cursor: pointer; }
  .btn.act { background: var(--blue-t); border-color: transparent; color: var(--blue-ot); }
  .table-wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th { text-align: left; padding: 11px 14px; font-size: 11.5px; color: var(--muted); background: var(--surface-2); border-bottom: 1px solid var(--outline-sub); white-space: nowrap; cursor: pointer; }
  td { padding: 13px 14px; border-bottom: 1px solid var(--outline-sub); vertical-align: middle; }
  .grade { display: inline-block; padding: 2px 10px; border-radius: 999px; font-weight: 700; font-size: 12px; }
  .g-ok { background: var(--green-t); color: var(--green-ot); }
  .g-mid { background: var(--orange-t); color: var(--orange-ot); }
  .g-bad { background: var(--red-t); color: var(--red-ot); }
  .meter { width: 120px; height: 8px; border-radius: 999px; background: var(--surface-2); overflow: hidden; display: inline-block; vertical-align: middle; margin-right: 8px; }
  .meter > i { display: block; height: 100%; border-radius: 999px; }
  .code { font-family: "Roboto Mono", monospace; font-size: 12px; background: var(--surface-2); padding: 2px 7px; border-radius: 6px; }
</style>
</head>
<body>
<header class="bar">
  <div class="bar-in">
    <div class="brand">
      <span>TRICUT</span><span class="pill">v{{.Version}}</span>
      <span id="hdr-sub" style="font-size:13px;font-weight:500;color:var(--muted);"></span>
    </div>
    <div style="display:flex;gap:8px;align-items:center;">
      <button class="btn" id="b-en" onclick="setLang('en')">EN</button>
      <button class="btn" id="b-zh" onclick="setLang('zh')">中文</button>
      <button class="btn" id="b-theme" onclick="toggleTheme()">Dark</button>
    </div>
  </div>
</header>
<main class="wrap">
  <section class="kpis" id="kpis"></section>
  <section class="card">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:14px;flex-wrap:wrap;gap:8px;">
      <h2 id="tbl-title" style="margin:0;font-size:16px;"></h2>
      <span style="font-size:12px;color:var(--muted);">{{.Timestamp}}</span>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th onclick="sortBy('repo')" id="th-repo"></th>
            <th onclick="sortBy('score')" id="th-score"></th>
            <th onclick="sortBy('grade')" id="th-grade"></th>
            <th onclick="sortBy('assets')" id="th-assets"></th>
            <th onclick="sortBy('findings')" id="th-findings"></th>
            <th onclick="sortBy('trifecta_paths')" id="th-tri"></th>
            <th onclick="sortBy('min_cut_actions')" id="th-cut"></th>
          </tr>
        </thead>
        <tbody id="tbody"></tbody>
      </table>
    </div>
  </section>
</main>
<script>
const ROWS = {{.RowsJSON}};
let LANG = "{{.DefaultLang}}" === "zh" ? "zh" : "en";
let THEME = "light";
let sortKey = "score", sortAsc = true;
const TXT = {
  zh: { sub:"多仓库 AI Agent 安全态势排行榜", title:"组织级 AI 安全健康度排行（点击表头排序）", kRepos:"已扫描仓库", kAvg:"平均安全分", kFind:"累计检出漏洞", kTri:"累计致命三角链", repo:"仓库", score:"安全评分", grade:"评级", assets:"AI 资产", findings:"漏洞数（严/高）", tri:"致命三角链", cut:"最小割加固项" },
  en: { sub:"Organization AI Agent Security Leaderboard", title:"Multi-Repository Security Posture Ranking (Click Headers to Sort)", kRepos:"Audited Repos", kAvg:"Average Score", kFind:"Total Findings", kTri:"Total Trifecta Chains", repo:"Repository", score:"Score", grade:"Grade", assets:"Assets", findings:"Findings (C/H)", tri:"Trifecta Chains", cut:"Min-Cut Fixes" }
};
const esc = s => String(s||"").replace(/[&<>"]/g, m => ({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;"}[m]));
function setLang(l){ LANG = l; render(); }
const BATCH_THEMES = ["dark", "light", "cyber", "tokyo", "nordic", "editorial"];
function toggleTheme(){
  THEME = BATCH_THEMES[(BATCH_THEMES.indexOf(THEME) + 1) % BATCH_THEMES.length];
  document.documentElement.setAttribute("data-theme", THEME);
  document.getElementById("b-theme").textContent = "Theme: " + THEME;
}
function sortBy(k){ if(sortKey===k) sortAsc=!sortAsc; else { sortKey=k; sortAsc=(k==="repo"||k==="score"); } render(); }
function render(){
  const t = TXT[LANG];
  document.getElementById("b-zh").classList.toggle("act", LANG==="zh");
  document.getElementById("b-en").classList.toggle("act", LANG==="en");
  document.getElementById("hdr-sub").textContent = t.sub;
  document.getElementById("tbl-title").textContent = t.title;
  document.getElementById("th-repo").textContent = t.repo;
  document.getElementById("th-score").textContent = t.score;
  document.getElementById("th-grade").textContent = t.grade;
  document.getElementById("th-assets").textContent = t.assets;
  document.getElementById("th-findings").textContent = t.findings;
  document.getElementById("th-tri").textContent = t.tri;
  document.getElementById("th-cut").textContent = t.cut;

  const avg = ROWS.length ? Math.round(ROWS.reduce((s,r)=>s+r.score,0)/ROWS.length) : 100;
  const totF = ROWS.reduce((s,r)=>s+r.findings,0);
  const totT = ROWS.reduce((s,r)=>s+r.trifecta_paths,0);
  document.getElementById("kpis").innerHTML = [
    [t.kRepos, ROWS.length, "var(--blue)"],
    [t.kAvg, avg + "/100", avg>=80?"var(--green)":avg>=50?"var(--orange)":"var(--red)"],
    [t.kFind, totF, totF?"var(--red)":"var(--green)"],
    [t.kTri, totT, totT?"var(--orange)":"var(--green)"]
  ].map(x=>'<div class="card"><div class="kpi-l">'+x[0]+'</div><div class="kpi-v" style="color:'+x[2]+'">'+x[1]+'</div></div>').join("");

  const sorted = [...ROWS].sort((a,b)=>{
    const av = a[sortKey], bv = b[sortKey];
    const cmp = typeof av === "string" ? av.localeCompare(bv) : (av - bv);
    return sortAsc ? cmp : -cmp;
  });
  document.getElementById("tbody").innerHTML = sorted.map(r=>{
    const col = r.score>=80?"#34a853":r.score>=50?"#fa7b17":"#ea4335";
    const gcls = r.score>=80?"g-ok":r.score>=50?"g-mid":"g-bad";
    return '<tr><td><span class="code">'+esc(r.repo)+'</span></td>'+
      '<td><span class="meter"><i style="width:'+r.score+'%;background:'+col+'"></i></span><strong>'+r.score+'</strong>/100</td>'+
      '<td><span class="grade '+gcls+'">'+esc(r.grade)+'</span></td>'+
      '<td>'+r.assets+'</td>'+
      '<td><strong>'+r.findings+'</strong> <span style="color:var(--muted);font-size:12px;">('+r.critical+'C / '+r.high+'H)</span></td>'+
      '<td><span class="grade '+(r.trifecta_paths?"g-bad":"g-ok")+'">'+r.trifecta_paths+'</span></td>'+
      '<td>'+r.min_cut_actions+'</td></tr>';
  }).join("");
}
render();
</script>
</body>
</html>`

// RenderBatchHTML generates a self-contained Google M3 multi-repository security leaderboard HTML page.
func RenderBatchHTML(rows []BatchRow, defaultLang i18n.Lang) ([]byte, error) {
	if defaultLang != i18n.LangZH {
		defaultLang = i18n.LangEN
	}
	b, err := json.Marshal(rows)
	if err != nil {
		return nil, err
	}
	tpl, err := template.New("batch").Parse(batchHTMLTemplate)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	err = tpl.Execute(&out, struct {
		Version     string
		DefaultLang string
		Timestamp   string
		RowsJSON    template.JS
	}{
		Version:     version.Version,
		DefaultLang: string(defaultLang),
		Timestamp:   time.Now().UTC().Format(time.RFC3339),
		RowsJSON:    template.JS(b),
	})
	return out.Bytes(), err
}
