#!/usr/bin/env node
// Zero-dependency Node 24 + Chrome DevTools Protocol (CDP) Visual QA & Screenshot Suite for Tricut.
// Usage: node scripts/visual_qa.mjs [--screenshots]
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import net from "node:net";
import { fileURLToPath } from "node:url";

const SAVE_SHOTS = process.argv.includes("--screenshots");
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const BIN = path.join(ROOT, "bin", "tricut");
const FIXTURES = path.join(ROOT, "benchmarks", "vulnerable-fixtures");
const SHOTS_DIR = path.join(ROOT, "docs", "screenshots");

const CHROME_CANDIDATES = [
  process.env.CHROME_PATH,
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "/Applications/Chromium.app/Contents/MacOS/Chromium",
  "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
  "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
  "/usr/bin/google-chrome",
  "/usr/bin/chromium",
  "/usr/bin/chromium-browser",
].filter(Boolean);

function findChrome() {
  for (const p of CHROME_CANDIDATES) {
    if (fs.existsSync(p)) return p;
  }
  throw new Error("No Chrome/Chromium binary found. Set CHROME_PATH.");
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
    srv.on("error", reject);
  });
}

async function waitForHTTP(url, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url);
      if (res.ok) return res;
    } catch {}
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

class CDPClient {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.seq = 0;
    this.pending = new Map();
    this.events = [];
    this.consoleErrors = [];
    this.exceptions = [];
    this.failedRequests = [];
  }
  connect() {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(this.wsUrl);
      this.ws = ws;
      ws.addEventListener("open", () => resolve());
      ws.addEventListener("error", (e) => reject(new Error(`CDP WS error: ${e.message || e}`)));
      ws.addEventListener("message", (ev) => {
        const msg = JSON.parse(String(ev.data));
        if (msg.id && this.pending.has(msg.id)) {
          const { res, rej } = this.pending.get(msg.id);
          this.pending.delete(msg.id);
          if (msg.error) rej(new Error(JSON.stringify(msg.error)));
          else res(msg.result);
          return;
        }
        if (msg.method === "Runtime.exceptionThrown") {
          const desc = msg.params?.exceptionDetails?.exception?.description || msg.params?.exceptionDetails?.text || "unknown";
          this.exceptions.push(desc);
        } else if (msg.method === "Runtime.consoleAPICalled" && msg.params?.type === "error") {
          const txt = (msg.params.args || []).map((a) => a.value ?? a.description ?? "").join(" ");
          this.consoleErrors.push(txt);
        } else if (msg.method === "Network.responseReceived") {
          const r = msg.params?.response;
          if (r && r.status >= 400 && !r.url.includes("favicon")) {
            this.failedRequests.push(`${r.status} ${r.url}`);
          }
        }
      });
    });
  }
  send(method, params = {}) {
    const id = ++this.seq;
    return new Promise((res, rej) => {
      this.pending.set(id, { res, rej });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async evalJS(expression) {
    const out = await this.send("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (out.exceptionDetails) {
      throw new Error(`Eval exception: ${out.exceptionDetails.exception?.description || out.exceptionDetails.text}`);
    }
    return out.result?.value;
  }
  async screenshot(outFile) {
    const { data } = await this.send("Page.captureScreenshot", { format: "png" });
    fs.mkdirSync(path.dirname(outFile), { recursive: true });
    fs.writeFileSync(outFile, Buffer.from(data, "base64"));
  }
  close() {
    try { this.ws?.close(); } catch {}
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const DOM_AUDIT_JS = `(function() {
  const issues = [];
  const docEl = document.documentElement;
  if (docEl.scrollWidth > window.innerWidth + 4) {
    issues.push("horizontal-overflow:" + docEl.scrollWidth + ">" + window.innerWidth);
  }
  // Check every .ico SVG icon is <= 36px in both dimensions!
  document.querySelectorAll("svg.ico, .graph-focus-pill svg, .graph-allcut-pill svg, .graph-query-pill svg").forEach((el) => {
    const r = el.getBoundingClientRect();
    if (r.width === 0 && r.height === 0) return;
    if (r.width > 36 || r.height > 36) {
      issues.push("oversized-icon:" + (el.className?.baseVal || el.tagName) + "=" + Math.round(r.width) + "x" + Math.round(r.height));
    }
  });
  // Check all visible buttons have non-zero size & readable contrast text/bg are not identical
  document.querySelectorAll("button.m3-btn, button.tab-btn").forEach((btn) => {
    const r = btn.getBoundingClientRect();
    if (r.width === 0 || r.height === 0) return;
    const cs = getComputedStyle(btn);
    if (cs.color === cs.backgroundColor && cs.backgroundImage === "none") {
      issues.push("invisible-button-text:" + (btn.textContent || "").trim().slice(0, 24));
    }
  });
  // Check active panel has non-empty content
  const activePanel = document.querySelector(".tab-panel.active");
  if (activePanel && activePanel.getBoundingClientRect().height < 40) {
    issues.push("collapsed-active-panel:" + activePanel.id);
  }
  return {
    theme: docEl.dataset.theme || "",
    lang: typeof LANG !== "undefined" ? LANG : "",
    activeTab: activePanel ? activePanel.id : "",
    scrollW: docEl.scrollWidth,
    innerW: window.innerWidth,
    issues,
  };
})()`;

async function main() {
  if (!fs.existsSync(BIN)) {
    throw new Error(`Binary not found at ${BIN}. Run 'make build' first.`);
  }
  const chromePath = findChrome();
  const appPort = await getFreePort();
  const cdpPort = await getFreePort();
  const tmpProfile = fs.mkdtempSync(path.join(os.tmpdir(), "tricut-chrome-qa-"));

  const serverProc = spawn(BIN, ["up", "--demo", "--repo", FIXTURES, "--port", String(appPort)], {
    cwd: ROOT,
    stdio: ["ignore", "pipe", "pipe"],
  });
  const chromeProc = spawn(
    chromePath,
    [
      "--headless=new",
      `--remote-debugging-port=${cdpPort}`,
      `--user-data-dir=${tmpProfile}`,
      "--window-size=1440,900",
      "--force-device-scale-factor=2",
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-background-networking",
      "--disable-extensions",
      "about:blank",
    ],
    { stdio: ["ignore", "pipe", "pipe"] }
  );

  let client;
  const allFailures = [];
  const check = (label, res) => {
    const tag = res.issues.length ? "FAIL" : "PASS";
    console.log(`[${tag}] ${label} (theme=${res.theme}, lang=${res.lang}, tab=${res.activeTab}, overflow=${res.scrollW}/${res.innerW})`);
    if (res.issues.length) {
      for (const iss of res.issues) {
        console.error(`   -> ${iss}`);
        allFailures.push(`${label}: ${iss}`);
      }
    }
  };

  try {
    await waitForHTTP(`http://127.0.0.1:${appPort}/api/target/info`, 15000);
    await waitForHTTP(`http://127.0.0.1:${cdpPort}/json/version`, 15000);

    const targetsRes = await fetch(`http://127.0.0.1:${cdpPort}/json/list`);
    const targets = await targetsRes.json();
    const pageTarget = targets.find((t) => t.type === "page") || targets[0];
    if (!pageTarget?.webSocketDebuggerUrl) throw new Error("No CDP page target found");

    client = new CDPClient(pageTarget.webSocketDebuggerUrl);
    await client.connect();
    await client.send("Page.enable");
    await client.send("Runtime.enable");
    await client.send("Network.enable");
    await client.send("Emulation.setDeviceMetricsOverride", {
      width: 1440,
      height: 900,
      deviceScaleFactor: 2,
      mobile: false,
    });

    await client.send("Page.navigate", { url: `http://127.0.0.1:${appPort}/` });
    await sleep(1600);

    // 1. Verify default state: English + Dark Mode + Focus #1 Chain check
    const initAudit = await client.evalJS(DOM_AUDIT_JS);
    if (initAudit.lang !== "en") allFailures.push(`Expected default lang=en, got ${initAudit.lang}`);
    if (initAudit.theme !== "dark") allFailures.push(`Expected default theme=dark, got ${initAudit.theme}`);
    check("Initial Load (EN / Dark / Graph)", initAudit);

    // Focus #1 Chain in Dark Mode & check pill icon size (regression check for giant target bug!)
    await client.evalJS(`if (typeof selectPath === 'function') selectPath(0);`);
    await sleep(350);
    check("Graph Focus #1 Chain (Dark)", await client.evalJS(DOM_AUDIT_JS));

    // Simulate All Min-Cut in Dark Mode + capture screenshot
    await client.evalJS(`if (typeof toggleAllSim === 'function') toggleAllSim(true);`);
    await sleep(400);
    check("Graph Min-Cut Simulate All (Dark)", await client.evalJS(DOM_AUDIT_JS));
    if (SAVE_SHOTS) {
      await client.screenshot(path.join(SHOTS_DIR, "dark-mincut-simulator.png"));
    }
    await client.evalJS(`if (typeof toggleAllSim === 'function') toggleAllSim(false);`);
    await sleep(200);

    // 2. Sweep all remaining 7 workspaces in Dark Mode
    for (const tab of ["findings", "owasp", "assets", "shield", "redteam", "toolkit", "hub"]) {
      await client.evalJS(`switchTab('${tab}')`);
      await sleep(400);
      check(`Tab:${tab} (Dark/EN)`, await client.evalJS(DOM_AUDIT_JS));
      if (SAVE_SHOTS && tab === "shield") {
        await client.screenshot(path.join(SHOTS_DIR, "dark-runtime-shield-hitl.png"));
      }
      if (SAVE_SHOTS && tab === "findings") {
        await client.screenshot(path.join(SHOTS_DIR, "dark-risk-heatmap.png"));
      }
    }

    // 3. Sweep all 6 Toolkit sub-tabs including Live MCP Inspector & SLSA Attestation
    await client.evalJS(`switchTab('toolkit')`);
    await sleep(200);
    for (const tk of ["bom", "policy", "sandbox", "doctor", "probe", "attest"]) {
      await client.evalJS(`if (typeof selectToolkitTab === 'function') selectToolkitTab('${tk}')`);
      await sleep(250);
      check(`Toolkit:${tk} (Dark/EN)`, await client.evalJS(DOM_AUDIT_JS));
    }

    // 4. Test Command Palette (Cmd+K) & Finding Detail Drawer
    await client.evalJS(`if (typeof openCmdK === 'function') openCmdK();`);
    await sleep(200);
    check("Command Palette Open (Dark)", await client.evalJS(DOM_AUDIT_JS));
    await client.evalJS(`if (typeof closeCmdK === 'function') closeCmdK();`);
    await client.evalJS(`switchTab('findings'); if (DATA.findings && DATA.findings[0]) openFindingDrawer(DATA.findings[0].id);`);
    await sleep(300);
    check("Finding Detail Drawer (Dark)", await client.evalJS(DOM_AUDIT_JS));
    await client.evalJS(`closeDrawer();`);

    // 5. Audit all 6 ui-ux-pro-max Curated Themes (light, cyber, tokyo, nordic, editorial) + capture theme shots
    await client.evalJS(`switchTab('graph'); if (typeof selectPath === 'function') selectPath(0);`);
    await sleep(250);
    for (const th of ["light", "cyber", "tokyo", "nordic", "editorial"]) {
      await client.evalJS(`if (typeof setTheme === 'function') setTheme('${th}', true);`);
      await sleep(300);
      const tAudit = await client.evalJS(DOM_AUDIT_JS);
      if (tAudit.theme !== th) allFailures.push(`Expected theme=${th}, got ${tAudit.theme}`);
      check(`Theme:${th} Graph Focus #1 (EN)`, tAudit);
      if (SAVE_SHOTS && th === "light") {
        await client.screenshot(path.join(SHOTS_DIR, "light-attack-graph.png"));
      }
      if (SAVE_SHOTS && th === "cyber") {
        await client.screenshot(path.join(SHOTS_DIR, "cyber-soc-theme.png"));
      }
      if (SAVE_SHOTS && th === "editorial") {
        await client.screenshot(path.join(SHOTS_DIR, "editorial-paper-theme.png"));
      }
    }
    await client.evalJS(`if (typeof setTheme === 'function') setTheme('light', true);`);
    await sleep(200);

    // 6. Switch to Chinese (ZH) and check Graph + Findings
    await client.evalJS(`setLang('zh');`);
    await sleep(300);
    check("Graph (Light/ZH)", await client.evalJS(DOM_AUDIT_JS));
    await client.evalJS(`switchTab('findings');`);
    await sleep(250);
    check("Findings + Heatmap (Light/ZH)", await client.evalJS(DOM_AUDIT_JS));

    // 7. Test 1280x800 laptop, 1024x768 compact & 768x900 tablet viewports
    for (const vp of [
      { label: "Laptop 1280x800", width: 1280, height: 800 },
      { label: "Compact 1024x768", width: 1024, height: 768 },
      { label: "Tablet 768x900", width: 768, height: 900 },
    ]) {
      await client.send("Emulation.setDeviceMetricsOverride", { width: vp.width, height: vp.height, deviceScaleFactor: 2, mobile: false });
      await client.evalJS(`switchTab('owasp');`);
      await sleep(250);
      check(`${vp.label} Compliance 6-Grid`, await client.evalJS(DOM_AUDIT_JS));
      await client.evalJS(`switchTab('graph');`);
      await sleep(250);
      check(`${vp.label} Graph`, await client.evalJS(DOM_AUDIT_JS));
    }

    // 8. Verify `/hub` seamlessly redirects into the unified `/#hub` workspace tab + opens Fleet Node Drawer
    await client.send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 2, mobile: false });
    await client.send("Page.navigate", { url: `http://127.0.0.1:${appPort}/hub` });
    await sleep(1100);
    const hubAudit = await client.evalJS(DOM_AUDIT_JS);
    if (hubAudit.activeTab !== "panel-hub") {
      allFailures.push(`Expected /hub redirect to activate panel-hub, got ${hubAudit.activeTab}`);
    }
    check("Unified /hub -> /#hub Redirect (1440x900)", hubAudit);
    await client.evalJS(`if (typeof openHubNodeDrawer === 'function') openHubNodeDrawer(0);`);
    await sleep(250);
    check("Unified Fleet Hub Node Drawer (1440x900)", await client.evalJS(DOM_AUDIT_JS));
    await client.evalJS(`if (typeof closeDrawer === 'function') closeDrawer();`);

    if (client.consoleErrors.length) {
      allFailures.push(`Console errors (${client.consoleErrors.length}): ${client.consoleErrors.join(" | ")}`);
    }
    if (client.exceptions.length) {
      allFailures.push(`Uncaught JS exceptions (${client.exceptions.length}): ${client.exceptions.join(" | ")}`);
    }
    if (client.failedRequests.length) {
      allFailures.push(`Failed HTTP requests (${client.failedRequests.length}): ${client.failedRequests.join(" | ")}`);
    }

    if (allFailures.length) {
      console.error("\n=== VISUAL QA FAILURES ===");
      for (const f of allFailures) console.error(" - " + f);
      process.exitCode = 1;
    } else {
      console.log("\nALL VISUAL QA CHECKS PASSED (0 console errors, 0 exceptions, 0 oversized icons, 0 overflows, 0 failed API calls)");
      if (SAVE_SHOTS) console.log("Refreshed screenshots in " + SHOTS_DIR);
    }
  } finally {
    client?.close();
    try { chromeProc.kill("SIGTERM"); } catch {}
    try { serverProc.kill("SIGTERM"); } catch {}
    await sleep(250);
    try { fs.rmSync(tmpProfile, { recursive: true, force: true }); } catch {}
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
