<p align="right">
  <strong>English</strong> · <a href="PLAYBOOK_CN.md">简体中文</a> · <a href="../README.md">← Back to README</a>
</p>

# Tricut 5-Minute Live Demo & Defense Playbook (`v1.0.0`)

A tight, reproducible 5-minute demonstration script ideal for competition judging, security team briefings, or recording a 15-second README showcase clip.

> **1-Command All-in-One Shortcut (`v1.0.0`):** Run `./bin/tricut up --demo` and open **`http://127.0.0.1:8765`** (or open the **100% Client-Side Go WebAssembly Live Playground** at [`docs/playground/index.html`](playground/index.html) with zero install, or `./bin/tricut top --demo --hub` for sparkline + fleet TUI!) to experience all 8 workspaces + **6 Curated `ui-ux-pro-max` Themes** (press `T` or open the Theme Swatch Popover!), Attack Graph + Trust Crossings + Counterfactual Edge Impacts, Interactive **Policy Simulation Workbench**, **7-Framework Compliance (incl. MITRE ATLAS™)**, **64-Scenario Live Red-Team Arena**, Multi-Node Fleet Hub (Trends + CSV Export + Prometheus `/metrics`), `tricut canary` / `vet` / `explain` / `bundle`, and 17+ Ecosystem Inventory!

---

## Minute 0:00–1:00 — Static Scan & 20:1 Min-Cut Revelation

```bash
make build
./bin/tricut scan --repo ./benchmarks/vulnerable-fixtures
```

- **Talking Point:** *"Traditional scanners dump 70 disconnected warnings. Tricut maps 13 global & Chinese AI ecosystems into a 5-Tier Capability Attack Graph in 12 ms, exposes 40 cross-tool Lethal Trifecta chains, and proves in 7 µs that **just 2 minimal edits sever all 40 chains (20:1 compression)**."*

## Minute 1:00–2:30 — Interactive Gemini Aurora Console & Compliance Matrix

```bash
./bin/tricut ui --repo ./benchmarks/vulnerable-fixtures --port 8765
```

1. Click **`Focus #1 Chain`** → step through the 4-step Wiz-style storyboard (`① Inject → ② Invoke → ③ Secret → ④ Exfil/RCE`).
2. Switch to **Gemini Dark Mode (`T`)** and click **`Simulate All`** → watch 40/40 chains sever into emerald shields as the ambient Aurora glow shifts!
3. Open **OWASP ASI & Compliance** tab → click **China MLPS 2.0 / TC260-003**, **NIST AI RMF**, and **ISO 42001** progress rings and click **`Export Compliance Markdown`**.
4. Toggle **`中文 | EN`** live with zero page reload.

## Minute 2:30–3:30 — 64-Attack In-Memory Red-Team Arena, Active Canary (`canary`), `tricut vet`, `tricut explain`, `tricut top` & OS Sandbox

```bash
./bin/tricut redteam
./bin/tricut canary test
./bin/tricut vet ./benchmarks/benign-fixtures
./bin/tricut explain TRICUT-RT-019
./bin/tricut top --demo --once
./bin/tricut run --dry-run --sandbox auto --policy approve -- npx -y @modelcontextprotocol/server-filesystem@1.0.0 .
```

- **Talking Point:** *"In under 1 millisecond, Tricut fires 64 live attacks completely in memory across MCP, Active Canary Honey-Tokens (`TRICUT-RT-019`), Zero-Secret Credential Broker (`TRICUT-RT-020`), Intent Alignment Goal-Hijacking Guard (`TRICUT-RT-021`), Ed25519 Signed Action Receipts, Trail of Bits TOFU/ANSI/Arg-Inject/Response shields, 2026 CVEs, `cc-switch`/`hermes-agent`, Squatting, Memory Guard, RAG/OAuth/5-Lang Drift, Streaming SSE LLM DLP, and A2A Delegation — scoring **64/64 (100.0%)** with a verified SHA-256 hash chain."*

## Minute 3:30–4:30 — Least-Privilege Policy Synthesis & Ed25519 Signed Lockfile

```bash
./bin/tricut policy-gen --repo ./benchmarks/vulnerable-fixtures
./bin/tricut lock --keygen /tmp/tricut-keys
./bin/tricut lock --repo ./benchmarks/benign-fixtures --sign --key /tmp/tricut-keys/tricut-lock.key -o /tmp/tricut.lock.json
./bin/tricut verify --repo ./benchmarks/benign-fixtures -l /tmp/tricut.lock.json --pubkey /tmp/tricut-keys/tricut-lock.pub
```

## Minute 4:30–5:00 — Enterprise Fleet Control Plane (`tricut hub`)

```bash
./bin/tricut hub --listen 127.0.0.1:8780 &
./bin/tricut scan --repo ./benchmarks/vulnerable-fixtures --push-hub http://127.0.0.1:8780 --node-name dev-laptop-1
./bin/tricut scan --repo ./benchmarks/benign-fixtures --push-hub http://127.0.0.1:8780 --node-name prod-service-1
```

Open `http://127.0.0.1:8780` → inspect the live SSE Aurora Fleet Gauge, click any node or Shadow MCP row to slide open the M3 detail drawer with exact remediation commands!
