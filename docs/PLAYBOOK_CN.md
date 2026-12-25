<p align="right">
  <a href="PLAYBOOK.md">English</a> · <strong>简体中文</strong> · <a href="../README_CN.md">← 返回首页</a>
</p>

# Tricut 5 分钟全栈实战演示与答辩剧本（`v1.0.0`）

本剧本可直接用于开源赛事答辩、企业安全团队汇报或录制 15 秒 GitHub 爆款演示短视频，全程 100% 本地可复现、零风险。

> **单命令全合一极速入口（`v1.0.0`）**：直接运行 `./bin/tricut up --demo` 并打开 **`http://127.0.0.1:8765`**（或免安装直接打开 **100% 纯前端 Go WebAssembly 实时体验靶场** [`docs/playground/index.html`](playground/index.html)，或运行 `./bin/tricut top --demo --hub` 体验纯终端大屏！），一站式演示全部 8 大工作区 + **6 套 `ui-ux-pro-max` 精选视觉主题**（按 `T` 循环或点选色卡面板！）、攻击图跨信任边界与反事实边影响力、交互式**策略模拟演练台**、**七大合规框架（含 MITRE ATLAS™）**、**64 场景实时红队靶场**、多节点舰队（趋势 + CSV 导出 + Prometheus `/metrics`）、`tricut canary`/`vet`/`explain`/`bundle` 与 17+ 生态资产规则库！

---

## 0:00–1:00 — 毫秒级扫描与 20:1 最小割降噪震撼开场

```bash
make build
./bin/tricut scan --repo ./benchmarks/vulnerable-fixtures --lang zh
```

- **解说要点**：“传统工具只会甩出 70 条孤立告警。Tricut 用 12 毫秒扫清 13 大国内外 AI 生态，建出五层能力攻击图，揪出 40 条跨工具「致命三要素」窃密链，并在 7 微秒内算出**只需改动 2 处最小配置，即可斩断全部 40 条链（20:1 降噪比）**。”

## 1:00–2:30 — Gemini Aurora 极光控制台与四大合规矩阵演示

```bash
./bin/tricut ui --repo ./benchmarks/vulnerable-fixtures --port 8765
```

1. 点击 **`Focus #1 Chain`**，拖动四步攻击剧本时间轴（`① 注入 → ② 调用 → ③ 窃密 → ④ 外泄/RCE`）。
2. 按 `T` 切换 **Gemini 暗黑极光主题**，点击右侧 **`Simulate All`**——现场演示 40/40 条红色流光攻击链瞬间变为翡翠护盾！
3. 切到 **OWASP ASI 合规矩阵**页签，依次点击 **中国等保 2.0 / TC260-003**、**NIST AI RMF**、**ISO 42001** 进度环，展示一键导出合规 Markdown 报告。
4. 点击顶部 **`中文 | EN`** 展示零刷新双语切换。

## 2:30–3:30 — 64 项全栈红队靶场、主动蜜罐（`canary`）、`tricut vet`、`tricut explain`、`tricut top` & 内核沙箱

```bash
./bin/tricut redteam --lang zh
./bin/tricut canary test
./bin/tricut vet ./benchmarks/benign-fixtures
./bin/tricut explain TRICUT-RT-019 --lang zh
./bin/tricut top --demo --once --lang zh
./bin/tricut run --dry-run --sandbox auto --policy approve -- npx -y @modelcontextprotocol/server-filesystem@1.0.0 .
```

- **解说要点**：“1 毫秒内纯内存演练 64 组攻击，覆盖 MCP、主动蜜罐诱饵（`TRICUT-RT-019`）、零密钥凭证代理（`TRICUT-RT-020`）、意图对齐防目标劫持（`TRICUT-RT-021`）、Ed25519 签名回执、Trail of Bits TOFU/ANSI/参数注入/响应投毒护盾、2026 CVE、`cc-switch`/`hermes-agent`、工具仿冒、记忆投毒、RAG/OAuth/五语言漂移、流式 SSE 脱敏与 A2A 委托，**64/64（100.0%）全拦截**且 SHA-256 哈希存证链校验完整。”

## 3:30–4:30 — 最小权限策略自动合成 & Ed25519 签名锁防伪造

```bash
./bin/tricut policy-gen --repo ./benchmarks/vulnerable-fixtures --lang zh
./bin/tricut lock --keygen /tmp/tricut-keys
./bin/tricut lock --repo ./benchmarks/benign-fixtures --sign --key /tmp/tricut-keys/tricut-lock.key -o /tmp/tricut.lock.json
./bin/tricut verify --repo ./benchmarks/benign-fixtures -l /tmp/tricut.lock.json --pubkey /tmp/tricut-keys/tricut-lock.pub --lang zh
```

## 4:30–5:00 — 单二进制企业集群控制面（`tricut hub` 实时 SSE 大屏）

```bash
./bin/tricut hub --listen 127.0.0.1:8780 &
./bin/tricut scan --repo ./benchmarks/vulnerable-fixtures --push-hub http://127.0.0.1:8780 --node-name dev-laptop-1
./bin/tricut scan --repo ./benchmarks/benign-fixtures --push-hub http://127.0.0.1:8780 --node-name prod-service-1
```

打开 `http://127.0.0.1:8780`：展示实时 SSE 极光集群均分仪表、全组织影子 MCP 台账，并点击任意节点/MCP 滑出 M3 详情抽屉与一键加固命令！
