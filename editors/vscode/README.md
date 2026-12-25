# Tricut IDE Extension (VS Code · Cursor · Windsurf · Trae · Kiro)

> **Language / 语言**: **English** | [中文](README_CN.md)

Lightweight, zero-runtime-dependency IDE integration powered by your local `tricut` single binary.

## Capabilities

- **Live Status Bar Posture Badge** — Displays your real-time AI/MCP security score (`Tricut 96/100 (A)`) with instant click-to-launch Attack Graph Console.
- **Inline Diagnostics on Save** — Highlights OWASP Agentic Top 10 (`ASI01–ASI10`), 2025–2026 CVEs, DeepSeek Harness / WorkBuddy / Claude Code / Cursor / OpenClaw misconfigurations, Unicode steganography, and MCP drift directly inside `.mcp.json`, `cordis.patch.yml`, `SKILL.md`, and `docker-compose.yml`.
- **Activity Bar TreeView Sidebar** — Custom Tricut vector icon in the Activity Bar with live posture summary, grouped findings by severity, and click-to-jump navigation to the exact file and line.
- **Inline CodeLens Action Strip** — Renders inline `Tricut: Critical/High — Preview Fix | Attack Graph` actions directly above flagged MCP servers, skills, and workflow definitions.
- **One-Click Quick Fixes (`Lightbulb`)** — Preview rollback-safe Min-Cut Unified Diff fixes (`tricut fix`) or jump straight into the Google M3 Interactive Attack Graph (`tricut ui`).
- **In-Memory Red-Team Arena** — Run `Tricut: Run 17-Scenario In-Memory Red-Team Arena` directly from the Command Palette.

## Local Build & Development

```bash
cd editors/vscode
npm install
npm run compile
# Press F5 in VS Code / Cursor to launch an Extension Development Host
```
