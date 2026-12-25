# Tricut IDE 扩展（VS Code · Cursor · Windsurf · Trae · Kiro）

> **语言 / Language**: [English](README.md) | **中文**

轻量、零运行时依赖的 IDE 原生扩展，直接由本地单文件二进制 `tricut` 驱动。

## 核心能力

- **状态栏实时安全评分**：常驻显示当前工作区 AI / MCP 安全得分（如 `Tricut 96/100 (A)`），点击一键启动交互式攻击图控制台。
- **保存即检测的行内波浪线告警**：编辑并保存 `.mcp.json`、`cordis.patch.yml`、`SKILL.md`、`openclaw.json`、`docker-compose.yml` 等文件时，自动标出 OWASP Agentic Top 10（`ASI01–ASI10`）、CVE、Unicode 隐写与 MCP 漂移风险。
- **左侧活动栏 TreeView 侧边栏**：专属 Tricut 矢量图标入口，按严重级别分组展示工作区全部风险与安全评分，点击即可精准跳转到风险所在文件及行号。
- **行内 CodeLens 快捷操作条**：在存在风险的 MCP 配置、Skill 或工作流定义上方直接渲染 `Tricut: Preview Fix | Attack Graph` 行内快捷按钮。
- **一键 Quick Fix（灯泡菜单）**：直接预览可回滚的最小割 Unified Diff 补丁（`tricut fix`），或跳转至 Google M3 交互式攻击面控制台（`tricut ui`）。
- **命令面板内置红队演练**：支持在 IDE 中一键运行 17 项零风险内存红队靶场校验（`tricut redteam`）。

## 本地开发与调试

```bash
cd editors/vscode
npm install
npm run compile
# 在 VS Code / Cursor 中按 F5 启动 Extension Development Host 实时调试
```
