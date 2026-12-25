---
name: tricut-audit
description: Audit the current workspace or workstation for AI Agent & MCP security risks, Lethal Trifecta attack chains, and minimum-cut hardening steps using the local Tricut CLI.
---

# Tricut Security Audit Skill

Use this skill whenever the user asks to audit AI agent configurations, inspect MCP servers, check for Lethal Trifecta attack chains, verify tool lockfiles, generate least-privilege sandboxes, or test runtime firewall defenses.

## Safe Read-Only Workflow

1. **Quick Readiness Check**:
   Run `tricut doctor --repo .` to see detected AI ecosystems, security posture score, lockfile health, and MCP firewall coverage.

2. **Full-Stack Security Audit & Min-Cut Plan**:
   Run `tricut scan --repo . --format json` (or `--html tricut-report.html` for the interactive Google Material Design 3 attack graph) to list findings mapped to OWASP Agentic Top 10 (`ASI01-ASI10`) and summarize the smallest set of Min-Cut edits that break all cross-tool chains.

3. **Dry-Run Hardening Preview (Never Mutate Without User Approval)**:
   Run `tricut fix --repo .` (dry-run by default) to inspect unified diffs before suggesting `tricut fix --repo . --apply` or `tricut restore <snapshot-id>`.

4. **Least-Privilege Sandbox & Red-Team Verification**:
   - Generate an OS/container sandbox profile with `tricut sandbox --repo . --target seatbelt` (or `bwrap` / `docker`).
   - Run zero-risk defense verification with `tricut redteam`.
   - Verify SHA-256 tamper-evident runtime logs with `tricut audit-verify <proxy.jsonl>`.
