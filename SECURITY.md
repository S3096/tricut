<p align="right">
  <strong>English</strong> · <a href="SECURITY_CN.md">简体中文</a> · <a href="README.md">← Back to README</a>
</p>

# Security Policy

A security tool that runs on developer workstations and untrusted repositories has **zero room for sloppy shortcuts**. Here are the concrete security guarantees Tricut enforces in code, not just on paper.

---

## Tricut's Non-Negotiable Safety Guarantees

1. **Zero Arbitrary Code Execution During Scans**:
   Tricut NEVER spawns, imports, or executes untrusted `stdio` MCP servers, Git hooks, shell scripts, or `!!js` YAML tags while scanning. Every file read is bounded to 2 MiB and checked to reject binary payloads.
2. **Strictly Read-Only Live MCP Introspection (`--probe-mcp`)**:
   When you explicitly opt in to `--probe-mcp`, Tricut only sends read-only JSON-RPC 2.0 `initialize` and `tools/list` messages—it NEVER invokes `tools/call`.
3. **100% Offline by Default (Zero Telemetry, Zero Phone-Home)**:
   Tricut makes zero outbound network connections unless you explicitly pass `--probe-mcp` or `--llm-judge`.
4. **Never Reads Host Private Key Contents (`--host`)**:
   Host crown jewels (`~/.ssh`, `~/.aws/credentials`, `~/.kube/config`, `~/.npmrc`) are checked strictly via `os.Stat` existence metadata so they appear in your attack graph—raw key material is never opened, read, or serialized.
5. **Loopback + CSRF-Hardened Local Web Console (`tricut ui`)**:
   Binds exclusively to `127.0.0.1`, sets `X-Frame-Options: DENY` and `X-Content-Type-Options: nosniff`, rejects non-loopback `Origin` headers (preventing DNS rebinding), and enforces constant-time per-session `X-Tricut-Token` validation on every mutating endpoint (`/api/rescan`, `/api/fix/*`, `/api/restore`, `/api/proxy/approve`).
6. **Fail-Closed HITL Firewall & Rollback-Safe Autofix**:
   - In `tricut proxy --policy approve`, unanswered approval requests **fail closed** (block with JSON-RPC `-32002`) once `--approval-timeout` expires.
   - `tricut fix` always supports dry-run Unified Diff previews and writes a byte-exact snapshot manifest before touching any file so `tricut restore` rolls back cleanly.
7. **Minimal Supply Chain**:
   Only two direct Go dependencies (`github.com/spf13/cobra` and `gopkg.in/yaml.v3`) and a zero-CDN offline HTML frontend.

---

## Reporting a Vulnerability in Tricut

Found a security bug, bypass, or parser crash in Tricut itself? **Please do not open a public GitHub Issue.**

- Report privately via **GitHub Security Advisories** (or contact the maintainers privately) with minimal reproduction steps and affected version (`tricut version`).
- **Response SLA**: We acknowledge reports within **48 hours** and target a verified fix and release advisory within **7 days**.
- All responsible reporters are credited in our release notes unless anonymity is requested.
