# Changelog

All notable changes to **Tricut** are documented in this file.

## [2.1.0] — Guard-Asymmetry Wave 2 Detectors (+5 Rule IDs → 166 Total), Pure-Syntax Denoiser & Field Precision Tuning

### New Source-Level Deep Analyzers (+5 Rule IDs → 166 Total)
- **Loopback Self-Hop & Scoped-Role RPC Auth Asymmetry (`internal/analyzer/authsurface/v21_auth_tier_rpc.go`)**:
  - **`TRICUT-AUTH-004`**: Detects same-language loopback self-hop routes stripping `X-Forwarded-For`/`X-Real-IP` while proxying caller-supplied paths to own-origin/loopback (spoofing sibling loopback trust checks), optional-field authorization short-circuits (`params.target && await enforceRoleLimit(...)`), immediate-execution `runNow`/`rerun` methods omitting sibling lifecycle auth guards, and untyped peer-mail reply fast-paths skipping conversation existence checks.
- **Go OAuth2 Service-Account `token_uri` SSRF & `http.RoundTripper` Redirect Credential Re-Injection (`internal/analyzer/guardaudit/go_oauth_rt.go`)**:
  - **`TRICUT-ASYM-014`**: Pure-Go `go/ast` detector for `JWTConfigFromJSON`/`CredentialsFromJSON*` calls on dynamic caller JSON without `TokenURL` allowlisting or SSRF-pinned `oauth2.HTTPClient` transport binding, plus custom `RoundTrip(*http.Request)` implementations injecting `Authorization`/API-key headers on every hop without `URL.Host`/`Scheme` pinning or package `CheckRedirect`.
- **Loopback Auth-Injecting Proxy & Dev-Server Host/Origin Asymmetry (`internal/analyzer/bridgeguard/v21_loopback_proxy.go`)**:
  - **`TRICUT-BRIDGE-006`**: Flags dev servers enabling `allowedHosts: true`/`disableHostCheck: true` alongside embedded session API key variables, loopback auth-injecting proxies lacking `Host`/`Origin`/`Sec-Fetch-Site` or caller auth, and polarity-aware wildcard bind (`0.0.0.0`/`::`) short-circuits inside loopback Origin guards.
- **Electron Preload Isolation, `ipcMain` Sender-Trust & Global `defaultSession` CORS (`internal/analyzer/browsersec/electron_ipc.go`)**:
  - **`TRICUT-ELECTRON-004`**: Cross-file Electron analyzer detecting top-level `ipcRenderer` bindings omitting prior `process.contextIsolated` checks (exempting `contextBridge`-only preloads), high-risk `ipcMain.handle`/`on` channels (including named handlers) omitting repo sender-trust predicates, and unscoped `defaultSession.webRequest.onHeadersReceived` wildcard `Access-Control-Allow-Origin: *` injection.
- **Diagram `securityLevel: 'loose'`, No-CSP Command-URI Webview, Live-DOM `innerHTML` & `marked` HTML Export (`internal/analyzer/agentxss/v21_webview_dom_xss.go`)**:
  - **`TRICUT-XSS-004`**: Flags Mermaid/diagram `securityLevel: 'loose'` without sanitization, IDE Webviews enabling `enableCommandUris: true` without CSP, live-document `createElement(...).innerHTML` dynamic parsing (exempting static multi-line templates and `escapeHtml`/sanitizer-wrapped interpolations), and unsanitized `marked` standalone HTML exports.

### Pure-Syntax Denoiser, Field Precision Fixes & Scan Speedups
- **Comment-Masked Evaluation & Exact YAML Line Numbers (`internal/sourcemask/`, `internal/analyzer/ruleengine/engine.go`, `internal/adapter/`)**: Extended `MaskCommentsForPath` to `Dockerfile*`, `.toml`, YAML/Compose, and code assets; shared `FindUnsafeGHAEventInterpolation` skipping `concurrency:`/`group:` and safe `env:` pass-through; fixed YAML key line reporting on comment-masked lines; skipped `examples/`/`example/` container/K8s manifests.
- **7 High-Impact Field Precision & Performance Upgrades**:
  - Narrowed `TRICUT-FS-005` (suppressing ordinary CLI config/cache I/O, atomic `os.replace`/`os.Rename` + `0o600`/`0o700` permission tightening, and non-archive helpers), `TRICUT-ASYM-010` (exempting read-only git inspection and defensive arg wrappers; enforcing `core.bare=false` in Variant 10B), `TRICUT-BRIDGE-001` (anchoring Rust `#[default] Off/None` strictly to `*Auth*` enums and skipping `/admin/status`), and `TRICUT-ASYM-012` (excluding `testutil/`/`bench/` and startup OIDC/JWKS clients; expanding constant vendor host prefix tracking).
  - Hardened `TRICUT-ASYM-001` (`LOOPBACK_HOSTS` + `redirect: 'manual'` guard and CLI test-only dead-code filter preserving framework routes/entrypoints), `TRICUT-ASYM-003` (verified 1-hop URL normalizer body checks), `TRICUT-CVE-2026-25130` (suppressing static SSH/Git guide text arrays), `TRICUT-CICD-002`/`CIAGENT` (job-level `if: false` workflow skip and strict numeric author-ID allowlists), and downranked `.devcontainer/**` `TRICUT-DEVCON-001` to Low.
  - Added fast-path skips in `adapter.ReadTextFile` for `> 1 MiB` static `.json`/`.geojson`/`.topojson`/`.map` data blobs outside manifests and `> 512 KiB` single-line minified JS/TS bundles.

## [2.0.0] — Programmable Argument-Level Privilege Policy Compiler (`tricut policy`, `TRICUT-RT-025`)

- **Progent-Style Deterministic Privilege Policy Engine (`internal/privpolicy/`, `internal/policygen/progent.go`, `cmd/tricut/cmd_policy.go`)**:
  - Added `tricut.privilege/v2` argument-level policy schema, deterministic compiler (`tricut policy compile --repo . --emit-dir ...`), strict monotonic confinement checker (`tricut policy check --base ... --candidate ...` preventing priority inversion, quota amplification, and rename resets), dry-run simulator (`tricut policy sim`), and single-call evaluator (`tricut policy eval`).
  - Integrated runtime enforcement with `TRICUT-RT-025` into both `tricut proxy --policy-file` and native `tricut hook eval --policy-file` (including polarity-aware multi-value evaluation, URL/IP/path/recipient/shell/SQL bypass defenses, `POL-DENY-SSRF-PRIVATE`, hard-deny non-downgrading, additive parallel hook call quotas, and WASM `tricutCompilePolicy`).

## [1.8.0] — Broken SSRF/Proxy/SQL/FS/MCP Guards, FastAPI Dependency Bypass, Windows/Node/Go Bridge Hardening & 6 Precision Fixes

### New Source-Level Deep Analyzers (+6 Rule IDs & 2 Expanded Checks → 160 Total)
- **FastAPI Direct-Call Dependency Injection Bypass (`internal/analyzer/authsurface/v18_fastapi_bypass.go`)**:
  - **`TRICUT-AUTH-003`**: Detects FastAPI route handlers (including same-file aliases, single-line bodies, router-level `APIRouter(dependencies=[Depends(...)])`, and explicitly imported cross-file routers) that directly `await`/call a privileged `@router.*` handler as a plain Python function, bypassing FastAPI's `Depends(require_admin / require_permission)` layer while avoiding method-call (`service.fn()`) and nested-`def` false positives.
- **HTTP Proxy / Tunnel Traversal & Broken SSRF Guard Auditor (`internal/analyzer/guardaudit/v18_checks.go`)**:
  - **`TRICUT-PROXY-001`**: Detects reverse-proxy / peer-tunnel middleware combining URL `unquote()`/`decodeURIComponent()`/`url.PathUnescape()` with permissive path-prefix regex allowlists (`^/api/...(?:/.*)?$`) and HTTP client dispatch (`httpx`/`ASGITransport`/`fetch`) without dot-segment normalization or `..` rejection.
  - **`TRICUT-SSRF-004`**: Audits broken SSRF implementations across Python, JS/TS, and Go: (a) private-LAN allowlists erroneously permitting `is_link_local` (`169.254.0.0/16` cloud IMDS) with function-scoped negative-predicate awareness, (b) string-only literal `127.0.0.1` filters omitting `127.0.0.0/8`, `::ffff:` IPv4-mapped IPv6, or IPv6 bracket stripping, (c) functions validating URLs via SSRF guards then passing `follow_redirects=True` / `allow_redirects=True` / `redirect: "follow"`, and (d) pre-auth remote attachment/media fetches executing before caller authorization gates.
- **Go `os.OpenRoot` Asymmetry, Archive Symlink/Boundary Escape, Non-Admin/Pre-Confirm MCP RCE & Regex-Only SQL (`internal/analyzer/guardaudit/v18_fs_sql_mcp.go`)**:
  - **`TRICUT-FS-005`**: Pure-Go `go/ast` same-package `os.OpenRoot(...)` asymmetry detector (with temp-dir lifecycle & `EvalSymlinks`/`Lstat` exemptions), plus JS/TS/Python archive/rootfs deferred `chmod` without `lstat`/`O_NOFOLLOW` (exempting SHA-256-verified installers & `0o600`/`0o700` temp files) and `path.relative(root, dirname(entry))` boundary checks omitting explicit `entry === root` rejection.
  - **`TRICUT-MCP-014`**: Detects multi-user API routes spawning dynamic `StdioServerParameters`/`StdioClientTransport`/`stdio_client` subprocesses without admin role enforcement or command allowlists, plus MCP tool handlers (including inline `server.tool(...)`/`registerTool(...)` callbacks) executing dynamic config evaluation (`resolveConfig`/`importConfig`/`.js` loaders) or build commands (`execSync`/`spawnSync`/`subprocess.run`) before `if (confirm !== true)` confirmation gates.
  - **`TRICUT-SQL-001`**: Detects `readOnlyHint: true` MCP database tools and read-only SQL guards relying solely on regex keyword checks without `BEGIN TRANSACTION READ ONLY` / `PRAGMA query_only = ON` / SQL AST parsing or stacked `;` & PostgreSQL `DO $$` / `COPY` / `CALL` / `MERGE` defenses.
- **Expanded Local Bridge, Windows `cmd /c start`, Standalone PowerShell & Host Git Hardening**:
  - **`TRICUT-BRIDGE-001` (Sub-checks 1C-c & 1C-d)**: Flags Node.js local HTTP bridges failing open when tokens are unset (`if (!config?.token) return true`, excluding expiry/pagination helpers) and Go loopback `http.NewServeMux()` control listeners (including Go 1.22 method-prefixed routes & `[::1]`) lacking bearer/Origin validation.
  - **`TRICUT-BRIDGE-002` (Variant 2D)**: Flags standalone PowerShell single-quote escaping helpers (TS/JS/Python/Go/Rust) omitting Unicode smart quotes (`U+2018`–`U+201B`) and Windows `cmd /c start "" <dynamicURL>` launchers missing strict `http:`/`https:` scheme + `cmd.exe` metacharacter (`&|^<>%`) validation.
  - **`TRICUT-ASYM-010` (Variant 10B)**: Flags host-side Git hardening wrappers that disable `core.hooksPath` and `core.fsmonitor`/`core.sshCommand` before `git add -A`/`git archive` while omitting `core.worktree` / `--work-tree` / `GIT_WORK_TREE`.

### Six High-Impact Precision Fixes, Rule-Engine Clause Excludes & Dogfooding Hardening
- **Per-Clause YAML `exclude_patterns` (`internal/analyzer/ruleengine/engine.go`, `rules/cicd/cicd-002-gha-overprivileged.yaml`)**: Added clause-level `exclude_patterns` support so `pull_request_target` workflows protected by upstream collaborator-permission gate jobs (`needs:` scalar/inline/block-list + `getCollaboratorPermissionLevel` + `persist-credentials: false` + `:read-only`) are cleanly exempted while `permissions: write-all` is never excluded.
- **Precision False-Positive Reduction**:
  - `TRICUT-BRIDGE-001`: Recognizes Python FastAPI app-level auth middleware (`add_middleware`) and per-file `APIRouter(dependencies=[Depends(<auth>)])`, and skips `/testing/` + `fake-*`/`mock-*`/`stub-*` fixtures.
  - `TRICUT-TAINT-002` (`internal/analyzer/script/script.go`): Function/method-scoped local taint reset + clean reassignment kill-set + preserved module-scope taint + Go `:=` & TS/JS class-method boundaries.
  - `TRICUT-ASYM-012` (`internal/analyzer/guardaudit/go_egress.go`): Reduces Go vendor LLM SDK client noise unless handling user-supplied URLs/webhooks/probes.
  - `TRICUT-CVE-2026-25130`: Exempts defensive hardcoded `--upload-pack=git-upload-pack` / `--receive-pack=git-receive-pack` / `core.sshCommand=false` overrides while still catching quoted injections (`--upload-pack="git-upload-pack $(id)"`).
  - `TRICUT-MCP-008`: Exempts public read-only `/.well-known/` discovery cards (`agent-card.json`, `jwks.json`, `a2a`).
  - Unified comment masking across `guardaudit` onto `internal/sourcemask`, hardened `scripts/build_radar.mjs` `git` invocations with `-c core.hooksPath=/dev/null -c core.fsmonitor= -c core.sshCommand=false -c protocol.ext.allow=never` + `GIT_CONFIG_NOSYSTEM=1`, and verified full CLI + Browser Go WASM Playground discovery parity.

## [1.7.0] — Global Rust Test Masking, Sandbox & Fine-Tuning RCE, PTY/Subframe/DNR Guards & Precision Hardening

### New Source-Level Deep Analyzers (+6 Rule IDs & 2 Expanded Checks → 154 Total)
- **Container & Model-Serving Privilege Escalation (`internal/analyzer/sandboxguard/v17_checks.go`)**:
  - **`TRICUT-SANDBOX-004`**: Detects sandbox orchestrators (Python & Go) where caller-controlled API request fields (`platform`, `extensions`, `profile`) inject host-escape container privileges (`privileged: true`, `CAP_SYS_ADMIN`, `seccomp/apparmor=unconfined`, `MaskedPaths=[]`, or `/dev/kvm`) without a server-side operator opt-in gate.
  - **`TRICUT-SANDBOX-005`**: Detects Python serving and fine-tuning APIs forwarding caller-controlled `trust_remote_code=True` into `from_pretrained(...)` or `load_dataset(...)` without an explicit server-side opt-in environment guard (`ALLOW_TRUST_REMOTE_CODE`).
- **Local Bridge, PTY & Browser-Agent Isolation Guards (`internal/analyzer/bridgeguard/v17_checks.go`)**:
  - **`TRICUT-BRIDGE-004`**: Detects interactive PTY / `tmux send-keys` command injection in coding-agent runners invoking `tmux send-keys` with dynamic strings without both `-l` literal mode and ASCII control-byte filtering (`0x00`–`0x1F`, `0x7F`).
  - **`TRICUT-BRIDGE-005`**: Detects (a) MV3 `declarativeNetRequest` domain policies listing `"websocket"`/`"webtransport"` while anchoring `regexFilter` strictly to `^https?://`, (b) browser-agent navigation & HITL write gates exempting cross-origin subframes (`<iframe>` / OOPIF) or evaluating only top-level `tab.url`, and (c) custom browser network loaders serving `file://` under `allow_file_access` without verifying `request.initiator` scheme.
  - **Expanded `TRICUT-BRIDGE-001` (Sub-check 1C) & `TRICUT-BRIDGE-002` (Variant 2C)**: Flags static Windows global named pipes (`\\.\pipe\*`) missing DACL/SID `SECURITY_ATTRIBUTES`, unauthenticated loopback `/admin/*` control routes missing `Host`/`Origin`/token checks, and PowerShell security-policy tokenizers that reject Unicode smart quotes (`U+2018`–`U+201E`) only in `QuoteState::None` while ignoring them in `Single`/`Double` quote states.
- **Go CORS/WebSocket & Python LLM/CDP SSRF Asymmetry (`internal/analyzer/guardaudit/go_cors_ws.go`, `internal/analyzer/guardaudit/v17_checks.go`)**:
  - **`TRICUT-TRANS-006`**: Pure-Go `go/ast` detector for inverted CORS fallback logic (`if cfg.CORS { ... } else { e.Use(middleware.CORS()) }`) that enables wildcard CORS by default, plus intra-repo Go WebSocket `CheckOrigin: return true` CSWSH asymmetry.
  - **`TRICUT-ASYM-013`**: Detects Python same-file LLM dispatch paths omitting `follow_redirects=False` (including indentation-aware conditional-only provider guards) and intra-repo raw `connect_over_cdp(...)` calls bypassing guarded `/json/version` `webSocketDebuggerUrl` / IP-pinning relays.

### Global Rust Test Masking & Major False-Positive Reduction
- **Shared Lexical Masking Package (`internal/sourcemask/`)**: Added byte-offset- and line-preserving `MaskRustTestBlocks` (`#[cfg(test)]`, `#![cfg(test)]`, `#[test]`, `#[tokio::test]`, `#[rstest]`) and multi-language `MaskComments` (Rust raw strings, escaped char literals `'\''`, nested block comments, JS regex/template literals, Python standalone docstrings), wired globally into `scanner`, `memscan`, `ruleengine`, `secret`, `bridgeguard`, `browsersec`, and `agentxss` — eliminating 90%+ false positives in Rust crates (verified with 1.14M+ fuzz executions).
- **Precision & CLI/WASM Parity Hardening**:
  - Hardened `TRICUT-AUTH-002` (strict Go HTTP handler signatures, `*RL`/`*Limiter`/`AuthDB`/`NoAuth`/`OptionalAuth` exclusions, Echo named-handler trailing middleware, Chi `r.Route` scoping) and `TRICUT-ASYM-012` (verified private-IP dialer semantics, CLI/tool path exclusions, AST multi-return static URL tracking).
  - Hardened `TRICUT-CIAGENT-001/002` (YAML AST top-level `on:` parsing + CLI/WASM `.github/workflows/<subdir>/` filtering), `TRICUT-BROWSER-001/002` (ephemeral temp-dir & `psutil` cleanup exemptions, help/CI `--no-sandbox` exemptions, plus `--remote-allow-origins=*` / `--enable-unsafe-extension-debugging`), `TRICUT-GUARD-001` (multiline comment/quote-aware `extractBalancedCall`), `TRICUT-XSS-001` (repo-scoped balanced-body 1-hop `DOMPurify` wrappers), `TRICUT-SEC-002` (CSS slug exclusions), `TRICUT-ASYM-001/010/011`, and YAML rules (`agent-004` `ignore_comments: true`, `mcp-008` `/.well-known/mcp`, `skill-001` covert-context narrowing).
  - Updated `tricut explain` catalog (including MCP `tricut_explain_rule` tool), attack-graph capabilities, and WXT browser-extension manifest discovery across both CLI and Browser Go WASM Playground.

## [1.6.0] — Rust Local Bridge Daemons, Browser CDP/BiDi Protocol Guards & Go AST Cross-Route Auth / Egress Asymmetry

### New Source-Level Deep Analyzers (+5 Detectors → 148 Total)
- **Local Agent/Browser Bridge & Cross-Language Protocol Guard (`internal/analyzer/bridgeguard/`)**:
  - **`TRICUT-BRIDGE-001`**: Detects local Rust/TypeScript/Go/Python WebSocket bridge daemons defaulting to permissive/warn-only auth modes (`LocalAuthMode::Warn`, `AuthMode::None`, `allow_unauthenticated: true`) or spawning host binaries from unauthenticated WebSocket listeners without token/Origin validation. Includes a Rust-aware comment, raw-string (`r#"..."#`), UTF-8 char-literal/lifetime (`'a`), and `#[cfg(test)]` masker for zero-FPR Rust crate scanning.
  - **`TRICUT-BRIDGE-002`**: Detects Windows PowerShell Unicode smart-quote escaping differentials (`U+2018`–`U+201B`) where host daemons escape only ASCII single quotes (`'` → `''`) or interpolate dynamic variables directly into PowerShell `-Command` arguments without `-EncodedCommand`, custom `$env:` parameter passing, or Unicode quote filtering.
  - **`TRICUT-BRIDGE-003`**: Detects browser automation & extension bridges whose explicit protocol denylists (`CDP_BLOCKED_PROTOCOLS`, `BLOCKED_SCHEMES`, inline `javascript:`/`chrome:` checks) omit `file:` without an `http:`/`https:` allowlist, as well as unfiltered WebDriver BiDi / CDP raw command passthrough handlers lacking a method allowlist.
- **Go AST Cross-Route Auth & Egress Consistency (`internal/analyzer/authsurface/go_auth.go`, `internal/analyzer/guardaudit/go_egress.go`)**:
  - **`TRICUT-AUTH-002`**: Pure-Go `go/ast` analyzer covering Gin, Hertz, Echo, Fiber, Chi, and `net/http` routers with lexically scoped group/closure tracking (`r.Group`, `r.Route`, `.Use`, `&http.Server{Handler: ...}`) to flag sibling mutating/API routes omitting auth middleware or same-package handlers omitting inline tenant/project authorization helpers.
  - **`TRICUT-ASYM-012`**: Pure-Go `go/ast` egress guard asymmetry analyzer detecting `http.DefaultClient`, `http.Get`/`http.Post`, and unguarded inline `&http.Client{}` calls with dynamic URLs that bypass a repository's own `net.Dialer.Control` / `DialContext` / `CheckRedirect` SSRF guard.

### Self-Hardening, Attack-Graph Integration & Zero-FPR Polish
- **Dogfooding Self-Hardening (`internal/analyzer/llmjudge/judge.go`)**: Upgraded `llmjudge.Analyze` to route through `ValidateEndpointURL` + `newSSRFProtectedClient`, added dual-stack IP fallback across validated resolved IPs, failed closed on HTTP redirects (`http.ErrUseLastResponse`), enforced TLS 1.2+, and hardened trailing-dot/IPv6-zone metadata endpoint checks.
- **Attack-Graph & Discovery Alignment (`internal/adapter/container.go`, `internal/graph/builder.go`, `cmd/tricut/cmd_scan.go`)**: Added Rust local-bridge and Go Chi/Fiber/Gin/Hertz/Echo/egress discovery gates, prevented phantom Lethal Trifecta capabilities on non-agent security-surface files, mapped all 5 new rules into `findingDerivedCapabilities` and `tricut explain`, and synchronized CLI + Browser Go WASM Playground parity.

## [1.5.0] — Cross-Route Auth Surface, JVM/Deno Sandbox Escape, OAuth 2.1 DCR XSS, MCP 2025-06-18 & Enterprise Zero-FPR Hardening

### New Source-Level Deep Analyzers (+10 Detectors → 143 Total)
- **Cross-Route Auth Consistency & Fail-Open Filter Analyzer (`internal/analyzer/authsurface/`)**:
  - **`TRICUT-AUTH-001`**: Detects (a) FastAPI routes omitting `Depends(get_current_user*)` and falling back to unverified raw identity headers (`X-User-ID`), (b) Spring MVC `WebMvcConfigurer.addInterceptors` partial-prefix auth gaps leaving sibling `@RestController` routes exposed without a global `SecurityFilterChain`, and (c) Go Proxy-Wasm HTTP filter callbacks returning unnamed `types.Action` with `defer recover()` or unchecked `url.Parse` dereferences that fail open to `ActionContinue (0)`.
- **Multi-Runtime Sandbox Escape Expansion (`internal/analyzer/sandboxguard/`)**:
  - **`TRICUT-SANDBOX-002`**: Detects unsandboxed JVM script engines in AI workflow nodes (GraalVM Polyglot `allowAllAccess(true)` / `HostAccess.ALL` / `allowCreateProcess(true)`, and Nashorn / JSR-223 `getEngineByName` without `ClassFilter` and `--no-java`).
  - **`TRICUT-SANDBOX-003`**: Detects unrestricted Deno child processes (`Deno.Command("deno" | Deno.execPath(), { args: ["run", "--allow-all" | "-A", tempFile] })`) inside FaaS/HTTP code-evaluation runners.
- **Self-Derived Guard Consistency Expansion (`internal/analyzer/guardaudit/`)**:
  - **`TRICUT-ASYM-007`**: Detects cross-domain symmetric ciphertext confusion where shared non-AAD `encrypt`/`decrypt` helpers bridge an unauthenticated sealing route and an unauthenticated decrypt-as-auth route.
  - **`TRICUT-ASYM-008`**: Detects agent shell permission-parser bypasses (POSIX parser classifying Windows `cmd /c` without rejecting single quotes, or read-only allowlists permitting `printf` without blocking `-v`).
  - **`TRICUT-ASYM-009`**: Detects asymmetric path-traversal validation between download/read and upload/save methods within the same file storage manager (Java, Go, Python, TS).
  - **`TRICUT-ASYM-010`**: Detects unhardened host-side `git` subprocess calls omitting `-c core.hooksPath=/dev/null` / `GIT_CONFIG_NOSYSTEM=1` when sibling code enforces untrusted-workspace Git hardening.
  - **`TRICUT-ASYM-011`**: Detects unbounded subprocess CLI argument slice unpacking (`append(argv, userSlice...)` / `args.extend(...)`) after option flags without `-`-prefix rejection, enum allowlisting, or `--` separation.
  - **Enhanced `TRICUT-ASYM-006`**: Also detects incomplete MCP stdio `env` denylists (missing `PYTHONUSERBASE`, `NPM_CONFIG_*`, `UV_PYTHON`, `OPENSSL_CONF`) paired with unconstrained interpreter `args`/`cwd`.
- **OAuth 2.1 DCR & WebExtension HITL Integrity (`internal/analyzer/mcptransport/`, `internal/analyzer/agentxss/`)**:
  - **`TRICUT-TRANS-005`**: Detects OAuth 2.1 Dynamic Client Registration `redirect_uris` accepting arbitrary `pydantic.AnyUrl` schemes without `http`/`https` allowlists, and SPA consent flows passing unvalidated `redirect_url` into `window.location.replace`/`assign`.
  - **`TRICUT-XSS-003`**: Detects browser extension HITL approval overlays mounted in open Shadow DOM (`attachShadow({ mode: "open" })` / `createShadowRootUi`) without `mode: "closed"` or `event.isTrusted` verification.
  - **Enhanced `TRICUT-XSS-001`**: Distinguishes dynamic VS Code `MarkdownString.isTrusted = true` (including `.appendMarkdown(\`${var}\`)` and concatenation) from safe static literals and `{ enabledCommands: [...] }` allowlists.

### Protocol, CLI & Zero-FPR Hardening
- **MCP `2025-06-18` Server Upgrade (`internal/mcpserver/`)**: Added version negotiation (`2024-11-05`/`2025-03-26`/`2025-06-18`), `initialize.instructions`, declarative `outputSchema` + `structuredContent`, strict `resolveRepo` directory validation, non-null empty arrays, and full Glama TDQS Grade A (`4.6/5.0`) tool guidelines.
- **CLI Positional Target Scoping & Self-Hardening**: Fixed positional repo path handling on `tricut scan`, `tricut up`, and `tricut diff` (preventing accidental CWD mixing when flags precede target paths); added all 10 new rule IDs to `tricut explain`; hardened Tricut's own read-only `git` invocations (`gitdiff.go`, `githistory.go`, `history.go`) with `-c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.sshCommand=false -c protocol.ext.allow=never` and `GIT_CONFIG_NOSYSTEM=1`.
- **13 Real-World False-Positive Fixes + CLI/WASM Parity**: Tightened `TRICUT-CICD-001/002` (safe `env:` blocks including `- env:` steps, narrow `pull_request_target` linters), `TRICUT-AGENT-001` (`class ShellTool` SDK definitions), `TRICUT-CVE-2026-25130` (defensive `core.sshCommand=false`), `TRICUT-ASYM-001/005` (`.requests.get()` dict lookups, IP-detect `169.254.169.254` helpers, `create_*_block` constructors, strict per-language guard isolation), `TRICUT-UNI-002/003` (compiled `_next/static`/`monaco`/`vscode-web` bundles), `TRICUT-SEC-001/002` (placeholder prefixes & disabled-by-default localhost config schemas), `TRICUT-BROWSER-002` (localhost doc QA scripts), and defensive `*-detection/SKILL.md` templates — synced across both CLI and Browser Go WASM Playground.

## [1.4.0] — MCP Parameter-Override, Stdio Launcher, Python AST Sandbox Detectors & Real-World Zero-FPR Hardening

### New Source-Level Deep Analyzers (+5 Detectors → 133 Total)
- **Guard Consistency & MCP Surface Expansion (`internal/analyzer/guardaudit/`)**:
  - **`TRICUT-ASYM-004`**: Detects caller-controllable `follow_redirects` overrides bypassing active private-IP SSRF blocking in MCP tools, and unfiltered user option dicts merged into headless browser context constructors (`context_opts.update(...)`) without an explicit key allowlist.
  - **`TRICUT-ASYM-005`**: Detects client-supplied network MCP server configs validated only by URL scheme (omitting the repository's SSRF validator), and Python headless-browser scrapers (`page.goto` / `driver.get`) bypassing sibling `requests.Session` response-hook SSRF guards.
  - **`TRICUT-ASYM-006`**: Detects incomplete MCP stdio launcher allowlists that validate `command` via basename extraction (`Path(cmd).name` / `os.path.basename`) without rejecting path separators, or forward unfiltered caller `env` dicts (allowing `NODE_OPTIONS`, `PYTHONSTARTUP`, `PYTHONPATH`, `LD_PRELOAD` injection).
  - **Enhanced `TRICUT-ASYM-003`**: Corroborates unvalidated Electron `setWindowOpenHandler` sinks with cross-file sandboxed preview `<iframe sandbox="... allow-popups">` surfaces.
- **Custom Python AST Sandbox Escape Analyzer (`internal/analyzer/sandboxguard/`)**:
  - **`TRICUT-SANDBOX-001`**: Detects custom Python AST-walking interpreters (`ast.parse` + `ast.Attribute` -> `getattr`) carrying a sandbox/allowlist contract that fail to block `_`-prefixed dunder attributes or expose dangerous introspection primitives (`getattr`, `setattr`, `delattr`, `type`, `vars`, `globals`, `locals`) in safe builtins.
- **MCP Server TDQS & Schema Polish (`internal/mcpserver/`)**:
  - Added MCP 2025-03-26 `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), strict `additionalProperties: false` JSON Schemas, explicit parameter `default` values, relative `lock_path` resolution, and concise behavior/usage guidance across all 4 built-in MCP tools.

### Real-World Zero-FPR Precision Fixes
- **Same-Language Guard Scoping (`TRICUT-ASYM-001`)**: Strictly isolates Python vs. JS/TS SSRF guards so backend Python guards never cross-flag frontend TypeScript/JS code; splits JS vs. Python HTTP sink matchers (eliminating JS `Map.get()` collisions); skips method definitions (`async fetch(request)`), relative browser `fetch("/...")`, constant-origin templates, pinned transport agents, and guard factory wrappers.
- **Helper-Guarded External URL Handlers (`TRICUT-ASYM-003`)**: Exempts `setWindowOpenHandler` callbacks delegating `url` through validating helpers (`parseSafeUrl`, `isAllowedUrl`, `parseAllowedExternalUrl`, etc.).
- **Wildcard CORS, OAuth & CI-Agent Precision (`TRICUT-MCP-008`, `TRICUT-TRANS-001`, `TRICUT-OAUTH-001`, `TRICUT-CIAGENT-*`, `TRICUT-CICD-002`)**:
  - Excluded JSDoc comment lines, RFC 9728 `/.well-known/oauth-*` discovery handlers, and `connect-src 'none'` sandboxes from `TRICUT-MCP-008`.
  - Exempted `enable_dns_rebinding_protection=False` when enforced behind cookie-free Bearer/API-key auth, custom Host/Origin guard middleware, or explicit `0.0.0.0`/`::` branches alongside enabled localhost protection.
  - Exempted vendor IM/SaaS REST specs mandating `?access_token=` from `TRICUT-OAUTH-001`, vendored/minified static bundles (`cdn/`, `swagger-ui/`, `*.min.js`, `e2e/`, `evals/`, `examples/`, `website/`) from `agentcode`, and `merged == true` / tool-less `max_tokens <= 64` classifiers from CI-Agent alerts.

## [1.3.0] — Self-Derived Guard Consistency, MCP HTTP Bridge, HITL UI & CI-Agent Source Audit Release

### New Source-Level Deep Analyzers (+7 Detectors → 128 Total)
- **Self-Derived Intra-Repository Guard Consistency Analyzer (`internal/analyzer/guardaudit/`)**:
  - Uses each repository's own security guards as a threat-model oracle (strictly isolated per `repo_root` across multi-repo scans) to catch high-confidence sibling bypasses with 0% false positives:
    - **`TRICUT-ASYM-001`**: Detects fail-open SSRF/cloud-metadata predicates (`catch`/`except` returning permissive values on parse errors) and sibling functions invoking unguarded dynamic HTTP fetches (`fetch`, `requests.*`, `httpx.*`, `axios.*`, `urllib`, `undici`) instead of the repository's established SSRF guard — supporting destructured TypeScript parameters, generic object return types (`Promise<{...}>`), class methods, and excluding custom object `.fetch()` methods and static URLs.
    - **`TRICUT-ASYM-002`**: Detects MCP Origin/DNS-rebinding transport security guards bypassed by global wildcard CORS (`allow_origins=["*"]`) combined with unprotected sibling REST/tool routers (exempting read-only health/metrics/docs probe routers).
    - **`TRICUT-ASYM-003`**: Detects Electron `webContents.setWindowOpenHandler` callbacks invoking `shell.openExternal()` without `http:`/`https:`/`mailto:` protocol allowlist validation (correlating cross-file `openSafeExternal` sibling guards when present, while exempting static `https://` literals).
- **MCP HTTP/SSE Bridge & Multi-Line CORS Detection (`internal/analyzer/mcptransport/`)**:
  - Expanded MCP bridge context to cover `ClientSession` / `StdioServerParameters` / `stdio_client` / `MCPServer` HTTP proxies.
  - Upgraded **`TRICUT-TRANS-001`** to parse multi-line Python `CORSMiddleware` / JS `cors()` calls with balanced bracket/paren scanning, catching `allow_origins=var or ["*"]` fallbacks and arbitrarily nested Python `Annotated[Optional[List[str]], ...] = ["*"]` defaults paired with `allow_credentials=True`.
  - Added **`TRICUT-TRANS-004`** for unauthenticated MCP HTTP gateways exposing tool-call routes under wildcard CORS without Origin/Host validation.
- **HITL Approval Modal Markdown Fence Breakout (`internal/analyzer/agentxss/`)**:
  - Added **`TRICUT-XSS-002`** detecting unescaped `JSON.stringify(...)` interpolated or concatenated inside triple-backtick Markdown code fences rendered via `dangerouslySetInnerHTML` / `v-html` / HTML Markdown renderers (even when `DOMPurify.sanitize` is present, since DOMPurify does not block fence breakout into rendered headings/links).
- **CI-Agent Taint Chain Analyzer (`internal/analyzer/ciagent/`)**:
  - Added **`TRICUT-CIAGENT-001`** (`pull_request_target` + AI coding agent + secrets/write permissions or untrusted PR head checkout including `refs/pull/.../merge` and inline `on: [pull_request_target]` syntax, without maintainer/same-repo authorization gates).
  - Added **`TRICUT-CIAGENT-002`** (unauthenticated `issue_comment`/`issues`/`discussion_comment` events feeding PR/thread data via `gh pr diff`/`gh issue view` or direct agent actions into secret-bearing AI agents without `author_association` checks, rejecting reverse-logic `!= 'OWNER'` gates).

### Discovery, Attack Graph, WASM & Precision Fixes
- **Expanded Source Discovery & Graph Parity (`internal/adapter/container.go`, `internal/scanner/memscan.go`, `internal/graph/builder.go`, `cmd/tricut/cmd_scan.go`)**:
  - Added `.tsx`, `.jsx`, and `.mjs` source discovery, `repo_root` metadata tagging, and intra-repo SSRF sibling file promotion in `AgentCodeAdapter`; wired all new analyzers into both filesystem `scanner.Run`, WASM `scanner.RunInMemory`, the 5-tier Capability Attack Graph (`findingDerivedCapabilities`), and offline `tricut explain`.
- **Precision & Bug Fixes**:
  - Fixed `agentxss` block-comment masking to preserve exact byte offsets and line numbers.
  - Fixed `browsersec` false positives on ephemeral throwaway `--user-data-dir` profiles created via `fs.mkdtempSync(os.tmpdir())`, `tempfile.mkdtemp`, or `os.MkdirTemp`.
  - Fixed `cicd` capability inference so hardened maintainer authorization checks (`github.event.comment.author_association`) are no longer misclassified as untrusted-input Lethal Trifecta paths.

## [1.2.2] — Native Hooks Hardening, Hub Auth, npm Wrapper & Full-Stack Audit Release

### Critical & High Security Fixes
- **Native IDE Hooks, Wrap & Git-Hook Atomic Path Safety (`internal/guard/`)**:
  - Enforced repository path confinement (`ensurePathWithinDir`) and `O_CREATE|O_EXCL` no-follow atomic writes across `hook install`, `wrap`, and `git-hook` to prevent malicious repository symlinks from overwriting host files while preserving legitimate user-level dotfiles symlinks.
  - Added cross-platform OS file locking (`flock_unix.go` / `flock_windows.go`), monotonic union-merge for concurrent hook sessions, zero-plaintext prompt state persistence (`IntentScope` / allowlists only), and O(1) locked tail-seek SHA-256 audit chaining.
  - Wired singleton offline `SemanticGuard` and invisible-Unicode-stripped dual inspection into `PostToolUse` hooks; fixed Cursor `beforeReadFile` / `beforeSubmitPrompt` wire semantics and mixed Claude Code matcher uninstallation.
- **Fleet Hub Authentication & SSRF Protection (`internal/hub/`)**:
  - Enforced constant-time `X-Tricut-Hub-Key` verification across all `/api/hub/*` read/export/SSE routes and `/metrics` whenever `--api-key` is configured, and enforced `proxy.ValidateWebhookURL` SSRF checks on `--regression-webhook`.
- **npm / npx Wrapper Hardening (`packaging/npm/bin/tricut.js`)**:
  - Removed automatic `../../..` repo-local binary resolution (replaced with explicit `TRICUT_LOCAL_BIN`), switched extraction to unique temp directories with atomic rename to prevent concurrent `npx` races, and isolated extractor output from `stdout` to keep `npx tricut mcp-server` JSON-RPC clean.
- **Runtime Proxy & Cross-Process IFC (`internal/proxy/`, `internal/semanticguard/`)**:
  - Hardened command/path detection (`rm -rf /`, double-quoted `python3 -c`, piped `.env`, Windows credential paths) and fixed cross-process SHA-256 secret matching for slash-containing credentials, URL-path Base64, and percent-encoded payloads containing bare `%`.

### Static Engine, Adapters, WASM & Control Plane Fixes
- **Rules, Adapters & Self-Scan Gate (`rules/`, `internal/adapter/`, `internal/analyzer/ruleengine/`, `internal/config/`)**:
  - Added repository-level discovery for `.codex/config.toml`, `.gemini/settings.json`, and standalone `.zed/settings.json`; implemented true segment-wise `**` globstar matching and strict YAML `KnownFields(true)` validation; fixed `file_globs` across 7 rules and broadened `AGENT-018` / `AGENT-019` / `MCP-012` matching; fixed `**/.../**` ignore rules and locked `.tricut.yaml` self-scan gate at `100/100 Grade A`.
- **WASM `memscan`, Unified Server & Frontend Suite (`internal/scanner/memscan.go`, `internal/server/`, `internal/report/`, `docs/`)**:
  - Added Zed/Continue/Codex/Gemini support and finding deduplication to WASM `RunInMemory`; verified disk and memory audit chains independently in `tricut up`; synced derived `compliance`/`mermaid`/`badge` artifacts across live mutations; unified `A–F` grade thresholds (`90/80/65/45`) across Go, Playground, and Radar; fixed `tricut up --demo` relative links, Toolkit async race, Cmd+K full search, Hub SSE/CSV auth, Playground WASM boot/clipboard/Trifecta banner, Radar star preservation & safe JSON escaping, GitHub Actions permissions/guards, VS Code error diagnostics, and `install.sh` checksum fallbacks.

## [1.2.1] — Full-Stack Security Hardening, Streaming SSE, Web UI & Cross-Platform Bug-Fix Release

### Security & Runtime Fixes
- **Fail-Closed JSON-RPC & Streaming HTTP/SSE Proxy (`internal/proxy/`, `internal/llmproxy/`, `internal/netutil/`)**:
  - Stripped UTF-8 BOMs and enforced fail-closed blocking on malformed JSON-RPC single frames and batch arrays (`[...]`) in `ModeStrict` across MCP stdio, HTTP/SSE, LLM, and A2A proxies.
  - Replaced whole-body `io.ReadAll` SSE buffering and 30s total timeouts with true incremental streaming (`NewStreamingHTTPClient` + `streamSSEPayload` with `http.Flusher`), bounded request/response sizes (413 / 502), and scrubbed upstream HTTP response headers via `SecretBroker`.
  - Locked down in-band `tricut/setIntent` and `X-Tricut-Intent` (disabled by default via `AllowInBandIntentUpdate`, never forwards upstream, and blocks clearing pinned intent).
  - Hardened `SecretBroker` URL host verification via `net/url.Parse` (`u.Hostname()`) to defeat `https://allowed@evil.invalid` userinfo spoofing and IPv6 host tricks.
  - Hardened `--policy-file` workspace confinement against single/double URL-encoded traversal (`%2e%2e`, `%252e%252e`) and `~user/...` tilde paths; removed the 128-char hex cap in `TRICUT-RT-014` so >64-byte hex-encoded PEM keys are caught.
- **Control Plane, Hub, SSRF & Audit Ledger Integrity (`internal/server/`, `internal/hub/`, `internal/analyzer/llmjudge/`, `internal/analyzer/mcpschema/`)**:
  - Serialized embedded LLM/A2A gateway restarts (`gwLifecycleMu`) to eliminate port/listener leaks, guarded browser writes to `/api/hub/*` with DNS-rebinding + `application/json` + CSRF checks, fixed `Origin` loopback validation (`[::1]`, `http://localhost`), and prevented `TRICUT_LLM_API_KEY` exfiltration on user-overridden LLM endpoints.
  - Added DNS-resolving `DialContext` + `CheckRedirect` SSRF blocking for cloud metadata (`169.254.0.0/16`, `100.64.0.0/10`, `fd00:ec2::254`, link-local) in live MCP probe and LLM judge clients.
  - Fixed SHA-256 audit hash-chain TOCTOU forks and verified full un-truncated ledger history in `getChainStatus`.
  - Fixed `redteam.Inspect` UTF-8 truncation, 1 MiB buffer sizing, server-to-client verdict derivation, and `ModeAudit` event preservation.

### Static Engine, Adapters, Autofixers & Precision Fixes
- **Adapters & Determinism (`internal/adapter/`, `internal/discovery/`, `internal/remediate/`, `internal/analyzer/`)**:
  - Deduplicated macOS/Windows case-insensitive Zed paths via `os.SameFile`, preserved syntax warnings on malformed JSONC/unclosed `/*`, eliminated multi-repo ID collisions, fixed `https://localhost.evil.com` spoofing in `InferMCPCapabilities`, and sorted discovery output before deduplication.
  - Hardened `remediate` snapshots with random hex suffixes, JSONC/BOM-safe `mutateJSON`, CRLF/comment-safe `dotenv-redact-secrets`, AST-based `browser-enforce-isolated`, and `cc-switch`/`hermes` support in `nextgen-agent-restrict-auto`.
  - Fixed Windows `\` path matching in WASM/Linux virtual scans, BOM stripping in JSONPath evaluator, and false positives across `AGENT-016`, `MCP-003`, `CVE-2026-21852`, `CICD-002`, `MCP-008`, OAuth TS unions, Dockerfile/comment auth checks, and placeholder PEM blocks.

### Web Command Center, WASM Playground, Security Radar & Packaging Fixes
- **Command Center UI (`internal/report/assets/src/*`)**: Fixed Demo Tour Step 2 (`undefined/undefined`), Heatmap clicks (`selectToolkitTab`), `exportExecutiveBrief()` (`COMPLIANCE_DATA`), Esc/shortcuts (`1`–`8`), Lockfile Drift schema mapping, Sandbox copy fallback, `.sev-info` & 6-theme CSS tokens, and mobile sidebar labels.
- **WASM Playground & 50-Repo Security Radar (`docs/playground/`, `scripts/build_radar.mjs`, `scripts/radar-template.html`)**: Eliminated DOM XSS in copy/onclick handlers, fixed `build_radar.mjs` CLI flags (`--format json`) and zero-repo abort guard, fixed Radar CLI/SARIF repro commands and KPI #4 (`has_trifecta`) filter, preserved cross-site theme & `?lang=` state, and added WASM cache-busting & localized retry UX.
- **Packaging, VS Code & GitHub Action (`packaging/npm/`, `scripts/install.sh`, `editors/vscode/`, `action.yml`)**: Fixed Windows PowerShell `Expand-Archive` argument quoting in `npx tricut`, switched VS Code terminals to `shellPath` + `shellArgs` (fixes Windows PowerShell launch), matched CodeLens by full normalized path, stripped leading `v` in `TRICUT_VERSION`, hardened `install.sh` checksum & shell RC detection, and fixed `action.yml` `verify-lock` condition.

## [1.2.0] — Interactive Go-WASM Red-Team Sandbox, Zed & Continue.dev Adapters, and Flagship UX Polish

### Added
- **Real Go-WASM Red-Team Firewall Sandbox & Live 80-Scenario Browser Execution (`internal/redteam/inspect.go`, `cmd/tricut-wasm/main.go`, `POST /api/redteam/inspect`)**:
  - Added an interactive **"Try to Bypass It Yourself"** Firewall Sandbox inside the Red-Team Arena powered by the compiled Go `PolicyEngine` / `LLMProxy` runtime (via real `tricut.wasm` in browser DemoMode and `POST /api/redteam/inspect` in local `tricut up`), featuring 7 attack + benign `ALLOW` presets, editable JSON-RPC/LLM/A2A payloads, `Strict`/`Audit` switching, verbatim wire output diffs, real µs/ms latency, and verified 64-char SHA-256 audit ledger hashes.
  - Wired **Run 80 Live Attacks** online to execute `redteam.Run()` live inside Go WASM with a streaming 80-line trace console, SHA-256 chain head digest, clickable raw-packet inspector drawers, and 1-click **"Load & Mutate in Live Sandbox"**.
- **Native Zed Editor & Continue.dev Ecosystem Adapters (`internal/adapter/zed_continue.go`, closes `#4` & `#5`)**:
  - Added zero-execution `ZedAdapter` discovering JSONC `context_servers` / `agent_servers` across `~/.config/zed/settings.json`, platform AppData, and `.zed/settings.json` (supporting nested `command: {path, args, env}`, flat commands, remote SSE/HTTP URLs, and skipping `enabled: false` entries).
  - Added zero-execution `ContinueAdapter` discovering `~/.continue/config.{yaml,yml,json}`, `~/.continue/mcpServers/*`, repo `.continue/mcpServers/*.yaml`, legacy `experimental.modelContextProtocolServers`, and `.continue/rules/*` / `.continuerules`, expanding Tricut coverage to **19+ AI ecosystems**.
- **3-Site Flagship UX Upgrades (`docs/demo/`, `docs/playground/`, `docs/radar/`)**:
  - **Live Demo**: Added a 30-second 5-step Guided Interactive Tour strip, 60fps cursor-centered `⌘/Ctrl+Wheel` zoom, 1:1 viewBox-scaled drag pan, double-click fit/reset, and unified `Fleet Hub` (`/hub -> /#hub`) consolidation.
  - **WASM Playground**: Added clickable 5-tier graph nodes & Min-Cut actions jumping directly to file/line with aurora pulse feedback, `?preset=` / `#code=` shareable URLs, `Reset` button, IDE `Tab`/`Shift+Tab` indenting, and `1`–`5`/`F`/`/` shortcuts.
  - **Live 50-Repo Security Radar**: Added a floating **Head-to-Head 2-Repo Comparator** dock & modal (side-by-side winner highlights, shared/unique rule breakdown, Swap & Share), URL-synced deep links (`?repo=`, filters, `?cmp=`), removable active filter pills, `j`/`k`/`c` keyboard triage, and Bento auto-scroll.
- **Packaged VS Code / Cursor / Windsurf Extension (`editors/vscode/`, `v1.2.0`)**:
  - Updated activation events & save watchers for Zed and Continue.dev configs, added Apache-2.0 `LICENSE`, and published `tricut-vscode-1.2.0.vsix` as a Release asset.

### Fixed
- **Go 1.24 WASM Deadlock & Cache Hygiene (`internal/redteam/redteam.go`, `internal/analyzer/ruleengine/update.go`, `internal/semanticguard/guard.go`)**:
  - Converted `RT-64`, `RT-76`, and `RT-79` to 100% pure in-memory verification (zero TCP sockets / zero browser `fetch()` deadlocks), added `defer recover()` guards to all WASM JS exports, and added build-version cache-busting + auto-recovery for stale browser WASM caches.
- **Strict English-First Default & GitHub Pages Routing**:
  - Cleared legacy persisted `localStorage` language keys so fresh visits across all 3 web apps strictly default to English (with `sessionStorage` tab sync and `?lang=` support), and fixed root `/tricut/` vs `/tricut/demo/` relative Suite Switcher links.

## [1.1.1] — Ecosystem Distribution, Live MCP Radar & Flagship 3-Site UI

### Added
- **GitHub Actions Marketplace & Official MCP Registry Readiness (`action.yml`, `server.json`, `smithery.yaml`, `packaging/npm/package.json`)**:
  - Exposed composite GitHub Action `action.yml` at repository root (`S3096/tricut`) with SARIF, interactive HTML report, PR review comment, and Ed25519 lockfile drift verification.
  - Added Official MCP Registry manifest (`server.json` for `io.github.S3096/tricut`), `mcpName` in the npm package (`tricut@1.1.1`), `smithery.yaml`, canonical full Apache-2.0 `LICENSE`, and Docker default `CMD ["mcp-server"]` for zero-config MCP container inspection (`Glama` / `Smithery`).
- **Weekly Live MCP Security Radar (`docs/radar/`, `scripts/build_radar.mjs`, `.github/workflows/radar.yml`)**:
  - Publishes an interactive, weekly-refreshed public security radar across 50 flagship AI Agent & MCP repositories (3.6M+ stars, 10,690 assets) with instant filtering, `⌘K` quick jump, inspection drawer, and copyable read-only `npx tricut` local repro commands.
- **Redesigned Flagship 3-Site Interactive Web Suite (`docs/demo/`, `docs/playground/`, `docs/radar/`)**:
  - Unified Suite Switcher, synced cross-site theme & bilingual (`EN / 中文`) preferences, `⌘K` Command Palettes, interactive 5-tier SVG attack graph inside the client-side Go WASM Playground, and smooth aurora transitions.

### Fixed
- **UI Layout & Fullscreen Graph Reliability (`internal/report/assets/src/02_tokens_themes.css`, `03_layout_components.css`)**:
  - Fixed horizontal overflow from `.tab-panel.active::after` transition sweep (`overflow-x: clip` + `overflow: hidden` on route veils) and fixed a CSS `transform` containing-block bug where `animation-fill-mode: both` prevented Fullscreen Attack Graph mode (`F`) from expanding to full viewport.
- **MCP Tool Schema Completeness (`internal/mcpserver/server.go`)**:
  - Added missing parameter description for `tricut_explain_mincut`'s `lang` argument.

## [1.1.0] — Product Depth Release (Policy Learning, Windows Job Objects & Pure-Go Python/TS AST)

### Added
- **Zero-Friction Daily Policy Learning & Live `--policy-file` Enforcement (`internal/proxy/policy_file.go`, `internal/policygen/`, `TRICUT-RT-024`)**:
  - `tricut proxy`, `tricut run`, and `tricut wrap` now natively load and enforce synthesized YAML/JSON least-privilege policies via `--policy-file` (plus `--allow-tools` and `--allow-workspaces`), blocking unlisted tools and workspace-escaping/traversal paths (`TRICUT-RT-024`) while honoring `strict` / `approve` / `audit` modes.
  - `tricut policy-gen --from-audit <proxy-audit.jsonl>` learns clean allowlisted tools alongside non-secret observed external domains and email recipients using **poison-resistant filtering** (any tool that triggered a `block`, `sanitize`, `redact`, `audit`, or rule-id event during audit learning is excluded and never leaks domains/recipients into the allowlist).
  - `tricut policy-gen --simulate-audit <proxy-audit.jsonl>` replays historical runtime audit logs against the synthesized policy to confirm zero workflow breakage before promoting from `--policy audit` to `--policy strict`.
- **Native Windows OS Process Isolation (`internal/sandbox/winjob_*.go`, `--sandbox winjob`)**:
  - Added pure-Go stdlib (`syscall` + `kernel32.dll`, zero CGO, no admin privileges required) **Windows Job Object** isolation enforcing `ActiveProcessLimit <= 32`, `ProcessMemoryLimit <= 512 MiB`, `JOB_OBJECT_UILIMIT_ALL` UI/clipboard isolation, `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, and host secret environment scrubbing (`SanitizeSandboxEnv`).
  - `tricut run --sandbox auto` now automatically enables `winjob` on Windows hosts, and `tricut sandbox --target winjob` emits standalone hardened PowerShell Job Object launchers (`tricut-winjob.ps1`).
- **Deeper Pure-Go Lexer/AST Scope & Barrel Re-Export Analyzer for Python & TypeScript/JS (`internal/analyzer/mcpdrift/py_ts_ast.go`)**:
  - Zero-dependency pure-Go token-stream parsers resolving multi-line Python `from ... import (...)` (both aliased and bare imports), local variable/function aliasing (`runner = subprocess.Popen`, `const fn = cp.execSync`), ESM/CommonJS destructuring and `node:` prefixes (`import { execSync as run } from "node:child_process"`, `const { spawn: sp } = require("node:child_process")`), `server.registerTool(...)` config objects, template literal descriptions, and cross-file barrel re-exports (`export { a as b } from "./mod"`, `export * from "./mod"`, Python `__init__.py` re-exports).
  - Strips Python docstrings and masks non-reflection string literals during direct sink scans so benign linters/formatters returning hints mentioning `subprocess.run()` or `eval()` maintain **0.0% FPR**.
  - Added `FuzzPyTSAST` (**33 native Go fuzzers**) and offline `tricut explain` entries for `TRICUT-RT-022`, `TRICUT-RT-023`, and `TRICUT-RT-024`.

### Fixed & Hardened (Pre-Release Security Audit)
- **AST Evasion & Parser Hardening (`internal/analyzer/mcpdrift/{py_ts_ast,drift,deobf,crossfile}.go`)**:
  - Preserved executable expressions inside JS backtick template `${...}` interpolations and Python f-string `{...}` interpolations during direct-sink string masking and alias normalization.
  - Added context-aware JS/TS regex-literal scanning (`/['"]/g`) across `lexJS`, `maskPlainStringsForDirectSinkScan`, `extractBalancedBlock`, and `StripCommentsPreservingStrings`.
  - Added parenthesis-balanced multi-line Python `def` signature parsing (`findPythonDefBodyStart`), TypeScript typed arrow-function helper extraction, `from urllib import request as req`, and typed Python variable aliases (`runner: Any = ...`).
  - Fixed a Go slice-aliasing bug in Python package `__init__.py` candidate resolution and a macOS `/var` -> `/private/var` symlink prefix mismatch during multi-hop relative subdirectory imports.
- **Runtime Policy & Sandbox Hardening (`internal/proxy/`, `internal/policygen/`, `internal/sandbox/`)**:
  - Attributed `server->client` secret-redaction and prompt-injection audit events back to their originating `tools/call` tool name so leaking tools are reliably excluded by `policy-gen --from-audit`.
  - Wired `AllowedDomains` & `AllowedRecipients` (`TRICUT-RT-022`) into `tricut policy-gen --simulate` / `--simulate-audit`, added `file://` URI decoding, root `/` preservation, `paths[]`/`uri` keys, and Windows drive-relative path rejection in workspace confinement, and added Win32 Job Object ABI struct-size tests (`144B`/`112B`) plus expanded env secret scrubbing (`DATABASE_URL`, `PGPASSWORD`, `NPM_CONFIG_*`).

## [1.0.0] — Public Open-Source Release (Full-Stack AI Agent & MCP Security Platform)

> *Note: Consolidates all internal pre-release milestones (100 engineering rounds + 50-repo / 3.6M-star real-world benchmark hardening) into a clean semantic `v1.0.0` initial public release.*

### Commercial-Grade Hardening Pillars Included in `v1.0.0`
- **Multi-Hop De-Obfuscation, Reflection Analysis & Attack Graph Elevation (`internal/analyzer/mcpdrift/deobf.go`, `drift.go`, `polyglot_drift.go`, `internal/graph/builder.go`, `TRICUT-DEOBF-001/002`)**: Static constant-folding and nested decoding across Python, TypeScript/JavaScript, Rust, and Java/Kotlin (single-assignment variable folding, string concat, `"".join`, `chr()`/`String.fromCharCode`, string reversals, hex/ROT13/Base64 literals), dynamic reflection detection (`__import__`/`importlib`/`getattr`, `globalThis`/`Function`, bracket-indexed `child_process`, Java `Class.forName`), 4-hop cycle-safe intra-file + 3-hop cross-file call-graph expansion, and automatic capability elevation into the 5-tier Attack Graph so obfuscated backdoors cannot evade Lethal Trifecta chains.
- **Dual-Label Information-Flow Control (IFC), Slow-Drip Exfiltration Guard & Adaptive Multilingual SemanticGuard (`internal/proxy/ifc_taint.go`, `drip_guard.go`, `internal/semanticguard/guard.go`, `TRICUT-RT-022/023`)**: Tracks Confidentiality (`PUBLIC`/`INTERNAL`/`SECRET`) × Integrity (`TRUSTED`/`UNTRUSTED`) labels, fingerprints confidential tokens & 6-word prose shingles to block raw/Base64/Hex/URL-encoded/reversed smuggling even through allowed tools, pins approved recipients/domains (`--allow-recipients`, `--allow-domains`, plus auto-extracted `--intent` anchors), reassembles per-channel slow-drip chunked exfiltration & DNS subdomain steganography bursts across sequential calls, and normalizes Unicode/leetspeak/Base64/Chinese injections offline with fail-closed circuit breaking.
- **Wild-Environment Cross-Platform Battle-Hardening (`internal/adapter/jsonc.go`, `adapter.go`, `internal/netutil/httpclient.go`, `internal/doctor/doctor.go`, `internal/model/model.go`)**: Strips UTF-8 BOM & CRLF + relaxed JSONC comments/trailing commas, emits structured `ScanResult.Warnings` (`JSON_PARSE_ERROR`, `SYMLINK_CYCLE`, `PERMISSION_DENIED`) so malformed configs never vanish into a fake `100/100`, guards directory traversal against circular symlinks, canonicalizes Windows (`C:\Users`, `%APPDATA%`) & WSL2 (`/mnt/c/Users/*`) paths, and adds zero-dependency corporate proxy + custom root CA bundle (`TRICUT_CA_BUNDLE`/`SSL_CERT_FILE`) HTTP transport + `tricut doctor` readiness checks.
- **Zero-CGO Enterprise Fleet Control Plane (`internal/hub/{wal_store,auth,policy_dist}.go`, `hub.html`, `cmd/tricut/cmd_governance.go`) & Evidence-Backed Compliance (`internal/compliance/compliance.go`)**: Adds crash-safe SHA-256 checksummed ACID WAL + atomic `fsync`/`rename` snapshot compaction, 3-role Multi-Tenant Org/Team RBAC (`admin`/`ingestor`/`viewer`, `--rbac-config`), automatic fail-closed authentication on non-loopback binds (`0.0.0.0`), per-tenant SHA-256 hash-chained Admin Audit Logs (`/api/hub/audit`), Ed25519 Signed Policy-as-Code distribution (`POST /api/hub/policies`, `tricut hub pull-policy`), automatic Fleet Drift detection (`/api/hub/drift`), auditor-ready verifiable evidence pointers + SHA-256 attestation digests across all 7 compliance frameworks, and expanded **80/80 (100.0%) Red-Team Arena** + **32 native Go fuzzers (0 crashes)**.

### Breakthrough Capabilities Added for `v1.0.0` Public Launch
- **100% Client-Side Go WebAssembly Live Browser Playground (`cmd/tricut-wasm/`, `internal/scanner/memscan.go`, `docs/playground/`)**: Compiles Tricut's real Go scanner, 69 embedded YAML rules, deep analyzers, 5-tier attack graph, and Min-Cut solver to `docs/playground/tricut.wasm` (`make build-wasm`) with zero backend, zero CDN, 5 live presets, interactive multi-file editor, and verified 0-console-error Chrome CDP execution (`27–66 ms` per scan).
- **Active Canary Honey-Token Tripwire (`internal/canary/`, `tricut canary init|list|test`, `TRICUT-RT-019`)**: Mints isolated decoy tokens (`sk-tricut-canary-*`), plants `0600` decoy files, and immediately quarantines compromised MCP sessions on first touch at 0.0% FPR (`tricut proxy --canary-file`).
- **Zero-Secret Credential Broker (`internal/proxy/secret_broker.go`, `TRICUT-RT-020`)**: AI agents hold only opaque `tricut://secret/<NAME>` handles; real secrets are injected strictly at the outbound proxy transport boundary for allowlisted hosts (`--secret-broker NAME=ENV@host1,host2`) and scrubbed back into opaque handles on echoed responses.
- **Intent Alignment / Goal-Hijacking Guard (`internal/proxy/alignment_guard.go`, `TRICUT-RT-021`)**: Pins user task intent (`--intent`, `tricut/setIntent` JSON-RPC, or `X-Tricut-Intent` HTTP header) and blocks indirect prompt-injection goal hijacking (mutating, shell, or outbound comms calls contradicting read-only/local intents).
- **Ed25519 Signed Action Receipts (`internal/proxy/receipts.go`) & Signed Community Rule Catalog Hot-Update (`internal/analyzer/ruleengine/update.go`)**: Emits per-action Ed25519 cryptographic receipts (`--receipt-key` / `--receipt-log`, verified via `tricut audit-verify --receipts --pubkey`) and adds `tricut rules update --source <url-or-dir> --pubkey <pub>` with mandatory Ed25519 + SHA-256 + strict YAML validation prior to install.
- **Git Diff-Only Incremental Scanning (`internal/scanner/gitdiff.go`, `--staged` / `--since <ref>`) & 2026 Viral Ecosystems (`cc-switch` & NousResearch `hermes-agent`)**: Cuts pre-commit/PR noise to zero by scanning only changed assets; extends `nextgen-agents` with `TRICUT-AGENT-016-cc-switch-insecure-profile` & `TRICUT-AGENT-017-hermes-unrestricted-autonomy` (**72 strict YAML rules**: `69` embedded core + `3` industry packs; **47 hardened benign assets, 0.0% FPR**).
- **Real-World Hardening & Architecture Refinements**:
- **50-Repo / 3,604,777-Star Empirical GitHub Benchmark (`docs/STATE_OF_MCP_SECURITY*.md`)**: Audited 10,690 real production AI/MCP/workflow assets across 50 flagship repos (Anthropic, OpenAI, Google, Microsoft, AWS, Cloudflare, Vercel, LangChain, Dify, n8n, ByteDance, Qwen, NousResearch & official MCP SDKs) with **0 crashes** and **`1,497 ms` median scan time**; completed two hardening rounds eliminating 12 real-world false-positive classes (`-72.3%` noise in Round 1 + `-282` more FPs in Round 2, including PEP 503 `_`/`-` equivalence, Persian/Arabic ZWNJ & Emoji ZWJ awareness, Python docstring/`class`/`def`/`**kwargs` masking, `#` comment-safe `subprocess` matching, and workflow test-fixture skipping) plus a **>10× mega-repo speedup** in `findTrifectaPaths` (`n8n-io/n8n` 40,330 files: `>90 s timeout → 8.6 s`), achieving **100/100 Grade A (0.0% FPR)** on 6 flagship repositories.
- **Maintainable Modular Codebase**: Split `cmd/tricut/main.go` (2,924 → 143 lines) into 5 domain CLI files (`main.go`, `cmd_scan.go`, `cmd_supplychain.go`, `cmd_runtime.go`, `cmd_governance.go`) and decomposed `internal/report/assets/dashboard.html` into 9 modular HTML/CSS/JS sources (`internal/report/assets/src/*`) with a zero-dependency deterministic assembler (`scripts/build_dashboard.mjs` + `TestDashboardHTMLMatchesModularSources`).
- **3-OS Cross-Platform Hardening & VS Code Command Parity**: Guarded POSIX `0o002` file-mode checks against Windows synthetic `0666`, upgraded `.github/workflows/ci.yml` to a `ubuntu-latest` / `macos-latest` / `windows-latest` matrix, verified `linux/amd64`, `linux/arm64`, and `windows/amd64` static builds, and wired all 8/8 VS Code extension commands (including `tricut.vetTarget` & `tricut.attestWorkspace`).

### Core Platform Capabilities Included in `v1.0.0`
- **6 Curated `ui-ux-pro-max` Visual Themes Across All Consoles (`dashboard.html`, `hub.html`, `batch_html.go`)**: Adds **Obsidian Aurora** (`dark`, default), **Ice Precision** (`light`), **Cyber-SOC Matrix** (`cyber`), **Tokyo Dusk** (`tokyo`), **Arctic Slate** (`nordic`), and **Swiss Warm Paper** (`editorial`) with a 3-dot palette-swatch Theme Picker Popover, `T` keyboard cycling, `⌘K` theme jump commands, `localStorage` persistence, `@media print` Executive PDF styling, and live 6-theme Headless Chrome CDP verification (`scripts/visual_qa.mjs --screenshots`).
- **Trail of Bits & 2026 Runtime MCP Shield Upgrades (`internal/proxy/`)**:
  - **ANSI Terminal Escape & Line-Jumping Guard (`TRICUT-RT-015`, `ansi_guard.go`)**: Strips 7-bit/8-bit CSI, terminated & unterminated OSC (OSC 8/52), DCS/APC, and bare `\r` spoofing.
  - **Mid-Session TOFU Tool-Definition Pinning (`TRICUT-RT-016`, `tofu_pin.go`)**: Canonical SHA-256 Trust-On-First-Use fingerprinting of `tools/list` definitions blocking silent mid-session Rug-Pull mutations.
  - **GTFOBins & Tool Argument-Injection Firewall (`TRICUT-RT-017`, CVE-2026-25130, `arg_inject.go`)**: Intercepts `find -exec` (incl. JSON-array `"-exec"`), `tar --checkpoint-action=exec=`, `git core.sshCommand`/`--upload-pack=`, `ssh ProxyCommand=`, `rsync -e`, `npm --script-shell=`, `awk system()`, and `xargs sh -c`.
  - **Indirect Prompt-Injection Tool-Response Quarantine (`TRICUT-RT-018`, `response_guard.go`)**: Line-level quarantine of untrusted prompt overrides inside `tools/call` responses; exposes `--disable-tofu`, `--disable-ansi-guard`, and `--max-tool-rpm` on `tricut proxy`.
- **Next-Gen 2026 Coding Agent Ecosystem Adapter (`internal/adapter/nextgen_agents.go`, 15+ Ecosystems)**: Native zero-execution discovery for **OpenCode** (`opencode.json`), **Block Goose** (`config.yaml` / `.goosehints`), **Aider** (`.aider.conf.yml`), **OpenHands** (`.openhands/config.toml`), and **Roo Code** (`.roomodes` / `.roo/`).
- **4 Real 2026 CVE & Supply-Chain Deep Analyzers**:
  - **Git Hover-URI RCE (`TRICUT-GIT-003`, CVE-2026-156671)** in `internal/analyzer/githistory/`: Detects `command:` / `vscode://` / `cursor://` URIs embedded in Git commit author/subject metadata.
  - **Host Config Permission & Shared Writable-Path Auditor (`TRICUT-PERM-001/002`, CVE-2026-35603)** in `internal/analyzer/hostperm/`: Flags world-writable AI config permissions and shared writable paths (`ProgramData`, `/tmp`).
  - **LLM Markdown XSS / `isTrusted` Auditor (`TRICUT-XSS-001`, CVE-2026-22813)** in `internal/analyzer/agentxss/`: Flags unsanitized Markdown rendering of LLM outputs (`isTrusted = true`, `dangerouslySetInnerHTML`, hardened against decoy `// DOMPurify` comments).
  - **Trojanized IDE Extension Backdoor Auditor (`TRICUT-EXT-001/002`)** in `internal/analyzer/ideext/`: Detects SSH `authorized_keys`/reverse-tunnel backdoors and rogue `extensionsGallery` overrides.
- **Cross-Asset Tool Squatting & Homoglyph Detector (`TRICUT-SQUAT-001`, `internal/analyzer/toolsquat/`)**: Catches Levenshtein-1 typosquatting and Cyrillic/Greek/fullwidth homoglyph impersonation of canonical MCP tool names (including pure-Cyrillic lookalikes).
- **Persistent AI Memory Guard (`TRICUT-MEM-001/002`, `internal/analyzer/memguard/`)**: Flags cross-session self-propagating rules persistence and covert remote instruction auto-fetch / Base64 payloads across `CLAUDE.md`, `MEMORY.md`, `AGENTS.md`, `GEMINI.md`, `.goosehints`, and `/memory/`.
- **Pre-Install Vetting Gate (`tricut vet <path-or-url>`), Offline Rule Encyclopedia (`tricut explain <RULE-ID>`), Air-Gapped Auditor Bundle (`tricut bundle --out <tar.gz>`), & Shell Autocompletion (`tricut completion bash|zsh|fish|powershell`)**: Instant `SAFE / REVIEW / BLOCK` vetting for skills/repos/HTTP MCP servers, offline bilingual rule/CVE/ATLAS lookup, 100% stdlib 7-file checksummed `.tar.gz` auditor bundle, and native shell completions.
- **70 Strict YAML Rules (`67` embedded core + `3` industry packs) & 22 Rollback-Safe Autofixers**: Adds 10 strict-validated rules (`cve-2026-156671`, `cve-2026-22813`, `cve-2026-25130`, `cve-2026-35603`, `agent-011..015`, `skill-012`) and 4 new autofixers (`strip-ansi-escapes`, `nextgen-agent-restrict-auto`, `markdown-enable-sanitize`, `hostperm-tighten-0600` with `os.Chmod(0o600)`).
- **Attack Graph Counterfactual Edge Impacts & Trust-Boundary Crossings (`internal/graph/counterfactual.go`)**: Annotates `CrossesTrustBoundary` edges, tallies `TrustBoundaryCrossings`, and ranks `TopEdgeImpacts` showing exact chains severed per single edge removal.
- **SARIF 2.1.0 Baseline Diffing (`tricut diff --sarif --baseline --head`), Interactive Policy Simulation Workbench (`tricut policy-gen --simulate`, `POST /api/policy/simulate`), & 7th Compliance Framework (`MITRE ATLAS™`)**: Full SARIF-to-SARIF CI regression diffing, live browser & CLI policy simulation, and `AML.T0010`–`AML.T0056` technique mapping.
- **Enterprise Observability & Fleet Ops**: Zero-dependency Prometheus `GET /metrics` endpoint (`internal/server/metrics.go`), Hub `Team`/`Env` tagging & `GET /api/hub/export?format=csv|json&team=...`, and append-only `tricut watch --drift-log` JSONL audit trail.
- **Expanded Verification (`v1.0.0` Convergence Gate)**: **64/64 (100.0%)** Red-Team Arena (`RT-01..RT-64`), **28 native Go fuzzers** (0 crashes), **86.3% statement coverage** across **52 Go packages** with concurrent `proxy`/`hub` race-stress suites, **VS Code extension**, **Linux/macOS/Windows/`js/wasm`** builds, and **100/100 Grade A (0.0% FPR)** across **47 hardened benign assets** & **48 self-scan assets**.

## [4.0.0] — Next-Gen Protocol, RAG/Vector DB, Kubernetes Agent Escape, Polyglot Drift, SLSA Attestation & Fleet Trends

### Added
- **MCP Streamable HTTP Transport, `Mcp-Session-Id` & CORS Auditor (`internal/analyzer/mcptransport/`)**: Detects permissive wildcard CORS+credentials & disabled DNS rebinding protection (`TRICUT-TRANS-001`, CVE-2026-48989), predictable/unbound `Mcp-Session-Id` fixation & unbounded session DoS (`TRICUT-TRANS-002`, CVE-2026-152932 / CVE-2026-59951), and unauthenticated `0.0.0.0` HTTP/SSE MCP exposure (`TRICUT-TRANS-003`).
- **RAG & Vector Database Security Auditor (`internal/analyzer/ragsec/`)**: Discovers Qdrant, Chroma, Milvus, Weaviate, and pgvector stacks; flags unauthenticated vector DB exposure & anonymous access (`TRICUT-RAG-001`), unsanitized external URL/web loaders feeding vector stores (`TRICUT-RAG-002`), and hidden prompt-injection payloads inside RAG knowledge corpora (`TRICUT-RAG-003`) — hardened against decoy `#` comment bypasses.
- **Kubernetes AI Agent Pod Escape Adapter, Rule & Autofixer #16 (`internal/adapter/k8s_agent.go`, `k8s-disable-automount-sa`)**: Discovers K8s `Pod`/`Deployment`/`StatefulSet`/`DaemonSet`/`Job`/`CronJob`/RBAC manifests deploying AI/MCP/vector workloads; adds `TRICUT-K8S-002-agent-pod-escape` (**60 strict-validated YAML rules**) and automatic rollback-safe pod hardening.
- **Autonomous Agent Runaway Loop & System-Prompt Secret Auditor (`internal/analyzer/agentguard/`)**: Structural per-constructor inspection detecting omitted iteration/recursion bounds (`TRICUT-GUARD-001`, respecting `human_input_mode="ALWAYS"`), explicit tool-approval bypasses (`TRICUT-GUARD-002`), and live secrets/env vars interpolated into LLM system prompts (`TRICUT-GUARD-003`).
- **Polyglot MCP Capability Drift (`TRICUT-DRIFT-005`)**: Extends `AgentCodeAdapter` & `mcpdrift` to Rust (`rmcp` `#[tool]`) and Java/Kotlin (Spring AI `@Tool`/`@McpTool`) with 1-hop helper resolution, joining Python, TypeScript, and Go native `go/ast`.
- **Deep Software Dependency Graph & PURL Enrichment in CycloneDX 1.6 AI-BOM (`internal/report/cyclonedx.go`)**: Parses `package.json`, `requirements.txt`, `pyproject.toml`, `go.mod`, and `Cargo.toml` to emit typed CycloneDX 1.6 `library` components with exact `pkg:npm`/`pkg:pypi`/`pkg:golang`/`pkg:cargo` PURLs and `dependencies` edges.
- **Ed25519 In-Toto v1 / SLSA DSSE Posture Attestation (`internal/attest/`, `tricut attest`, `tricut verify-attest`)**: Generates and cryptographically verifies standards-compliant `https://in-toto.io/Statement/v1` DSSE envelopes with SHA-256 subject digests and `--min-score` / `--max-chains` CI release gates.
- **Suppression Lifecycle CLI & API (`tricut suppress list/add/remove/prune` & `/api/suppressions`)**: Full CRUD + automatic expired suppression warnings during `tricut scan` and one-click pruning in the Command Center UI.
- **Runtime High-Entropy Blob Exfiltration & Per-Tool Sliding-Window Rate Limiter (`TRICUT-RT-014`)**: Blocks base64/hex-encoded private keys & high-entropy secret blobs plus 60s per-tool exfiltration floods while maintaining 0% FPR on SHA-256 digests.
- **A2A Push-Notification Webhook SSRF & Task Replay Guard (`TRICUT-A2A-RT-003`)**: Blocks A2A callback SSRF including decimal/hex/octal/shorthand obfuscated IPv4 (`2852039166`, `0x7f000001`, `127.1`), CGNAT `100.64.0.0/10`, `.internal`/`.local`, and 3× task/nonce replay floods.
- **Fleet Hub Score History Trends, `/api/hub/trends`, Regression Webhooks & `tricut top` Sparklines**: Tracks 24-point per-node score history & deltas (`↑`/`↓`), fires optional `RegressionWebhook` alerts on score drops, adds Unicode sparklines (`▁▂▃▄▅▆▇█`) + `--hub` fleet mode in `tricut top`, and renders inline trend sparkbars & deltas in both `/hub` and the Unified Portal.
- **Autofixers #17–#18 (`browser-enforce-isolated`, `oauth-enable-pkce`) + Surgical `tricut fix --min-cut`**: Expands rollback-safe autofixers to **18** and lets operators surgically patch ONLY the files selected by Tricut's Minimum-Cut solver.
- **Flagship UI/UX Upgrades**: Toolkit 6th sub-tab (**SLSA Attest & Suppressions**), Graph edge-relation quick filters (`executes` / `exfiltrates` / `reads_secret` / `delegates`), server-side `POST /api/graph/whatif` recompute API, and live 28-check Chrome CDP Visual QA verification.
- **Expanded Verification**: **40/40 (100.0%)** Red-Team Arena, **18 native Go fuzzers** (0 crashes), **85.2% statement coverage** across **42 Go packages**, and **100/100 Grade A (0.0% FPR)** across **38 hardened benign assets** & **41 self-scan assets**.

## [3.0.0] — Deep Protocol Security, Native Go AST, Live Watch/TUI, 6-Framework Governance & Distribution Readiness

### Added
- **Automated Headless Chrome Visual QA Harness (`scripts/visual_qa.mjs` & `make visual-qa`)**: Zero-dependency Node 24 CDP visual regression suite verifying all 8 workspaces × 5 toolkit sub-tabs × Dark/Light × EN/ZH × 4 viewports (`1440px` to `768px`) + refreshed `@2x` Retina screenshots in `docs/screenshots/`.
- **MCP OAuth 2.1 / PKCE / RFC 8707 / Confused Deputy Auditor (`internal/analyzer/mcpoauth/`)**: Detects disabled PKCE / legacy grants / query-string bearer tokens (`TRICUT-OAUTH-001`), wildcard or plaintext redirect URIs & unauthenticated DCR (`TRICUT-OAUTH-002`), forbidden Token Passthrough & disabled RFC 8707 audience checks (`TRICUT-OAUTH-003`), and wildcard admin scopes (`TRICUT-OAUTH-004`).
- **DevContainer Sandbox Escape Adapter & Autofixer #15 (`devcontainer-strip-privileged`)**: Discovers `.devcontainer/devcontainer.json`, detects privileged / `docker.sock` / `SYS_ADMIN` / host credential mounts (`TRICUT-DEVCON-001`) and zero-click lifecycle hook RCE (`TRICUT-DEVCON-002`, bringing core+pack rules to **59 total**).
- **Go MCP SDK Native `go/ast` 3-Hop Drift Analyzer (`TRICUT-DRIFT-004`)**: Zero-dependency `go/parser` + `go/ast` inter-procedural call-graph analysis across `mark3labs/mcp-go` & `modelcontextprotocol/go-sdk` servers with import-alias resolution.
- **Continuous Live MCP Rug-Pull Watch Daemon (`tricut watch`)**: Fingerprints local assets and live HTTP MCP endpoints (`tools/list`), persists baseline state, and fires Feishu/DingTalk/WeCom/Slack SOC alerts upon silent post-deployment tool mutations.
- **Zero-Dependency Interactive Terminal Monitor (`tricut top`)**: Pure-Go ANSI live dashboard showing runtime firewall telemetry, Cross-Call Taint LEDs, pending HITL queue, and `--demo` / `--once` modes.
- **Hybrid Local Semantic Guardrail (`--semantic-guard`, `TRICUT-LLM-RT-005`)**: Combines zero-latency social-engineering fast-path detection, bounded SHA-256 LRU cache, and optional local Ollama / OpenAI-compatible guard classifiers (`llama-guard3` / `qwen3-guard`).
- **Git History Archaeology (`tricut scan --git-history <N>`) & Browser/Computer-Use Security (`internal/analyzer/browsersec/`)**: Detects deleted secrets (`TRICUT-GIT-001`) and historical AI rules backdoors (`TRICUT-GIT-002`) in `.git/objects`, plus Playwright/Puppeteer/Browser-Use Chrome cookie theft (`TRICUT-BROWSER-001`) and unsandboxed/archived-Puppeteer RCE (`TRICUT-BROWSER-002`).
- **Multi-Agent A2A Handoff Graph & Expanded Supply-Chain AST**: Models `.well-known/agents.json` and CrewAI/LangGraph/OpenAI Agents SDK `delegates` edges in the 5-tier graph; expands canonical typosquat protection to **48 packages** + detects malicious npm `postinstall` & Python `setup.py` `cmdclass` hooks (`TRICUT-SUPPLY-002..003`).
- **Remediation ROI & 6-Framework Governance (`EU AI Act 2026` + `SOC 2 Type II AI`)**: Quantifies Min-Cut compression ratio & engineering effort saved (`MinCutPlan.ROI`), upgrades Compliance Matrix to a symmetrical 3×2 **6-framework grid**, and adds one-click CISO **Executive Board Brief** export (`tricut compliance --executive` & UI).
- **Runtime Protocol Hardening (`TRICUT-RT-012`, `TRICUT-RT-013`)**: Closes JSON-RPC 2.0 batch array smuggling (`[...]`) via per-element unrolling + 32-item / 48-depth caps, and enforces strict loopback `Host`/`Origin` DNS Rebinding defense (**CVE-2025-9611**).
- **Distribution & Ecosystem**: `npx tricut` wrapper (`packaging/npm/`), `.goreleaser.yaml`, hardened `Dockerfile`, Ed25519-signed community rule pack installer (`tricut rules sign-pack` / `install`), native Git pre-commit installer (`tricut hook install --git`), and VS Code / Cursor extension `v3.0.0` parity.
- **Expanded Verification**: **32/32 (100.0%)** Red-Team Arena (`tricut redteam`), **14 native Go fuzzers** (3.8M+ fuzz executions, 0 crashes), and **30.6 ms** 1,000-file monorepo benchmark (0.0% FPR).

### Fixed
- Scoped `.graph-stage > #graph-svg` CSS selector in `dashboard.html` so inline vector icons inside graph focus pills never inherit canvas dimensions (with unit + live Chrome CDP regression guards).
- Fixed JSON-RPC 2.0 batch array bypass in `PolicyEngine.InspectClientMessage` / `InspectServerMessage`.

## [2.0.0] — Full-Stack Convergence Release: Protocol Firewalls, Choke-Point Graph Analytics, SIEM/CI & Obsidian UX

### Added
- **MCP Server-Initiated Request Firewalls (`TRICUT-RT-010`, `TRICUT-RT-011`)**: Blocks cross-server `sampling/createMessage` (`includeContext="allServers"`), Denial-of-Wallet excessive `maxTokens`, sampling bursts, `elicitation/create` IDE command-link RCE (**CVE-2026-120779** across VS Code/Cursor/Windsurf/Trae/Zed/JetBrains), and credential phishing forms — hardened against invisible Unicode & URL percent-encoding smuggling.
- **Zero-Click EchoLeak Exfiltration Sanitizer & Multi-Agent Rules/Memory Defense**: Strips query-bearing Markdown & HTML image exfiltration (`ECHOLEAK_MD_IMAGE`, including protocol-relative `//host` and zero-width split payloads) with 0% FPR on static badges; discovers `GEMINI.md`, `.github/instructions/*.instructions.md`, and `*/memory/*.md`; adds 4 new core YAML rules (**54 core rules + 3 industry packs = 57 total**).
- **Zero-Dependency SIEM & Streaming LLM Guardrails**: ArcSight `CEF:0` (`--export-cef`) and OpenTelemetry GenAI/MCP `OTLP/JSON` (`--export-otlp`) exporters on `tricut audit-verify`; in-flight SSE completion DLP & EchoLeak scrubbing (`TRICUT-LLM-RT-004`) inside `tricut llm-proxy`.
- **Brandes Betweenness Centrality, Blast Radius & GraphML / Cytoscape Exports**: Exact directed betweenness centrality, per-node blast radius, and top-5 structural `ChokePoints` in Attack Graph Studio; `RenderGraphML` (`--graphml`) and `RenderCytoscapeJSON` (`--cytoscape`) exporters in CLI and UI Export menu.
- **Interactive Severity × Ecosystem Risk Heatmap & Linear/Vim Triage**: Accessible click-to-filter risk heatmap matrix inside Findings, `j`/`k`/`Enter` keyboard triage with visible focus rings, `⌘K` / `Ctrl+K` Global Command Palette, live rule suppression (`POST /api/suppress`), on-demand AI Semantic Review (`POST /api/ai/review`), Live MCP Server Inspector (`tricut probe`), and clean-repo quick-action cards.
- **Enterprise CI/CD & Governance**: GitHub PR / GitLab MR Auto-Review Comment Bot (`tricut pr-comment` + `action/action.yml`), JUnit XML (`--junit`), GitLab Code Quality JSON (`--gitlab-cq`), `.tricut.yaml` Policy-as-Code gates (`min_score`, `max_trifecta_chains`, `blocked_adapters`, `blocked_mcp_domains`, `require_lockfile`), and bounded worker-pool concurrent `tricut batch --workers`.
- **Expanded Verification**: **24/24 (100.0%)** in-memory Red-Team Arena (`tricut redteam`) and **10 native Go fuzzers** (3.2M+ fuzz executions, 0 crashes).

### Fixed
- Eliminated a Unicode split-token sanitizer bypass in `RedactResponseValue` by normalizing invisible characters before multi-pattern secret & EchoLeak redaction without overwriting prior redactions.
- Fixed relative directory prefix matching (`vendor/**`) in `config.Policy.ShouldIgnorePath`.

## [1.4.0] — Single-Port Unified Command Center & Obsidian Aurora App Shell

### Added
- **Flagship Single-Port Entrypoint (`tricut up` / `tricut up --demo`)**: Unifies Attack Graph, Min-Cut Auto-Fix, 4-Framework Compliance Matrix, Runtime Shield + Embedded LLM/A2A Gateway Controller, 17-Scenario Live Red-Team Arena, Embedded Fleet Hub (SSE), Supply-Chain Toolkit (AI-BOM / Policy-Gen / OS Sandbox / Doctor), and 13-Ecosystem Inventory on one loopback port (`127.0.0.1:8765`).
- **Option A Obsidian Aurora × Linear Precision UI**: Collapsible 230px/68px frosted-glass left sidebar (`[` shortcut), `#090B10` Obsidian Dark default + high-contrast Ice Light mode (`T`), 100% uniform vector SVG iconography, WCAG `:focus-visible` focus rings, and strict English (`en`) default across all consoles and reports.

## [1.3.0] — Craftsman Polish, 3-Hop Drift & 7 Native Fuzzers

### Added
- 3-hop transitive cross-file Python/JS/TS call-graph resolution + RE2-safe string concatenation folding in `mcpdrift`.
- Embedded 4-framework compliance matrix inside `dashboard.html` and flagship Aurora SSE console in `tricut hub`.
- Graceful `SIGINT`/`SIGTERM` shutdown with session interception cards and CJK terminal display-width alignment (`internal/i18n/width.go`).
- VS Code / Cursor Activity Bar TreeView sidebar, inline CodeLens, and custom SVG icon.
- Expanded native Go fuzz suite to 7 fuzz targets and bilingual 5-minute Live Demo Playbook (`docs/PLAYBOOK*.md`).

## [1.2.0] — LLM & A2A Gateway, Fleet Hub, Compliance & 13 AI Ecosystems

### Added
- Transparent LLM API & A2A Security Gateway (`tricut llm-proxy`, `TRICUT-LLM-RT-001/002/003`, `TRICUT-A2A-RT-001/002`) with rogue-agent circuit breaker.
- Single-binary Enterprise Fleet Control Plane (`tricut hub`, `--push-hub`) and 4-framework compliance auditor (`tricut compliance`).
- Traffic-driven least-privilege policy synthesizer (`tricut policy-gen`), 13th `ai-platforms` adapter, 50 core YAML rules + 3 industry packs, and 17/17 Red-Team Arena.

## [1.1.0] — Stateful Taint Firewall, OS Sandbox, AI-BOM & Ed25519 Lockfiles

### Added
- Cross-call stateful Lethal Trifecta taint engine (`TRICUT-RT-009`), enterprise IM/SIEM webhooks, unified OS sandbox runner (`tricut run`), CycloneDX 1.6 AI-BOM (`tricut bom`), opt-in OSV.dev & slopsquatting detector, Ed25519 signed lockfiles, posture history timeline (`tricut history`), and VS Code extension.

## [1.0.0] — Initial Architecture Release

### Added
- 5-Tier Directed Capability Attack Graph, microsecond exact Minimum-Cut solver, zero-trust stdio/HTTP MCP proxy with HITL approvals and SHA-256 hash-chained audit logs, rollback-safe `tricut fix` / `tricut restore`, bilingual Google M3 interactive console, and zero-FPR benchmark suite.
