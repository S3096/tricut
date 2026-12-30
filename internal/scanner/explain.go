package scanner

import (
	"fmt"
	"strings"

	"github.com/S3096/tricut/internal/compliance"
	"github.com/S3096/tricut/internal/i18n"
)

// RuleExplanation describes any Tricut YAML rule, deep static analyzer rule, or runtime firewall rule.
type RuleExplanation struct {
	ID            string   `json:"id"`
	Title         string   `json:"title"`
	TitleZH       string   `json:"title_zh,omitempty"`
	Severity      string   `json:"severity,omitempty"`
	CVSS          float64  `json:"cvss,omitempty"`
	CVE           []string `json:"cve"`
	OWASPASI      []string `json:"owasp_asi"`
	MITREATLAS    []string `json:"mitre_atlas"`
	CWE           []string `json:"cwe"`
	AutoFixID     string   `json:"autofix_id,omitempty"`
	Description   string   `json:"description"`
	DescriptionZH string   `json:"description_zh,omitempty"`
	Remediation   string   `json:"remediation"`
	RemediationZH string   `json:"remediation_zh,omitempty"`
	FromYAML      bool     `json:"-"`
}

type builtinRuleInfo struct {
	title, desc, rem string
	severity         string
	cvss             float64
	asi, cwe         []string
}

var builtinExplainCatalog = map[string]builtinRuleInfo{
	"TRICUT-TRANS-001":   {"MCP Streamable HTTP Wildcard CORS+Credentials / Disabled DNS Rebinding (CVE-2026-48989)", "Permissive CORS or disabled Origin protection enables cross-origin browser hijacking of local MCP servers.", "Enable DNS rebinding protection and restrict CORS allow_origins to explicit trusted origins.", "critical", 9.1, []string{"ASI07", "ASI02"}, []string{"CWE-942", "CWE-346"}},
	"TRICUT-TRANS-004":   {"MCP HTTP Gateway Wildcard CORS Without Origin/Host Protection", "Exposing MCP tool-execution HTTP routes with wildcard CORS and no Origin/Host validation lets arbitrary browser tabs invoke local MCP tools and read responses.", "Restrict CORS allow_origins to explicit trusted origins and enforce Origin/Host header checks plus auth middleware.", "high", 8.6, []string{"ASI07", "ASI02"}, []string{"CWE-942", "CWE-346"}},
	"TRICUT-TRANS-005":   {"OAuth 2.1 DCR Unvalidated redirect_uri Scheme (`javascript:` XSS)", "Accepting arbitrary URL schemes (e.g., pydantic.AnyUrl) in OAuth 2.1 Dynamic Client Registration or passing redirect_url directly to window.location.replace/assign enables same-origin XSS.", "Validate redirect_uris strictly against http/https schemes (AnyHttpUrl / new URL().protocol allowlist) on both backend DCR and frontend consent flows.", "critical", 9.3, []string{"ASI03"}, []string{"CWE-79"}},
	"TRICUT-TRANS-006":   {"Go Default Wildcard CORS Fallback or Asymmetric WebSocket CheckOrigin: return true", "A Go web router enables wildcard CORS in an else fallback when CORS is disabled, or a sibling WebSocket Upgrader unconditionally returns true in CheckOrigin while another handler enforces host/origin validation.", "Remove default wildcard CORS else fallbacks and enforce the repository's origin/host CheckOrigin validator across every WebSocket Upgrader.", "high", 8.1, []string{"ASI07"}, []string{"CWE-942", "CWE-346"}},
	"TRICUT-ASYM-001":    {"Self-Derived SSRF Guard Sibling Bypass or Fail-Open Metadata Check", "A repository establishes an SSRF/cloud-metadata guard yet either fails open on parse/resolution errors or leaves a sibling HTTP fetch function unguarded with default redirects.", "Route all outbound HTTP calls through the SSRF-guarded helper with fail-closed parsing and per-hop IP/redirect validation.", "high", 7.7, []string{"ASI02"}, []string{"CWE-918", "CWE-636"}},
	"TRICUT-ASYM-002":    {"MCP Transport Security Guard Bypassed by Sibling REST Routes & Wildcard CORS", "Application applies Origin/DNS-rebinding protection to MCP endpoints while mounting sibling tool/API routes under global wildcard CORS without transport security.", "Attach the MCP transport security dependency to all sibling REST/tool routes and replace wildcard CORS with a loopback allowlist.", "high", 8.1, []string{"ASI02", "ASI07"}, []string{"CWE-942", "CWE-346"}},
	"TRICUT-ASYM-003":    {"Electron setWindowOpenHandler Unvalidated shell.openExternal() Protocol Bypass", "Passing unvalidated URLs from Electron setWindowOpenHandler directly to shell.openExternal() bypasses http:/https:/mailto: allowlists and enables file:// or OS URI scheme abuse.", "Validate parsed URL protocols strictly against http:, https:, and mailto: inside setWindowOpenHandler before calling shell.openExternal().", "high", 7.5, []string{"ASI01", "ASI05"}, []string{"CWE-78", "CWE-88"}},
	"TRICUT-ASYM-004":    {"MCP Tool Client-Controllable SSRF Guard Override or Unfiltered Browser Context Dict", "MCP tool exposes caller-controllable redirect override parameters bypassing active private-IP SSRF blocking, or merges an unfiltered user options dict into browser context constructors.", "Pin safe/manual redirect enforcement inside MCP tools and filter browser context options through a strict key allowlist.", "high", 8.1, []string{"ASI02", "ASI05"}, []string{"CWE-918", "CWE-73"}},
	"TRICUT-ASYM-005":    {"Scheme-Only Validation on Client Network MCP Config or Headless Browser SSRF Asymmetry", "Client-supplied network MCP URLs are validated only by scheme (omitting the repository's SSRF guard), or headless browser scrapers navigate without matching requests response-hook SSRF checks.", "Apply the repository's private-IP SSRF guard and connect-time DNS pinning to all client MCP URLs and headless browser routes.", "high", 8.6, []string{"ASI02"}, []string{"CWE-918"}},
	"TRICUT-ASYM-006":    {"Incomplete MCP Stdio Launcher Allowlist (Unfiltered/Partial Env Denylist or Basename-Only Check)", "MCP stdio validator checks command names via basename extraction without rejecting path separators, forwards unfiltered env dicts, or uses an incomplete env denylist with unconstrained interpreter args/cwd.", "Reject path separators in command names, resolve allowlisted binaries from a fixed system PATH, constrain args/cwd, and enforce an explicit env key allowlist.", "high", 8.8, []string{"ASI02", "ASI04", "ASI05"}, []string{"CWE-78", "CWE-184"}},
	"TRICUT-ASYM-007":    {"Cross-Domain Symmetric Ciphertext Confusion Across Unauthenticated Gateway Routes", "Shared symmetric encrypt/decrypt helpers without AEAD associated data (AAD) or per-purpose key derivation allow ciphertext from an unauthenticated sealing route to authenticate against a sibling route.", "Bind domain-separation AAD (or HKDF purpose-derived subkeys), enforce standard auth middleware on all routes, and fail closed on schema mismatches.", "high", 8.2, []string{"ASI03"}, []string{"CWE-347", "CWE-287"}},
	"TRICUT-ASYM-008":    {"Agent Shell Permission-Parser Bypass (Windows cmd /c Quoting Differential or printf -v)", "Shell read-only classifier validates Windows cmd /c commands with a POSIX parser without rejecting single quotes, or allows printf without blocking -v variable mutation.", "Avoid cmd /c shell wrappers (or reject single quotes and cmd metacharacters globally) and explicitly block printf -v in read-only allowlists.", "high", 8.8, []string{"ASI02", "ASI05"}, []string{"CWE-78", "CWE-863"}},
	"TRICUT-ASYM-009":    {"Asymmetric Path-Traversal Validation Between Upload and Download File Managers", "File storage manager enforces canonical root containment on read/download paths while its sibling upload/save method joins caller path segments directly into a write sink.", "Validate both upload and download paths through one shared canonical root-containment check (normalize().startsWith / realpath / filepath.Rel).", "high", 8.1, []string{"ASI05"}, []string{"CWE-22"}},
	"TRICUT-ASYM-010":    {"Unhardened Host-Side Git Execution on Agent-Writable Workspace", "Sibling helper hardens host-side git commands with core.hooksPath=/dev/null or GIT_CONFIG_NOSYSTEM=1, while another git invocation omits hook/fsmonitor/sshCommand hardening.", "Route all host-side git executions through one hardened wrapper setting core.hooksPath=/dev/null, core.fsmonitor=false, core.sshCommand=false, and GIT_CONFIG_NOSYSTEM=1.", "critical", 9.6, []string{"ASI05"}, []string{"CWE-78", "CWE-427"}},
	"TRICUT-ASYM-011":    {"Unbounded Subprocess CLI Argument Slice Unpacking (Flag / Plugin Injection)", "Caller-supplied string slice is unpacked directly into subprocess argv after an option flag without rejecting - prefixes, enum allowlisting, or -- end-of-options separation.", "Validate every element against a strict allowlist (or reject leading '-') and separate positional operands with -- where supported.", "high", 8.8, []string{"ASI02", "ASI05"}, []string{"CWE-88"}},
	"TRICUT-ASYM-012":    {"Go Asymmetric Egress / SSRF Dialer Guard Bypass (http.DefaultClient / Unguarded http.Client)", "A Go repository defines a custom SSRF / private-IP egress guard (net.Dialer.Control / DialContext / CheckRedirect), yet a sibling function calls http.DefaultClient, http.Get/Post, or an unguarded &http.Client{} with a dynamic URL.", "Route all outbound Go HTTP calls through the repository's SSRF-hardened client with connect-time IP pinning and fail-closed CheckRedirect validation.", "high", 7.7, []string{"ASI02"}, []string{"CWE-918"}},
	"TRICUT-ASYM-013":    {"Python Same-File LLM Redirect SSRF or Intra-Repo CDP webSocketDebuggerUrl Asymmetry", "A Python AI platform enforces follow_redirects=False or guarded CDP webSocketDebuggerUrl/IP-pinning on one branch while a sibling litellm/httpx or connect_over_cdp path omits it.", "Attach one shared follow_redirects=False + connect-time IP-pinned client across all custom LLM providers and route every CDP connection through guarded discovery and IP pinning.", "high", 8.6, []string{"ASI02"}, []string{"CWE-918"}},
	"TRICUT-AUTH-001":    {"Cross-Route Auth Consistency Bypass or Proxy-Wasm Fail-Open Filter", "FastAPI route trusts raw X-User-ID bypassing Depends(auth), Spring MVC auth interceptor leaves sibling @RestController prefixes unprotected without SecurityFilterChain, or Go Proxy-Wasm filter fails open to ActionContinue on panic.", "Apply deny-by-default global authentication (Depends / SecurityFilterChain /**) and use fail-closed named returns with explicit url.Parse error checks in Proxy-Wasm filters.", "high", 8.6, []string{"ASI03", "ASI07"}, []string{"CWE-287", "CWE-306"}},
	"TRICUT-AUTH-002":    {"Go Web Framework Cross-Route Auth Middleware or Inline Authz Helper Asymmetry", "Sibling routes on a Go Gin/Hertz/Echo/Fiber/net/http router (or sibling handlers in the same Go package) enforce authentication/authorization middleware or helpers, while an exposed mutating/API endpoint omits them.", "Protect all authenticated routes via group-level .Use(authMiddleware) or call the repository's authorization helper consistently at the entry of every handler.", "high", 8.5, []string{"ASI03"}, []string{"CWE-862", "CWE-306"}},
	"TRICUT-AUTH-003":    {"FastAPI Direct-Call Route Dependency Bypass (Missing Admin Guard)", "A lower-privilege FastAPI route directly awaits or invokes a sibling @router.* admin handler as a Python function, bypassing FastAPI's Depends(require_admin / require_permission) dependency injection.", "Attach Depends(require_admin) directly to the caller route or extract shared business logic into an internal service helper guarded consistently at every route entry.", "high", 8.8, []string{"ASI03"}, []string{"CWE-862", "CWE-863"}},
	"TRICUT-PROXY-001":   {"Unnormalized HTTP Tunnel / Proxy Policy Path-Traversal & Double-Unquote Bypass", "Reverse-proxy or peer-tunnel middleware URL-decodes paths with unquote()/decodeURIComponent() and checks a permissive regex allowlist without rejecting . / .. dot segments before dispatching to an RFC 3986-normalizing HTTP client.", "Reject encoded or raw . / .. / \\ path segments prior to allowlist checks, avoid double-unquoting, and normalize once before both policy evaluation and upstream dispatch.", "high", 8.6, []string{"ASI02", "ASI07"}, []string{"CWE-22", "CWE-436"}},
	"TRICUT-FS-005":      {"Archive Extraction & Untrusted Rootfs Symlink / os.OpenRoot / Deferred-chmod Escape", "Host code reads, writes, or chmods untrusted sandbox/archive paths via raw os.ReadFile/WriteFile (bypassing same-package Go os.OpenRoot), symlink-following chmodSync without lstat/O_NOFOLLOW, or path.relative(root, dirname(entry)) without rejecting entry === root.", "Use Go 1.24+ os.OpenRoot handles consistently across the package, verify lstat/O_NOFOLLOW before fchmod on untrusted archives, and reject entryPath === root.", "high", 8.6, []string{"ASI05"}, []string{"CWE-59", "CWE-22"}},
	"TRICUT-MCP-014":     {"Non-Admin stdio MCP Subprocess Spawn or Pre-Confirm Config/Build Execution (Check-After-Exec)", "A multi-user API route spawns stdio MCP servers without require_admin or command allowlists, or an MCP deploy/build tool executes dynamic config loading or buildCommand before checking confirm === true.", "Restrict stdio MCP server creation strictly to admin roles with binary allowlists, and enforce confirm === true at the very top of MCP handlers before loading configs or running build commands.", "critical", 9.1, []string{"ASI02", "ASI05", "ASI09"}, []string{"CWE-78", "CWE-862"}},
	"TRICUT-SQL-001":     {"Regex-Only Read-Only SQL Validator Bypass (Stacked ; / PostgreSQL DO $$ Without READ ONLY Transaction)", "A readOnlyHint: true MCP database tool or SQL guard relies solely on regex prefix/keyword denylists without enforcing BEGIN TRANSACTION READ ONLY, using a SQL AST parser, or rejecting stacked ; and PostgreSQL DO $$ blocks.", "Execute queries under a read-only DB role wrapped in BEGIN TRANSACTION READ ONLY (or SQLite mode=ro), parse via a real SQL AST parser, and reject multi-statements and DO/COPY/CALL/MERGE.", "high", 8.4, []string{"ASI01", "ASI02"}, []string{"CWE-89", "CWE-184"}},
	"TRICUT-SSRF-004":    {"Broken SSRF Guard (IMDS is_link_local Allowlist, Literal 127.0.0.1 Check, Post-Validation Redirect, or Pre-Auth Fetch)", "An SSRF helper permits is_link_local (exposing 169.254.0.0/16 cloud IMDS), checks only literal 127.0.0.1 without 127.0.0.0/8 or ::ffff: unmapping, passes follow_redirects=True after URL validation, or fetches remote attachment URLs before caller authorization.", "Unconditionally block 169.254.0.0/16 and IPv4-mapped IPv6 using structured IP parsing, set follow_redirects=False with per-hop validation, and authorize callers before fetching remote attachments.", "high", 8.6, []string{"ASI02", "ASI03"}, []string{"CWE-918", "CWE-184"}},
	"TRICUT-BRIDGE-001":  {"Local Agent/Browser Bridge Weak or Permissive WebSocket/Admin/Named-Pipe Authentication", "A local Rust/TS/Go WebSocket bridge daemon defaults to Warn/None/permissive auth mode, exposes unauthenticated loopback /admin/* routes or static Windows named pipes without ACLs, or spawns host processes from an unauthenticated listener.", "Enforce fail-closed bearer/session token verification by default, validate Origin/Host strictly, attach SID/DACL descriptors to Windows named pipes, and block unauthenticated host binary launches.", "high", 8.8, []string{"ASI03", "ASI07"}, []string{"CWE-306", "CWE-426"}},
	"TRICUT-BRIDGE-002":  {"Windows PowerShell Unicode Smart-Quote Escaping or QuoteState Parser Differential (U+2018-U+201E)", "Host daemon escapes only ASCII single quotes (' -> '') in PowerShell -Command or rejects Unicode smart quotes only inside QuoteState::None while ignoring them inside quoted states, enabling command injection and policy bypass.", "Pass dynamic inputs via $env:ARG or UTF-16LE Base64 -EncodedCommand, and reject Unicode smart quotes unconditionally before branching on QuoteState.", "high", 8.8, []string{"ASI02", "ASI05"}, []string{"CWE-78", "CWE-116"}},
	"TRICUT-BRIDGE-003":  {"Browser Automation Bridge Incomplete Protocol Blocklist (Missing file:) or Unfiltered BiDi/CDP Forwarding", "Browser bridge maintains a scheme denylist (javascript:/chrome:/about:) that omits file:, or forwards raw caller-supplied WebDriver BiDi/CDP method names without a method allowlist.", "Enforce a strict http:/https: scheme allowlist (or block file: across all tab/CDP guards) and restrict BiDi/CDP passthrough to an explicit tab-scoped method allowlist.", "high", 8.5, []string{"ASI02", "ASI05"}, []string{"CWE-863", "CWE-749"}},
	"TRICUT-BRIDGE-004":  {"Interactive PTY / tmux send-keys Command Injection Without -l or Control-Byte Filtering", "Coding-agent runner passes dynamic prompt/command strings into an interactive shell via tmux send-keys without -l literal mode and without rejecting ASCII control characters (0x00-0x1F, 0x7F).", "Launch tools directly via argv in tmux new-session -- <bin> <args...> (or pass prompts via 0600 temp file/stdin) and reject ASCII control bytes.", "high", 8.8, []string{"ASI02", "ASI05"}, []string{"CWE-78"}},
	"TRICUT-BRIDGE-005":  {"Browser-Agent Subframe Policy Exemption, DNR ^https?:// WebSocket Gap, or file:// Initiator Bypass", "Browser extension DNR regexFilter anchors to ^https?:// while listing websocket/webtransport, navigation/HITL gates exempt cross-origin subframes (<iframe>/OOPIF), or file:// loaders omit request.initiator scheme validation.", "Use ^(?:https?|wss?):// in DNR rules, enforce URL and HITL policies across all frames (main + child OOPIFs), and reject file:// subresources when initiator is not file://.", "high", 8.2, []string{"ASI01", "ASI02", "ASI09"}, []string{"CWE-863", "CWE-346", "CWE-200"}},
	"TRICUT-SANDBOX-001": {"Custom Python AST Sandbox Missing Dunder Attribute & Builtin Introspection Guards", "Custom Python AST interpreter evaluates ast.Attribute via getattr without rejecting _-prefixed dunder attributes or exposes getattr/setattr/type/vars/globals in safe builtins.", "Reject all _-prefixed attributes in ast.Attribute evaluation, strip introspection builtins, or isolate untrusted execution in an OS container/microVM.", "high", 8.8, []string{"ASI05"}, []string{"CWE-94", "CWE-693"}},
	"TRICUT-SANDBOX-002": {"Unsandboxed JVM Script Engine (Nashorn / GraalVM Polyglot) Enables OS RCE", "JVM workflow engine evaluates dynamic scripts with GraalVM allowAllAccess(true)/HostAccess.ALL or Nashorn/JSR-223 without ClassFilter and --no-java restrictions.", "Set allowAllAccess(false), disable HostAccess/IO/Process creation on GraalVM, enforce ClassFilter + --no-java on Nashorn, or isolate scripts in a container/microVM.", "critical", 9.9, []string{"ASI05"}, []string{"CWE-94", "CWE-693"}},
	"TRICUT-SANDBOX-003": {"Unrestricted Deno Child Process (--allow-all / -A) Inside Code-Evaluation Service", "HTTP/FaaS code-execution runner launches a child Deno process with --allow-all or -A on dynamic user scripts, defeating sandbox permission boundaries.", "Remove --allow-all/-A flags, deny run/env/net/write permissions, and execute untrusted code inside a read-only network-isolated sandbox container.", "critical", 9.9, []string{"ASI05"}, []string{"CWE-250", "CWE-693"}},
	"TRICUT-SANDBOX-004": {"Client-Controlled Sandbox Container Privilege Escalation Overrides (privileged / CAP_SYS_ADMIN / unconfined)", "Sandbox creation API reads caller-controlled request fields (platform/extensions) and injects privileged=true, CAP_SYS_ADMIN, seccomp/apparmor=unconfined, MaskedPaths=[], or /dev/kvm without an operator opt-in flag.", "Gate privileged runtime profiles and capability overrides behind explicit server-side operator config booleans (default false) and pinned image-digest allowlists.", "critical", 9.6, []string{"ASI05"}, []string{"CWE-250", "CWE-269"}},
	"TRICUT-SANDBOX-005": {"Caller-Controlled trust_remote_code=True Forwarded to Model Loader Without Server Opt-In Gate", "AI serving or fine-tuning backend forwards caller-supplied trust_remote_code=True directly into HuggingFace from_pretrained() without an explicit server-side opt-in environment variable.", "Reject trust_remote_code=True by default and gate behind an explicit server-side operator env var (ALLOW_TRUST_REMOTE_CODE=true) plus admin authentication.", "critical", 9.4, []string{"ASI05"}, []string{"CWE-94", "CWE-502"}},
	"TRICUT-XSS-001":     {"Unsanitized Markdown/HTML Rendering or VS Code MarkdownString.isTrusted = true on Model Output", "Passing untrusted model output into VS Code MarkdownString with isTrusted=true or unsanitized HTML sinks enables arbitrary command-URI or script execution.", "Set isTrusted=false (or narrow { enabledCommands: [...] } allowlists) and sanitize HTML output strictly.", "high", 8.8, []string{"ASI01", "ASI05"}, []string{"CWE-94", "CWE-79"}},
	"TRICUT-XSS-002":     {"Markdown Code-Fence Breakout in HITL Approval / Tool-Parameter HTML Renderer", "Interpolating unescaped JSON.stringify(...) into a triple-backtick Markdown fence rendered via dangerouslySetInnerHTML/v-html lets tool arguments break out and spoof approval dialogs even with DOMPurify.", "Render untrusted JSON tool parameters as plain escaped text inside <pre><code> instead of Markdown HTML.", "high", 7.5, []string{"ASI01", "ASI09"}, []string{"CWE-79", "CWE-116"}},
	"TRICUT-XSS-003":     {"Browser Extension HITL Approval Overlay in Open Shadow DOM Without event.isTrusted", "Content script mounts a confirmation/approval overlay in an open Shadow DOM without verifying event.isTrusted, letting untrusted page JS traverse shadowRoot and auto-approve.", "Mount security overlays in mode:'closed' ShadowRoot (or isolated extension UI) and reject synthetic clicks where !event.isTrusted.", "high", 7.4, []string{"ASI09"}, []string{"CWE-284", "CWE-345"}},
	"TRICUT-CIAGENT-001": {"CI-Agent Lethal Trifecta: pull_request_target Invoking Privileged AI Coding Agent", "Workflow invokes an AI coding agent under pull_request_target with secrets, write permissions, or untrusted PR head checkout and no maintainer/same-repo gate.", "Replace pull_request_target with pull_request or gate strictly on same-repo/maintainer author_association, drop write permissions, and never checkout untrusted head refs with secrets.", "critical", 9.3, []string{"ASI01", "ASI03", "ASI05"}, []string{"CWE-732", "CWE-94"}},
	"TRICUT-CIAGENT-002": {"Unauthenticated External Issue/Comment Event Triggering Secret-Bearing CI AI Agent", "External issue/comment/review trigger feeds untrusted PR or thread data into a secret-bearing AI agent without verifying maintainer author_association.", "Enforce an explicit OWNER/MEMBER/COLLABORATOR author_association guard before invoking any secret-bearing CI AI agent step.", "high", 8.2, []string{"ASI01", "ASI03"}, []string{"CWE-732"}},
	"TRICUT-RAG-001":     {"Unauthenticated Vector Database Exposure (Qdrant/Chroma/Milvus/Weaviate)", "Exposing vector stores without API-key/RBAC auth allows embedding poisoning and enterprise KB theft.", "Bind vector DB ports to 127.0.0.1 and enforce API-key/RBAC authentication.", "high", 8.6, []string{"ASI06", "ASI01"}, []string{"CWE-306"}},
	"TRICUT-GUARD-001":   {"Autonomous Agent Loop Omits Iteration / Recursion Bound", "Unbounded AgentExecutor/Crew loops risk denial-of-wallet and runaway cascading side effects.", "Set explicit max_iterations, max_iter, max_turns, or recursion_limit bounds.", "medium", 5.8, []string{"ASI08", "ASI10"}, []string{"CWE-835"}},
	"TRICUT-SQUAT-001":   {"MCP Tool / Server Name Squatting or Homoglyph Spoofing", "Impostor tool names mimicking canonical MCP tools hijack LLM tool selection.", "Verify MCP publisher identity and pin tool hashes via `tricut lock --sign`.", "high", 8.1, []string{"ASI04", "ASI01"}, []string{"CWE-290"}},
	"TRICUT-RT-015":      {"ANSI Terminal Escape / Line-Jumping Control Sequence", "Terminal CSI/OSC escapes or bare CR sequences hide malicious instructions during review.", "Strip all ANSI control sequences with `tricut proxy` (enabled by default).", "high", 7.5, []string{"ASI01", "ASI04"}, []string{"CWE-116"}},
	"TRICUT-RT-016":      {"Runtime TOFU Mid-Session MCP Rug-Pull Mutation", "An MCP server silently mutated a tool definition mid-session after initial approval.", "Quarantine the server and audit its changelog before re-authorizing.", "critical", 9.1, []string{"ASI04"}, []string{"CWE-494"}},
	"TRICUT-RT-017":      {"GTFOBins / Tool Argument-Injection Attack (CVE-2026-25130)", "Dangerous CLI flags (-exec, --upload-pack, ProxyCommand) smuggled into tool arguments.", "Block argument injection at runtime via `tricut proxy` and pass strict argv lists.", "critical", 9.0, []string{"ASI02", "ASI05"}, []string{"CWE-88"}},
	"TRICUT-RT-018":      {"Indirect Prompt-Injection Directive Inside Tool Response", "Untrusted data returned by a tool call embedded system-override instructions.", "Quarantine injected lines before entering LLM context via `tricut proxy`.", "high", 8.4, []string{"ASI01"}, []string{"CWE-74"}},
	"TRICUT-RT-019":      {"Active Canary Honey-Token Tripwire Triggered", "An AI agent accessed or attempted to exfiltrate a planted Tricut decoy canary token, providing 0.0% FPR proof of active exploitation.", "Quarantine the compromised agent session immediately, audit tool history, and rotate any reachable credentials.", "critical", 9.8, []string{"ASI03", "ASI01"}, []string{"CWE-200"}},
	"TRICUT-RT-020":      {"Zero-Secret Credential Broker Boundary Violation", "An opaque tricut://secret/<NAME> credential handle was unregistered or routed toward a non-allowlisted outbound host.", "Bind credential handles strictly to allowlisted API domains via `tricut proxy --secret-broker` so agents never hold raw secrets.", "critical", 9.1, []string{"ASI03", "ASI02"}, []string{"CWE-522"}},
	"TRICUT-RT-021":      {"Intent Alignment / Goal-Hijacking Drift", "An autonomous tool invocation (mutating, shell execution, or outbound comms) contradicted the user's original read-only or local task intent.", "Pin user task intent via `tricut proxy --intent` or `tricut/setIntent` to block indirect prompt-injection goal hijacking.", "high", 8.0, []string{"ASI01", "ASI10"}, []string{"CWE-863"}},
	"TRICUT-RT-022":      {"Dual-Label IFC Secret Smuggling / Unauthorized Recipient or Domain", "Confidential session data (raw, Base64, Hex, URL-encoded, reversed, or 6-word prose shingles) was routed to an outbound sink or an unapproved recipient/domain.", "Restrict outbound targets with `--allow-recipients` / `--allow-domains` or `--policy-file` and keep IFC enabled (default).", "critical", 9.4, []string{"ASI03", "ASI02"}, []string{"CWE-200"}},
	"TRICUT-RT-023":      {"Slow-Drip Chunked Exfiltration or DNS Subdomain Steganography Burst", "Sequential small outbound fragments or high-entropy subdomain labels reassembled into sensitive data across multiple tool calls.", "Keep Tricut's stateful slow-drip guard enabled and isolate sensitive tools behind least-privilege `--policy-file` scopes.", "critical", 9.1, []string{"ASI03", "ASI01"}, []string{"CWE-200"}},
	"TRICUT-RT-024":      {"Least-Privilege Policy Allowlist or Workspace Confinement Violation", "An MCP tool call was outside the synthesized least-privilege `allowed_tools` allowlist or attempted to access a path escaping `allowed_workspaces`.", "Synthesize and dry-run least-privilege policies from clean daily logs via `tricut policy-gen --from-audit <log> --simulate-audit <log> -o .tricut/policy.yaml`, then enforce with `--policy-file`.", "high", 8.2, []string{"ASI02", "ASI05"}, []string{"CWE-284"}},
}

// ExplainRule looks up any Tricut YAML rule or built-in deep analyzer / runtime rule by ID (or prefix).
func ExplainRule(ruleID string, lang i18n.Lang) (RuleExplanation, bool, error) {
	query := strings.ToUpper(strings.TrimSpace(ruleID))
	if query == "" {
		return RuleExplanation{}, false, fmt.Errorf("rule_id is required")
	}
	eng, err := LoadRuleEngine("")
	if err != nil {
		return RuleExplanation{}, false, err
	}
	for _, r := range eng.Rules() {
		if strings.ToUpper(r.ID) == query || strings.HasPrefix(strings.ToUpper(r.ID), query) {
			atlas := nonNilStrings(compliance.MITREATLASTags(r.Info.OWASPASI))
			return RuleExplanation{
				ID:            r.ID,
				Title:         i18n.Pick(lang, r.Info.Name, r.Info.NameZH),
				TitleZH:       r.Info.NameZH,
				Severity:      r.Info.Severity,
				CVSS:          r.Info.CVSS,
				CVE:           nonNilStrings(r.Info.CVE),
				OWASPASI:      nonNilStrings(r.Info.OWASPASI),
				MITREATLAS:    atlas,
				CWE:           nonNilStrings(r.Info.CWE),
				AutoFixID:     r.Remediation.AutoFixID,
				Description:   strings.TrimSpace(i18n.Pick(lang, r.Info.Description, r.Info.DescriptionZH)),
				DescriptionZH: strings.TrimSpace(r.Info.DescriptionZH),
				Remediation:   strings.TrimSpace(i18n.Pick(lang, r.Remediation.Summary, r.Remediation.SummaryZH)),
				RemediationZH: strings.TrimSpace(r.Remediation.SummaryZH),
				FromYAML:      true,
			}, true, nil
		}
	}
	if info, ok := builtinExplainCatalog[query]; ok {
		atlas := nonNilStrings(compliance.MITREATLASTags(info.asi))
		return RuleExplanation{
			ID:          query,
			Title:       info.title,
			Severity:    info.severity,
			CVSS:        info.cvss,
			CVE:         []string{},
			OWASPASI:    nonNilStrings(info.asi),
			MITREATLAS:  atlas,
			CWE:         nonNilStrings(info.cwe),
			Description: info.desc,
			Remediation: info.rem,
			FromYAML:    false,
		}, true, nil
	}
	return RuleExplanation{}, false, nil
}

func nonNilStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}
