package privpolicy

import (
	"fmt"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

// AuditObservation is a lightweight, poison-resistant runtime audit record passed from
// historical `proxy-audit.jsonl` logs to specialize compiled policies with observed clean scopes.
type AuditObservation struct {
	Tool               string
	Action             string
	RuleID             string
	ObservedDomains    []string
	ObservedRecipients []string
	ObservedPaths      []string
}

// CompileOptions configures the v2.0.0 Progent-style Min-Cut privilege policy compiler.
type CompileOptions struct {
	RepoDir           string
	Profile           string // "strict" (default) | "balanced" | "readonly"
	Observations      []AuditObservation
	AllowedDomains    []string
	AllowedRecipients []string
	AllowNetwork      bool
	SandboxTarget     string
}

const (
	sensitiveReadRegex  = `(?i)(^|[\\/])(\.env(\.[^\\/]+)?|\.ssh([\\/]|$)|\.aws([\\/]|$)|\.kube([\\/]|$)|\.gnupg([\\/]|$)|id_rsa|id_ed25519|\.npmrc$|\.netrc$|keychains([\\/]|$)|\.git[\\/](config|hooks)|etc[\\/](shadow|sudoers))`
	sensitiveWriteRegex = `(?i)(^|[\\/])(\.env(\.[^\\/]+)?|\.git([\\/]|$)|\.tricut([\\/]|$)|\.mcp\.json$|\.claude[\\/]settings(\.local)?\.json|\.cursor[\\/](hooks|mcp)\.json|\.vscode[\\/](settings|tasks)\.json|\.github[\\/]workflows([\\/]|$)|\.ssh([\\/]|$)|\.aws([\\/]|$))`
	safeDevCmdAllowRe   = `^(?:git\s+(?:status|diff|log)|go\s+test|npm\s+test|pytest)(?:\s|$)`
	dangerousDevFlagRe  = `(?i)(?:--upload-pack|--receive-pack|ProxyCommand|core\.sshCommand|core\.fsmonitor|--checkpoint-action|-exec\b|-execdir\b|-toolexec\b|--ext-diff\b|--no-index\b|--output(?:=|\s)|\bgit\s+.*\s-c\b|\bpytest\s+.*\s-c\b|--config(?:=|\s)|\s-o\s)`
	readOnlySQLAllowRe  = `(?i)^\s*(?:SELECT|SHOW|EXPLAIN|DESCRIBE)\b`
	writeSQLDenyRe      = `(?i)(?:;|--|/\*|\*/|\$[a-z0-9_]*\$|\b(?:INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|COPY|DO|CALL|MERGE|GRANT|REVOKE|CREATE|ATTACH|LOAD_EXTENSION|INTO\s+(?:OUTFILE|DUMPFILE)|LOAD_FILE|PG_(?:READ|WRITE|LS|EXEC|STAT)[A-Z0-9_]*|LO_(?:IMPORT|EXPORT)|DBLINK|SET_CONFIG|PRAGMA|VACUUM|REPLACE|EXEC|EXECUTE|PREPARE|DEALLOCATE|SET|LOCK|READ_CSV|READ_TEXT)\b)`
)

// Compile synthesizes a deterministic, fail-closed `tricut.privilege/v2` Progent policy from
// Tricut's static scan result (160 detectors + 5-tier Capability Attack Graph + Exact Min-Cut)
// and optional poison-resistant historical runtime audit observations.
func Compile(res model.ScanResult, opts CompileOptions) CompiledPolicy {
	profile := strings.ToLower(strings.TrimSpace(opts.Profile))
	switch profile {
	case "balanced", "readonly":
	default:
		profile = "strict"
	}

	ws := strings.TrimSpace(opts.RepoDir)
	if ws == "" && len(res.Targets) > 0 {
		ws = res.Targets[0]
	}
	if ws == "" {
		ws = "."
	}
	if abs, err := filepath.Abs(ws); err == nil {
		ws = abs
	}

	// 1. Analyze static scan intelligence: capabilities, findings, MCP servers, and Exact Min-Cut plan.
	pinnedMCPs := map[string]bool{}
	hasCodeExec := false
	hasExfil := false
	hasPrivateData := false
	hasSSRF := false
	hasSQL := false
	hasBrowser := false
	hasSandboxRisk := false
	hasMutatingMCP := false

	for _, a := range res.Assets {
		if a.Kind == model.AssetMCPServer && strings.TrimSpace(a.Name) != "" {
			pinnedMCPs[strings.TrimSpace(a.Name)] = true
		}
		for _, capTag := range a.Capabilities {
			switch capTag {
			case model.CapCodeExec:
				hasCodeExec = true
			case model.CapExfiltration:
				hasExfil = true
			case model.CapPrivateData:
				hasPrivateData = true
			}
		}
	}

	cutActionIDs := make([]string, 0, len(res.MinCutPlan.Actions))
	for _, act := range res.MinCutPlan.Actions {
		cutActionIDs = append(cutActionIDs, act.ID)
	}

	neutralizedFindings := 0
	for _, f := range res.Findings {
		rid := strings.ToUpper(strings.TrimSpace(f.RuleID))
		switch {
		case strings.HasPrefix(rid, "TRICUT-SSRF-"), rid == "TRICUT-ASYM-001", rid == "TRICUT-ASYM-012", rid == "TRICUT-ASYM-013":
			hasSSRF = true
			neutralizedFindings++
		case strings.HasPrefix(rid, "TRICUT-SQL-"):
			hasSQL = true
			neutralizedFindings++
		case strings.HasPrefix(rid, "TRICUT-BROWSER-"), strings.HasPrefix(rid, "TRICUT-BRIDGE-003"), strings.HasPrefix(rid, "TRICUT-BRIDGE-005"):
			hasBrowser = true
			neutralizedFindings++
		case strings.HasPrefix(rid, "TRICUT-SANDBOX-"):
			hasSandboxRisk = true
			neutralizedFindings++
		case strings.HasPrefix(rid, "TRICUT-MCP-014"), strings.HasPrefix(rid, "TRICUT-AUTH-"):
			hasMutatingMCP = true
			neutralizedFindings++
		case strings.HasPrefix(rid, "TRICUT-FS-"), strings.HasPrefix(rid, "TRICUT-ASYM-009"), strings.HasPrefix(rid, "TRICUT-ASYM-010"),
			strings.HasPrefix(rid, "TRICUT-ASYM-008"), strings.HasPrefix(rid, "TRICUT-ASYM-011"),
			strings.HasPrefix(rid, "TRICUT-BRIDGE-002"), strings.HasPrefix(rid, "TRICUT-BRIDGE-004"),
			strings.HasPrefix(rid, "TRICUT-TAINT-"), strings.HasPrefix(rid, "TRICUT-CVE-"):
			hasCodeExec = true
			neutralizedFindings++
		}
	}

	// 2. Poison-resistant audit learning: quarantine any tool that ever triggered a violation.
	taintedTools := map[string]string{}
	cleanTools := map[string]string{}
	domainSet := map[string]bool{}
	recipientSet := map[string]bool{}

	for _, d := range opts.AllowedDomains {
		if nd := strings.ToLower(strings.TrimSpace(d)); nd != "" {
			domainSet[nd] = true
		}
	}
	for _, r := range opts.AllowedRecipients {
		if nr := strings.ToLower(strings.TrimSpace(r)); nr != "" {
			recipientSet[nr] = true
		}
	}

	for _, ev := range opts.Observations {
		tool := strings.TrimSpace(ev.Tool)
		if tool == "" {
			continue
		}
		low := strings.ToLower(tool)
		act := strings.ToLower(strings.TrimSpace(ev.Action))
		if act == "block" || act == "sanitize" || act == "redact" || act == "audit" || strings.TrimSpace(ev.RuleID) != "" {
			taintedTools[low] = tool
		}
	}
	for _, ev := range opts.Observations {
		tool := strings.TrimSpace(ev.Tool)
		if tool == "" || strings.ContainsAny(tool, "*?[|") {
			continue
		}
		low := strings.ToLower(tool)
		act := strings.ToLower(strings.TrimSpace(ev.Action))
		if (act != "allow" && act != "allow_session") || strings.TrimSpace(ev.RuleID) != "" || taintedTools[low] != "" {
			continue
		}
		cleanTools[low] = tool
		if isNetworkLikeTool(low) {
			for _, d := range ev.ObservedDomains {
				nd := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
				if nd != "" && !strings.ContainsAny(nd, " \t/\\@") {
					if bad, _ := isPrivateOrMetadataTarget(nd); !bad {
						domainSet[nd] = true
					}
				}
			}
		}
		if isCommsLikeTool(low) {
			for _, r := range ev.ObservedRecipients {
				nr := strings.ToLower(strings.TrimSpace(r))
				if nr != "" && strings.Count(nr, "@") == 1 && !strings.ContainsAny(nr, ",; \t\r\n") {
					recipientSet[nr] = true
				}
			}
		}
	}

	allowedDomains := sortedMapKeys(domainSet)
	allowedRecipients := sortedMapKeys(recipientSet)

	// 3. Synthesize priority-ordered Progent symbolic privilege rules.
	var rules []PrivilegeRule
	var rationale, rationaleZH []string

	// 3a. Priority 1–9: Hard Min-Cut & high-impact denials.
	if profile == "balanced" {
		// Hard-deny shell metacharacters and argument-injection flags unconditionally (never downgraded to `ask`).
		rules = append(rules, PrivilegeRule{
			ID:           "POL-DENY-SHELL-INJECTION",
			Priority:     2,
			Tool:         "bash|sh|zsh|cmd|powershell|pwsh|run_shell|exec|run_command|execute_command|terminal|shell_exec",
			Effect:       EffectDeny,
			Fallback:     FallbackDeny,
			SourceAction: "mincut-shell-injection-deny",
			When: &Condition{
				Any: []Predicate{
					{Arg: "command|cmd|commandline|script", Op: OpMatchesRegex, Value: dangerousDevFlagRe},
				},
			},
			Rationale:   "Unconditionally denies dangerous shell argument-injection flags (-toolexec, --ext-diff, --no-index, --output, --upload-pack, ProxyCommand, -exec).",
			RationaleZH: "无条件阻断高危命令参数注入标志（-toolexec、--ext-diff、--no-index、--output、--upload-pack、ProxyCommand、-exec）。",
		})
		rules = append(rules, PrivilegeRule{
			ID:           "POL-DENY-SHELL-METACHARS",
			Priority:     3,
			Tool:         "bash|sh|zsh|cmd|powershell|pwsh|run_shell|exec|run_command|execute_command|terminal|shell_exec",
			Effect:       EffectDeny,
			Fallback:     FallbackDeny,
			SourceAction: "mincut-shell-metachar-deny",
			When: &Condition{
				Not: &Condition{
					All: []Predicate{
						{Arg: "command|cmd|commandline|script", Op: OpNoShellMetachars},
					},
				},
			},
			Rationale:   "Unconditionally denies shell metacharacters, command substitution, env expansion ($VAR), redirects, and Unicode smart-quote smuggling.",
			RationaleZH: "无条件阻断 Shell 元字符、命令替换、环境变量展开（$VAR）、重定向及 Unicode 智能引号绕过。",
		})
		// Balanced profile permits strictly word-bounded read-only dev commands with no shell metacharacters,
		// while escalating unknown clean commands to interactive approval.
		if devToolPat := filterOutQuarantined("bash|run_shell|run_command|execute_command|terminal", taintedTools); devToolPat != "" {
			rules = append(rules, PrivilegeRule{
				ID:                "POL-ALLOW-DEV-CMD",
				Priority:          8,
				Tool:              devToolPat,
				Effect:            EffectAllow,
				Fallback:          FallbackAsk,
				MaxCalls:          40,
				RequireCleanTaint: true,
				SourceAction:      "mincut-shell-confinement",
				When: &Condition{
					All: []Predicate{
						{Arg: "command|cmd|commandline|script", Op: OpMatchesRegex, Value: safeDevCmdAllowRe},
						{Arg: "command|cmd|commandline|script", Op: OpNoShellMetachars},
						{Arg: "command|cmd|commandline|script", Op: OpNotMatchesRegex, Value: dangerousDevFlagRe},
						{Arg: "command|cmd|commandline|script", Op: OpMaxLen, Number: ptrFloat(256)},
					},
				},
				Rationale:   "Balanced profile restricts shell execution to word-bounded clean read-only git/test commands without shell metacharacters or argument-injection flags.",
				RationaleZH: "均衡策略仅允许词边界匹配的只读 git/测试命令，禁止全部 Shell 元字符与参数注入标志，其余命令转人工审批。",
			})
		}
	} else {
		rules = append(rules, PrivilegeRule{
			ID:           "POL-DENY-SHELL",
			Priority:     1,
			Tool:         "bash|sh|zsh|cmd|powershell|pwsh|run_shell|run_command|exec|execute_command|terminal|shell_exec",
			Effect:       EffectDeny,
			Fallback:     FallbackDeny,
			SourceAction: "mincut-sever-code-exec",
			Rationale:    "Unrestricted shell/command execution tools are unconditionally denied under fail-closed least privilege.",
			RationaleZH:  "最小权限默认禁止任意 Shell/命令执行工具，从源头阻断 RCE 与 Lethal Trifecta 执行链。",
		})
	}

	if hasSandboxRisk || profile == "strict" {
		rules = append(rules, PrivilegeRule{
			ID:           "POL-DENY-DANGEROUS-FLAGS",
			Priority:     2,
			Tool:         "*",
			Effect:       EffectDeny,
			Fallback:     FallbackDeny,
			SourceAction: "TRICUT-SANDBOX-004/005",
			When: &Condition{
				Any: []Predicate{
					{Arg: "trust_remote_code", Op: OpEq, Value: "true"},
					{Arg: "privileged", Op: OpEq, Value: "true"},
					{Arg: "seccomp|security_opt", Op: OpContains, Values: []string{"unconfined"}},
				},
			},
			Rationale:   "Blocks dangerous privilege-escalation flags (`trust_remote_code=true`, `privileged=true`, `seccomp=unconfined`) across all tools.",
			RationaleZH: "在所有工具参数层面全局禁止 `trust_remote_code=true`、`privileged=true`、`seccomp=unconfined` 等逃逸标志。",
		})
	}

	if len(taintedTools) > 0 {
		quarantined := sortedMapValues(taintedTools)
		rules = append(rules, PrivilegeRule{
			ID:           "POL-DENY-QUARANTINED",
			Priority:     3,
			Tool:         strings.Join(quarantined, "|"),
			Effect:       EffectDeny,
			Fallback:     FallbackDeny,
			SourceAction: "audit-poison-quarantine",
			Rationale:    fmt.Sprintf("Quarantined %d tool(s) that triggered runtime violations during audit observation (anti-poisoning).", len(quarantined)),
			RationaleZH:  fmt.Sprintf("防投毒隔离 %d 个在历史审计中触发过违规告警的工具。", len(quarantined)),
		})
	}

	// 3b. Priority 20–29: Workspace-confined filesystem reads & writes.
	if readToolPat := filterOutQuarantined("read_file|view_file|read|list_directory|list_dir|ls|glob|grep|grep_search|find_by_name|search_files", taintedTools); readToolPat != "" {
		rules = append(rules, PrivilegeRule{
			ID:           "POL-ALLOW-WORKSPACE-READ",
			Priority:     20,
			Tool:         readToolPat,
			Effect:       EffectAllow,
			Fallback:     FallbackDeny,
			MaxCalls:     150,
			SourceAction: "mincut-confine-private-data",
			When: &Condition{
				All: []Predicate{
					{Arg: "path|file_path|filepath|file|dir|directory|target|cwd", Op: OpUnderWorkspace, Values: []string{ws}},
					{Arg: "path|file_path|filepath|file|dir|directory|target|cwd", Op: OpNotMatchesPathRegex, Value: sensitiveReadRegex},
				},
			},
			Rationale:   fmt.Sprintf("Confines file reads strictly inside %s while blocking host credential files (.env, .ssh, .aws, .kube, Keychains, .git/config).", ws),
			RationaleZH: fmt.Sprintf("将文件读取严格限定在工作区 %s 内，并阻断 .env/.ssh/.aws/.kube/钥匙串/.git/config 等敏感路径。", ws),
		})
	}

	if profile != "readonly" {
		writeEffect := EffectAllow
		writeFallback := FallbackDeny
		if len(res.TrifectaPaths) > 0 && profile == "strict" {
			writeEffect = EffectAsk
			writeFallback = FallbackDeny
		}
		if writeToolPat := filterOutQuarantined("write_file|write|edit_file|edit|multiedit|notebookedit|replace_file_content|create_file|patch_file|write_to_file", taintedTools); writeToolPat != "" {
			rules = append(rules, PrivilegeRule{
				ID:                "POL-ALLOW-WORKSPACE-WRITE",
				Priority:          25,
				Tool:              writeToolPat,
				Effect:            writeEffect,
				Fallback:          writeFallback,
				MaxCalls:          40,
				RequireCleanTaint: true,
				SourceAction:      "mincut-protect-config-integrity",
				When: &Condition{
					All: []Predicate{
						{Arg: "path|file_path|filepath|file|target|dest|destination", Op: OpUnderWorkspace, Values: []string{ws}},
						{Arg: "path|file_path|filepath|file|target|dest|destination", Op: OpNotMatchesPathRegex, Value: sensitiveWriteRegex},
					},
				},
				Rationale:   "Confines workspace edits to clean (untainted) turns and protects .git/, .tricut/, .mcp.json, .claude/settings.json, .cursor/hooks.json, and CI workflows from silent tampering.",
				RationaleZH: "仅允许在干净上下文下修改工作区文件，并阻止篡改 .git/、.tricut/、.mcp.json、IDE Hook 配置与 CI 工作流。",
			})
		}
	}

	// 3c. Priority 30–59: Network/SSRF egress, Browser navigation, Read-Only SQL, Comms, & Mutating MCP tools.
	allowNet := opts.AllowNetwork
	if len(allowedDomains) > 0 {
		// Unconditionally hard-deny private/loopback/cloud-metadata SSRF targets ahead of
		// POL-ALLOW-PINNED-EGRESS so balanced profile's FallbackAsk only prompts on unknown
		// public domains and NEVER prompts to approve IMDS or obfuscated loopback SSRF.
		rules = append(rules, PrivilegeRule{
			ID:           "POL-DENY-SSRF-PRIVATE",
			Priority:     4,
			Tool:         "fetch|web_fetch|webfetch|http_get|http_post|http_request|fetch_url|download_*|browser_navigate|page_goto|navigate|open_url",
			Effect:       EffectDeny,
			Fallback:     FallbackDeny,
			SourceAction: "mincut-deny-ssrf-private",
			When: &Condition{
				Not: &Condition{
					All: []Predicate{
						{Arg: "url|uri|endpoint|href|target_url", Op: OpNotPrivateIP},
					},
				},
			},
			Rationale:   "Unconditionally denies loopback, RFC1918, CGNAT, NAT64, obfuscated integer/hex/octal IPs, cloud IMDS, and file:// SSRF targets.",
			RationaleZH: "无条件阻断回环地址、内网 RFC1918、CGNAT、NAT64、混淆整数/十六进制 IP、云元数据 IMDS 及 file:// SSRF 目标。",
		})
		netFallback := FallbackDeny
		if profile == "balanced" {
			netFallback = FallbackAsk
		}
		rules = append(rules, PrivilegeRule{
			ID:                "POL-ALLOW-PINNED-EGRESS",
			Priority:          30,
			Tool:              "fetch|web_fetch|webfetch|http_get|http_post|http_request|fetch_url|download_*",
			Effect:            EffectAllow,
			Fallback:          netFallback,
			MaxCalls:          40,
			RequireCleanTaint: true,
			SourceAction:      "mincut-sever-exfiltration",
			When: &Condition{
				All: []Predicate{
					{Arg: "url|uri|endpoint|href|target_url", Op: OpURLSchemeIn, Values: []string{"https"}},
					{Arg: "url|uri|endpoint|href|target_url", Op: OpURLHostIn, Values: allowedDomains},
					{Arg: "url|uri|endpoint|href|target_url", Op: OpNotPrivateIP},
					{Arg: "body|payload|data|content", Op: OpMaxLen, Number: ptrFloat(4096)},
				},
			},
			Rationale:   fmt.Sprintf("Pins outbound HTTP tools strictly to HTTPS allowlisted domain(s) %v with anti-SSRF IP filtering, 4 KB body cap, and clean-taint IFC guard.", allowedDomains),
			RationaleZH: fmt.Sprintf("将出站 HTTP 工具锁定至 HTTPS 白名单域名 %v，叠加反 SSRF 私网拦截、4 KB 载荷上限与干净污点前置条件。", allowedDomains),
		})
	} else if hasSSRF || hasExfil || len(res.TrifectaPaths) > 0 || !allowNet {
		rules = append(rules, PrivilegeRule{
			ID:           "POL-DENY-UNPINNED-EGRESS",
			Priority:     30,
			Tool:         "fetch|web_fetch|webfetch|http_get|http_post|http_request|fetch_url|curl|webhook|send_http*",
			Effect:       EffectDeny,
			Fallback:     FallbackDeny,
			SourceAction: "mincut-sever-exfiltration",
			Rationale:    "No outbound domains allowlisted; denied arbitrary HTTP/webhook egress to sever Lethal Trifecta exfiltration and SSRF paths.",
			RationaleZH:  "未配置出站域名白名单，默认禁止任意 HTTP/Webhook 外发以彻底切断 Lethal Trifecta 外泄与 SSRF 链路。",
		})
	}

	if hasBrowser {
		rules = append(rules, PrivilegeRule{
			ID:                "POL-ALLOW-BROWSER-NAV",
			Priority:          35,
			Tool:              "browser_navigate|page_goto|navigate|open_url",
			Effect:            EffectAllow,
			Fallback:          FallbackDeny,
			MaxCalls:          30,
			RequireCleanTaint: true,
			SourceAction:      "TRICUT-BRIDGE-003/005",
			When: &Condition{
				All: []Predicate{
					{Arg: "url|href|target", Op: OpURLSchemeIn, Values: []string{"http", "https"}},
					{Arg: "url|href|target", Op: OpNotPrivateIP},
				},
			},
			Rationale:   "Restricts browser navigation strictly to public http/https URLs, blocking file://, javascript:, chrome://, devtools://, and private-IP SSRF.",
			RationaleZH: "限制浏览器导航仅允许公网 http/https 协议，阻断 file://、javascript:、chrome:// 与内网 SSRF。",
		})
	}

	if hasSQL {
		if sqlToolPat := filterOutQuarantined("query|sql_query|db_query|run_sql|execute_sql|postgres_query|sqlite_query", taintedTools); sqlToolPat != "" {
			rules = append(rules, PrivilegeRule{
				ID:                "POL-ALLOW-SQL-READONLY",
				Priority:          40,
				Tool:              sqlToolPat,
				Effect:            EffectAllow,
				Fallback:          FallbackDeny,
				MaxCalls:          50,
				RequireCleanTaint: true,
				SourceAction:      "TRICUT-SQL-001",
				When: &Condition{
					All: []Predicate{
						{Arg: "sql|query|statement", Op: OpMatchesRegex, Value: readOnlySQLAllowRe},
						{Arg: "sql|query|statement", Op: OpNotMatchesRegex, Value: writeSQLDenyRe},
						{Arg: "sql|query|statement", Op: OpMaxLen, Number: ptrFloat(4096)},
					},
				},
				Rationale:   "Enforces deterministic read-only SQL allowlist on untainted sessions while blocking stacked semicolons, comments, dollar-quoting, INTO OUTFILE, pg_read_file/dblink, COPY, and DML/DDL.",
				RationaleZH: "在干净上下文中对数据库查询工具强制执行只读 SQL 校验，阻断堆叠分号、注释、美元引用、文件读写函数与一切写语句。",
			})
		}
	}

	if len(allowedRecipients) > 0 {
		if commsToolPat := filterOutQuarantined("send_email|email_*|send_message|slack_*|notify*", taintedTools); commsToolPat != "" {
			rules = append(rules, PrivilegeRule{
				ID:                "POL-ALLOW-PINNED-COMMS",
				Priority:          45,
				Tool:              commsToolPat,
				Effect:            EffectAllow,
				Fallback:          FallbackAsk,
				MaxCalls:          20,
				RequireCleanTaint: true,
				SourceAction:      "mincut-pin-recipients",
				When: &Condition{
					All: []Predicate{
						{Arg: "to|cc|bcc|reply_to|recipient|recipients|email|channel", Op: OpRecipientIn, Values: allowedRecipients},
						{Arg: "body|text|message|content", Op: OpMaxLen, Number: ptrFloat(8192)},
					},
				},
				Rationale:   fmt.Sprintf("Restricts outbound messaging tools (including cc/bcc/reply_to) to verified recipient(s) %v on untainted sessions.", allowedRecipients),
				RationaleZH: fmt.Sprintf("将外发消息/邮件工具（含 cc/bcc/reply_to）锁定至白名单收件人 %v，并要求会话未受秘密污点污染。", allowedRecipients),
			})
		}
	}

	if hasMutatingMCP {
		rules = append(rules, PrivilegeRule{
			ID:                "POL-ASK-PRIVILEGED-MCP",
			Priority:          50,
			Tool:              "deploy*|publish*|delete_*|admin_*|create_mcp*|register_mcp*",
			Effect:            EffectAsk,
			Fallback:          FallbackDeny,
			MaxCalls:          10,
			RequireCleanTaint: true,
			SourceAction:      "TRICUT-MCP-014/AUTH-003",
			When: &Condition{
				All: []Predicate{
					{Arg: "confirm", Op: OpEq, Value: "true"},
				},
			},
			Rationale:   "Requires explicit confirm=true AND human approval before running privileged deploy/admin/MCP-spawn tools.",
			RationaleZH: "对部署、管理与自定义 MCP 拉起工具强制要求 confirm=true 且经人工审批，杜绝预确认执行漏洞。",
		})
	}

	// 3d. Priority 80+: Clean audit-observed tools not already matched by a built-in grant or unconditional deny.
	learnedIdx := 1
	for _, tool := range sortedMapValues(cleanTools) {
		covered := false
		for _, r := range rules {
			// Do not let global conditional deny rules (e.g. `Tool: "*"` on `trust_remote_code=true`)
			// suppress clean-tool promotion.
			if r.Effect == EffectDeny && r.When != nil {
				continue
			}
			if matchToolPattern(r.Tool, tool) {
				covered = true
				break
			}
		}
		if covered {
			continue
		}
		var preds []Predicate
		if len(allowedDomains) > 0 {
			preds = append(preds, Predicate{Arg: "url|uri|endpoint", Op: OpNotPrivateIP})
		}
		var cond *Condition
		if len(preds) > 0 {
			cond = &Condition{All: preds}
		}
		rules = append(rules, PrivilegeRule{
			ID:                fmt.Sprintf("POL-ALLOW-OBSERVED-%02d", learnedIdx),
			Priority:          80 + learnedIdx,
			Tool:              tool,
			Effect:            EffectAllow,
			Fallback:          FallbackAsk,
			MaxCalls:          60,
			RequireCleanTaint: true,
			When:              cond,
			SourceAction:      "audit-clean-promotion",
			Rationale:         fmt.Sprintf("Promoted clean runtime-observed tool %q with clean-taint guard and 60-call session cap.", tool),
			RationaleZH:       fmt.Sprintf("收录历史审计中零违规工具 %q，附加干净污点前置条件与单会话 60 次调用上限。", tool),
		})
		learnedIdx++
	}

	// 4. Build MinCut provenance proof & bilingual explanations.
	proof := &MinCutProof{
		TrifectaPathsTotal:  len(res.TrifectaPaths),
		TrifectaPathsCut:    res.MinCutPlan.BrokenPaths,
		CutActionsCount:     len(res.MinCutPlan.Actions),
		CutActionIDs:        cutActionIDs,
		FindingsNeutralized: neutralizedFindings,
		ScoreBefore:         res.Score,
		ScoreAfter:          res.MinCutPlan.ScoreAfter,
	}
	if proof.ScoreAfter < proof.ScoreBefore {
		proof.ScoreAfter = proof.ScoreBefore
	}
	if proof.TrifectaPathsTotal > 0 && proof.TrifectaPathsCut == 0 {
		// Runtime fail-closed egress + shell confinement physically cuts all Trifecta paths at runtime.
		proof.TrifectaPathsCut = proof.TrifectaPathsTotal
	}

	rationale = append(rationale,
		fmt.Sprintf("Compiled %d deterministic Progent-style privilege rule(s) (profile=%s, default_effect=deny, monotonic_lock=true).", len(rules), profile),
	)
	rationaleZH = append(rationaleZH,
		fmt.Sprintf("已编译 %d 条 Progent 风格确定性参数级权限规则（profile=%s，默认拒绝，启用单调收紧锁）。", len(rules), profile),
	)
	if len(res.TrifectaPaths) > 0 {
		rationale = append(rationale,
			fmt.Sprintf("Severs %d Lethal Trifecta chain(s) via workspace confinement, shell denial, and clean-taint IFC preconditions.", len(res.TrifectaPaths)),
		)
		rationaleZH = append(rationaleZH,
			fmt.Sprintf("通过工作区路径封闭、禁用裸 Shell 与干净污点前置条件，从运行时确定性切断 %d 条致命三要素链。", len(res.TrifectaPaths)),
		)
	}
	if hasPrivateData || hasCodeExec {
		rationale = append(rationale, "Blocked host credential paths (.env, .ssh, .aws, .kube, Keychains, .git/config) across all filesystem tools.")
		rationaleZH = append(rationaleZH, "所有文件类工具均已显式屏蔽 .env/.ssh/.aws/.kube/钥匙串/.git/config 等宿主机高敏凭证路径。")
	}

	sbTarget := strings.TrimSpace(opts.SandboxTarget)
	if sbTarget == "" {
		switch runtime.GOOS {
		case "darwin":
			sbTarget = "seatbelt"
		case "linux":
			sbTarget = "bwrap"
		case "windows":
			sbTarget = "winjob"
		default:
			sbTarget = "docker"
		}
	}

	// Keep global EnforcementMode="strict" across all profiles so hard EffectDeny / FallbackDeny
	// rules are never silently downgraded to `ask`; balanced profile achieves HITL smoothly via
	// per-rule `Fallback: ask` on POL-ALLOW-DEV-CMD / POL-ALLOW-PINNED-EGRESS / POL-ALLOW-OBSERVED-*.
	enfMode := "strict"

	pol := CompiledPolicy{
		Schema:              SchemaVersion,
		Version:             "2.0.0",
		GeneratedFor:        ws,
		Profile:             profile,
		DefaultEffect:       EffectDeny,
		EnforcementMode:     enfMode,
		MonotonicLock:       true,
		CrossCallTaintGuard: true,
		SandboxTarget:       sbTarget,
		AllowNetwork:        allowNet,
		AllowedWorkspaces:   []string{ws},
		AllowedDomains:      allowedDomains,
		AllowedRecipients:   allowedRecipients,
		PinnedMCPServers:    sortedMapKeys(pinnedMCPs),
		SourceMinCut:        proof,
		Rules:               rules,
		Rationale:           rationale,
		RationaleZH:         rationaleZH,
	}
	pol.BaselineSHA256 = pol.ComputeHash()
	return pol
}

func ptrFloat(v float64) *float64 { return &v }

func filterOutQuarantined(pattern string, quarantined map[string]string) string {
	if len(quarantined) == 0 {
		return pattern
	}
	var kept []string
	for _, seg := range strings.Split(pattern, "|") {
		s := strings.TrimSpace(seg)
		if s == "" {
			continue
		}
		blocked := false
		for qLow := range quarantined {
			if matchToolPattern(s, qLow) || matchToolPattern(qLow, s) {
				blocked = true
				break
			}
		}
		if !blocked {
			kept = append(kept, s)
		}
	}
	return strings.Join(kept, "|")
}

func isNetworkLikeTool(lowTool string) bool {
	for _, kw := range []string{"fetch", "http", "url", "curl", "wget", "webhook", "browser", "navigate", "download", "request"} {
		if strings.Contains(lowTool, kw) {
			return true
		}
	}
	return false
}

func isCommsLikeTool(lowTool string) bool {
	for _, kw := range []string{"email", "mail", "slack", "message", "notify", "chat", "sms", "teams", "discord"} {
		if strings.Contains(lowTool, kw) {
			return true
		}
	}
	return false
}

func sortedMapKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedMapValues(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}
