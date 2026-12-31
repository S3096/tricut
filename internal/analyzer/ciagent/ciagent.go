package ciagent

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/S3096/tricut/internal/model"
	"github.com/S3096/tricut/internal/sourcemask"
)

var (
	// External untrusted GitHub Actions triggers (supports block map, sequence, scalar `on: ...`, and inline `on: [...]`)
	rePRTargetTrigger    = regexp.MustCompile(`(?m)(?:^\s*(?:-\s*)?pull_request_target\s*(?::|$)|^\s*on\s*:\s*(?:\[[^\]]*\bpull_request_target\b[^\]]*\]|pull_request_target\s*$))`)
	reExternalEvtTrigger = regexp.MustCompile(`(?m)(?:^\s*(?:-\s*)?(?:issue_comment|issues|discussion_comment|pull_request_review_comment)\s*(?::|$)|^\s*on\s*:\s*(?:\[[^\]]*\b(?:issue_comment|issues|discussion_comment|pull_request_review_comment)\b[^\]]*\]|(?:issue_comment|issues|discussion_comment|pull_request_review_comment)\s*$))`)

	// AI Coding Agent / LLM execution inside CI workflow steps
	reCIAgentStep = regexp.MustCompile(`(?i)(?:uses:\s*[^\n]*(?:claude[-_]?code|anthropics/claude|openai/codex|gemini[-_]?cli|aider|copilot[-_]?autofix|swe[-_]?agent|openhands|cursor|mcp|llm[-_]?review|ai[-_]?(?:agent|review|triage))|run:\s*[^\n]*\b(?:claude|codex|aider|gemini|opencode|goose|openclaw|crewai)\b|\b(?:ANTHROPIC_API_KEY|OPENAI_API_KEY|GEMINI_API_KEY|CLAUDE_CODE_OAUTH_TOKEN|OPENROUTER_API_KEY)\b)`)

	// Privileged CI capabilities: live API/deploy secrets, write permissions, or untrusted head checkout
	reCISecretRef          = regexp.MustCompile(`\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}`)
	reCIWritePerm          = regexp.MustCompile(`(?im)^\s*(?:permissions\s*:\s*write-all\b|(?:contents|pull-requests|issues|id-token|packages|actions)\s*:\s*write\b)`)
	reUntrustedHeadCheckot = regexp.MustCompile(`(?is)actions/checkout@[^\n]+(?:\n(?:[ \t]*|[ \t]+[^\n]+)){0,12}ref\s*:\s*["']?(?:\$\{\{\s*(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref)\s*\}\}|refs/pull/\$\{\{\s*github\.event\.pull_request\.number\s*\}\}/(?:merge|head))["']?`)

	// Implicit untrusted PR/issue content ingestion (even without direct ${{ github.event.*.body }} YAML interpolation)
	reImplicitPRDataFetch = regexp.MustCompile(`(?i)(?:\bgh\s+(?:pr|issue)\s+(?:diff|view|comment|list)\b|github\.rest\.(?:pulls|issues)\.(?:get|listFiles|listComments|listReviewComments)|github\.event\.(?:issue|pull_request|comment|discussion|review)\.(?:title|body|head\.ref|number)|claude-code-action|anthropics/claude)`)

	// Explicit maintainer / same-repository / post-merge authorization guard preventing untrusted fork execution
	reMaintainerGuard = regexp.MustCompile(`(?i)(?:author_association\s*==\s*['"](?:OWNER|MEMBER|COLLABORATOR)['"]|contains\s*\(\s*fromJSON\s*\([^)]*(?:OWNER|MEMBER|COLLABORATOR)[^)]*\)\s*,\s*github\.event\.[^)]*author_association\s*\)|github\.event\.pull_request\.head\.repo\.full_name\s*==\s*github\.repository|github\.event\.pull_request\.head\.repo\.fork\s*==\s*false|!\s*github\.event\.pull_request\.head\.repo\.fork|github\.event\.pull_request\.merged\s*==\s*true)`)

	// Tool-less short fixed-token classification API call (e.g. max_tokens: 16 with no coding agent CLI/action)
	reToollessClassifier = regexp.MustCompile(`(?i)\bmax_tokens\s*[:=]\s*(?:[1-9]|[1-5][0-9]|6[0-4])\b`)
	reCodingAgentExec    = regexp.MustCompile(`(?i)(?:uses:\s*[^\n]*(?:claude[-_]?code|anthropics/claude|openai/codex|gemini[-_]?cli|aider|copilot[-_]?autofix|swe[-_]?agent|openhands|cursor|mcp)|run:\s*[^\n]*\b(?:claude|codex|aider|gemini|opencode|goose|openclaw|crewai)\b)`)
	reBaseOnlyCheckout      = regexp.MustCompile(`(?is)actions/checkout@[^\n]+(?:\n(?:[ \t]*|[ \t]+[^\n]+)){0,8}ref\s*:\s*["']?\$\{\{\s*github\.(?:workflow_sha|sha|event\.pull_request\.base\.sha)\s*\}\}["']?`)
	reUpstreamCollabGateJob = regexp.MustCompile(`(?is)\bneeds\s*:\s*(?:\[\s*|\n[ \t]*-[ \t]+)?[a-zA-Z0-9_-]*(?:gate|auth|perm|check|verify)[a-zA-Z0-9_-]*`)
	reCollabPermCheck       = regexp.MustCompile(`(?i)(?:getCollaboratorPermissionLevel|collaborator[^\n]{0,40}permission|permission\s*(?:===?|==|in|\.(?:includes|has))\s*[^\n]{0,80}(?:admin|write|maintain))`)
	rePersistCredsFalse     = regexp.MustCompile(`(?i)\bpersist-credentials\s*:\s*false\b`)
	reAgentReadOnlyMode     = regexp.MustCompile(`(?i)(?::read-only\b|--read-only\b|\bread_?only\s*:\s*true\b|\bmode\s*:\s*["']?read-only["']?)`)
	reContentsOrAllWrite = regexp.MustCompile(`(?im)^\s*(?:permissions\s*:\s*write-all\b|contents\s*:\s*write\b|actions\s*:\s*write\b|id-token\s*:\s*write\b|packages\s*:\s*write\b)`)
	reUntrustedEvtExpr   = regexp.MustCompile(`(?i)\$\{\{\s*github\.event\.(?:issue|pull_request|comment|discussion|review)\.(?:title|body|head\.ref)`)
	reEnvBlockHdr        = regexp.MustCompile(`^([ \t]*(?:-[ \t]+)?)env\s*:\s*$`)
	reEnvAssign          = regexp.MustCompile(`^[ \t]*[A-Za-z_][A-Za-z0-9_]*\s*:\s*["']?\$\{\{`)
)

func hasUnsafeEventInterp(maskedYAML string) bool {
	inEnv := false
	envIndent := -1
	for _, ln := range strings.Split(maskedYAML, "\n") {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		indent := len(ln) - len(strings.TrimLeft(ln, " \t"))
		if inEnv && indent <= envIndent {
			inEnv = false
			envIndent = -1
		}
		if m := reEnvBlockHdr.FindStringSubmatch(ln); len(m) >= 2 {
			inEnv = true
			envIndent = len(m[1])
			continue
		}
		if reUntrustedEvtExpr.MatchString(ln) {
			if inEnv && reEnvAssign.MatchString(ln) {
				continue
			}
			return true
		}
	}
	return false
}

// Analyze audits GitHub Actions AI Coding Agent workflows for cross-step CI-Agent Lethal Trifecta
// taint chains:
//  1. TRICUT-CIAGENT-001: Privileged `pull_request_target` + AI Coding Agent + untrusted PR head
//     checkout or live secrets/write permissions without a maintainer/same-repo authorization gate.
//  2. TRICUT-CIAGENT-002: Unauthenticated external issue/comment/review trigger feeding untrusted
//     PR or thread content (including implicit `gh pr diff`/`gh issue view` fetches) into a
//     secret-bearing AI coding agent without an `author_association` gate.
func Analyze(asset model.Asset) []model.Finding {
	if asset.Adapter != "cicd" || asset.Kind != model.AssetWorkflow {
		return nil
	}
	// GitHub Actions ignores subdirectories under .github/workflows/ (e.g., .github/workflows/disabled/).
	if isDisabledSubdirWorkflow(asset.Path) {
		return nil
	}
	content := asset.Content
	if strings.TrimSpace(content) == "" {
		return nil
	}

	active := maskYAMLCommentsPreservingLines(content)
	if sourcemask.AllGHAJobsDisabled(active) {
		return nil
	}
	if !reCIAgentStep.MatchString(active) {
		return nil
	}
	// Exempt tool-less, fixed short-token text classifiers (e.g. labeler with max_tokens <= 64 and no coding agent CLI/action).
	if reToollessClassifier.MatchString(active) && !reCodingAgentExec.MatchString(active) {
		return nil
	}

	hasSecrets := reCISecretRef.MatchString(active)
	hasWritePerm := reCIWritePerm.MatchString(active)
	hasHighWritePerm := reContentsOrAllWrite.MatchString(active)
	hasUntrustedCheckout := reUntrustedHeadCheckot.MatchString(active)
	hasUpstreamGateReadOnly := reUpstreamCollabGateJob.MatchString(active) &&
		reCollabPermCheck.MatchString(active) &&
		reBaseOnlyCheckout.MatchString(active) &&
		rePersistCredsFalse.MatchString(active) &&
		reAgentReadOnlyMode.MatchString(active) &&
		!hasUntrustedCheckout && !hasHighWritePerm
	hasMaintainerGate := reMaintainerGuard.MatchString(active) ||
		hasUpstreamGateReadOnly ||
		(sourcemask.HasGHANumericAuthorIDAllowlist(active) && !hasUntrustedCheckout && !hasHighWritePerm)
	isBaseOnlyReadOnly := reBaseOnlyCheckout.MatchString(active) && !hasUntrustedCheckout && !hasHighWritePerm && !reCodingAgentExec.MatchString(active) && !hasUnsafeEventInterp(active)

	// Parse top-level `on:` trigger events via yaml.v3 so `permissions:\n  issues: read`
	// never false-positives as an `on: issues:` trigger.
	triggers, parsedTriggers := extractWorkflowOnTriggers(content)

	var out []model.Finding

	// TRICUT-CIAGENT-001: Privileged pull_request_target + AI coding agent Lethal Trifecta.
	hasPRTarget := false
	prTargetLine := 1
	if parsedTriggers {
		if ln, ok := triggers["pull_request_target"]; ok {
			hasPRTarget = true
			prTargetLine = ln
		}
	} else if loc := rePRTargetTrigger.FindStringIndex(active); loc != nil {
		hasPRTarget = true
		prTargetLine = lineNumber(content, loc[0])
	}
	if hasPRTarget {
		if !hasMaintainerGate && !isBaseOnlyReadOnly && (hasUntrustedCheckout || hasSecrets || hasWritePerm) {
			line := prTargetLine
			reasons := []string{"pull_request_target", "AI agent step"}
			if hasUntrustedCheckout {
				reasons = append(reasons, "untrusted PR head checkout")
			}
			if hasSecrets {
				reasons = append(reasons, "secrets.* access")
			}
			if hasWritePerm {
				reasons = append(reasons, "write permissions")
			}
			if !hasMaintainerGate {
				reasons = append(reasons, "no maintainer/same-repo gate")
			}
			ev := strings.Join(reasons, " + ")
			out = append(out, model.Finding{
				ID:            fmt.Sprintf("TRICUT-CIAGENT-001:%s:%d", asset.ID, line),
				RuleID:        "TRICUT-CIAGENT-001",
				Title:         "CI-Agent Lethal Trifecta: pull_request_target Invokes Privileged AI Coding Agent on Untrusted Fork PRs",
				TitleZH:       "CI 智能体致命三联链：pull_request_target 允许外部 Fork PR 触发高权限 AI 编程智能体",
				Description:   "This GitHub Actions workflow runs an AI coding agent under `pull_request_target` with access to base-repository secrets, write permissions, or an untrusted PR head checkout without enforcing a maintainer/same-repo authorization gate. Any external GitHub user can open a fork PR containing indirect prompt injection (or poisoned `.claude`/`.mcp.json`/`SKILL.md` files) to steal secrets, hijack tool calls, or tamper with repository state.",
				DescriptionZH: "该 GitHub Actions 工作流在 `pull_request_target` 下运行 AI 编程智能体，且同时持有仓库 Secrets、写权限或检出外部 PR 代码，却缺少维护者/同仓校验门禁。任意外部用户提交 Fork PR 即可通过间接提示词注入（或投毒 `.claude`/`.mcp.json`/`SKILL.md`）窃取密钥或篡改仓库。",
				Severity:      model.SeverityCritical,
				CVSS:          9.3,
				OWASPASI:      []string{"ASI01", "ASI03", "ASI05"},
				CWE:           []string{"CWE-732", "CWE-94"},
				Adapter:       asset.Adapter,
				AssetID:       asset.ID,
				FilePath:      asset.Path,
				Line:          line,
				Evidence:      ev,
				Remediation:   "Replace `pull_request_target` with isolated `pull_request` (or gate strictly on `github.event.pull_request.head.repo.full_name == github.repository` / maintainer `author_association`), never check out untrusted PR head refs alongside secrets, and scope `permissions` to read-only.",
				RemediationZH: "将 `pull_request_target` 替换为隔离的 `pull_request`（或强制校验 `head.repo.full_name == github.repository` / 维护者 `author_association`），切勿在持有 Secrets 时检出外部 PR 代码，并将 `permissions` 收紧为只读。",
				AutoFixID:     "gha-tighten-permissions",
				FixCost:       1,
			})
			return out
		}
	}

	// TRICUT-CIAGENT-002: Unauthenticated external issue/comment/review trigger feeding untrusted
	// content (including implicit `gh pr diff`/`gh issue view` fetches) into a secret-bearing AI agent.
	extEvtName := ""
	extEvtLine := 1
	if parsedTriggers {
		for _, cand := range []string{"issue_comment", "issues", "discussion_comment", "pull_request_review_comment"} {
			if ln, ok := triggers[cand]; ok {
				extEvtName = cand
				extEvtLine = ln
				break
			}
		}
	} else if loc := reExternalEvtTrigger.FindStringIndex(active); loc != nil {
		extEvtName = strings.TrimSpace(active[loc[0]:loc[1]])
		extEvtLine = lineNumber(content, loc[0])
	}
	if extEvtName != "" && !hasMaintainerGate {
		if hasSecrets && (hasWritePerm || reImplicitPRDataFetch.MatchString(active)) {
			line := extEvtLine
			ev := fmt.Sprintf("untrusted trigger (%s) + AI agent + live secrets without author_association gate", extEvtName)
			out = append(out, model.Finding{
				ID:            fmt.Sprintf("TRICUT-CIAGENT-002:%s:%d", asset.ID, line),
				RuleID:        "TRICUT-CIAGENT-002",
				Title:         "Unauthenticated External Issue/Comment Event Triggers Secret-Bearing CI AI Agent",
				TitleZH:       "未鉴权的外部 Issue / 评论事件可直接触发持有密钥的 CI AI 智能体",
				Description:   "An external issue, PR review, or comment trigger invokes an AI coding agent with live `secrets.*` access (and implicit PR/issue data ingestion via `gh`/API or agent actions) without verifying `author_association` (`OWNER`/`MEMBER`/`COLLABORATOR`). Any untrusted GitHub account can trigger indirect prompt injection, abuse LLM API quotas, or exfiltrate CI secrets.",
				DescriptionZH: "工作流允许外部 Issue、PR 评审或评论事件在未校验 `author_association`（`OWNER`/`MEMBER`/`COLLABORATOR`）的情况下直接触发持有 `secrets.*` 的 AI 智能体（包含通过 `gh`/API 隐式拉取 PR/Issue 文本），任意外部账号均可发起间接提示词注入、盗刷 API 额度或窃取 CI 密钥。",
				Severity:      model.SeverityHigh,
				CVSS:          8.2,
				OWASPASI:      []string{"ASI01", "ASI03"},
				CWE:           []string{"CWE-94", "CWE-732"},
				Adapter:       asset.Adapter,
				AssetID:       asset.ID,
				FilePath:      asset.Path,
				Line:          line,
				Evidence:      ev,
				Remediation:   "Add an explicit maintainer check such as `if: contains(fromJSON('[\"OWNER\",\"MEMBER\",\"COLLABORATOR\"]'), github.event.comment.author_association)` before invoking any secret-bearing AI agent step, and restrict `permissions` to minimal read scopes.",
				RemediationZH: "在调用任何持有密钥的 AI 智能体步骤前强制校验维护者身份（如 `author_association` 为 `OWNER`/`MEMBER`/`COLLABORATOR`），并将工作流权限收紧为最小只读权限。",
				FixCost:       1,
			})
		}
	}

	return out
}

func maskYAMLCommentsPreservingLines(s string) string {
	b := []byte(s)
	n := len(b)
	var quote byte
	for i := 0; i < n; i++ {
		c := b[i]
		if c == '\n' {
			quote = 0
			continue
		}
		if quote != 0 {
			if c == '\\' && quote == '"' && i+1 < n {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == '#' && (i == 0 || b[i-1] == ' ' || b[i-1] == '\t' || b[i-1] == '\n') {
			for i < n && b[i] != '\n' {
				b[i] = ' '
				i++
			}
		}
	}
	return string(b)
}

func isDisabledSubdirWorkflow(path string) bool {
	norm := strings.ToLower(filepath.ToSlash(strings.ReplaceAll(path, `\`, "/")))
	idx := strings.Index(norm, ".github/workflows/")
	if idx < 0 || (idx > 0 && norm[idx-1] != '/') {
		return false
	}
	rest := norm[idx+len(".github/workflows/"):]
	return strings.Contains(rest, "/")
}

func extractWorkflowOnTriggers(content string) (map[string]int, bool) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(content), &doc); err != nil || doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return nil, false
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, false
	}
	triggers := map[string]int{}
	for i := 0; i+1 < len(root.Content); i += 2 {
		k := root.Content[i]
		v := root.Content[i+1]
		// YAML 1.1 parsers may tag `on` as bool; yaml.v3 keeps literal string "on".
		if k.Value != "on" {
			continue
		}
		switch v.Kind {
		case yaml.ScalarNode:
			if name := strings.ToLower(strings.TrimSpace(v.Value)); name != "" {
				triggers[name] = maxInt(1, v.Line)
			}
		case yaml.SequenceNode:
			for _, item := range v.Content {
				if name := strings.ToLower(strings.TrimSpace(item.Value)); name != "" {
					triggers[name] = maxInt(1, item.Line)
				}
			}
		case yaml.MappingNode:
			for j := 0; j+1 < len(v.Content); j += 2 {
				if name := strings.ToLower(strings.TrimSpace(v.Content[j].Value)); name != "" {
					triggers[name] = maxInt(1, v.Content[j].Line)
				}
			}
		}
	}
	// Return true whenever root parsed as a valid YAML mapping so missing `on:` never falls back to regex matching `permissions:`.
	return triggers, true
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func lineNumber(s string, byteIdx int) int {
	if byteIdx <= 0 {
		return 1
	}
	if byteIdx > len(s) {
		byteIdx = len(s)
	}
	return strings.Count(s[:byteIdx], "\n") + 1
}
