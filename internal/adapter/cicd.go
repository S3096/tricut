package adapter

import (
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

// CICDAdapter inspects GitHub Actions workflows (.github/workflows/*.yml) that invoke
// AI coding agents or interpolate untrusted issue/PR payloads, plus skill bundle package.json files.
type CICDAdapter struct{}

func (CICDAdapter) Name() string { return "cicd" }

var (
	reAIActionHint         = regexp.MustCompile(`(?i)(?:uses:\s*[^\n]*(?:claude|anthropic|openai|gemini|codex|copilot|cursor|aider|openclaw|mcp|llm|ai[-_]agent)|run:[^\n]*(?:\b(?:claude|codex|gemini|aider|openclaw|opencode|goose)\b|mcp-server)|\b(?:anthropic|openai|gemini|claude|copilot)[-_](?:api[-_]?key|token)\b|github\.event\.(?:issue|pull_request|comment|discussion|review)\.(?:title|body|head\.ref)|pull_request_target)`)
	reStrictAIAgentHint    = regexp.MustCompile(`(?i)(?:uses:\s*[^\n]*(?:claude|anthropic|openai|gemini|codex|copilot|cursor|aider|openclaw|mcp|llm|ai[-_]agent)|run:[^\n]*(?:\b(?:claude|codex|gemini|aider|openclaw|opencode|goose)\b|mcp-server)|\b(?:anthropic|openai|gemini|claude|copilot)[-_](?:api[-_]?key|token)\b)`)
	reUntrustedEventField  = regexp.MustCompile(`(?i)github\.event\.(?:issue|pull_request|comment|discussion|review)\.(?:title|body|head\.ref)`)
	reCICDMaintainerGate    = regexp.MustCompile(`(?i)(?:author_association\s*==\s*['"](?:OWNER|MEMBER|COLLABORATOR)['"]|contains\s*\(\s*fromJSON\s*\([^)]*(?:OWNER|MEMBER|COLLABORATOR)[^)]*\)\s*,\s*github\.event\.[^)]*author_association\s*\)|github\.event\.pull_request\.head\.repo\.full_name\s*==\s*github\.repository|github\.event\.pull_request\.head\.repo\.fork\s*==\s*false|!\s*github\.event\.pull_request\.head\.repo\.fork|github\.event\.pull_request\.merged\s*==\s*true)`)
	reCICDUpstreamGateNeeds = regexp.MustCompile(`(?is)\bneeds\s*:\s*(?:\[\s*|\n[ \t]*-[ \t]+)?[a-z0-9_-]*(?:gate|auth|perm|check|verify)[a-z0-9_-]*`)
	reCICDCollabPermCheck   = regexp.MustCompile(`(?i)(?:getCollaboratorPermissionLevel|collaborator[^\n]{0,40}permission|permission\s*(?:===?|==|in|\.(?:includes|has))\s*[^\n]{0,80}(?:admin|write|maintain))`)
	reCICDPersistFalse      = regexp.MustCompile(`(?i)\bpersist-credentials\s*:\s*false\b`)
	reCICDReadOnlyAgent     = regexp.MustCompile(`(?i)(?::read-only\b|--read-only\b|\bread_?only\s*:\s*true\b|\bmode\s*:\s*["']?read-only["']?)`)
	reCICDPRTargetActive   = regexp.MustCompile(`(?m)(?:^\s*(?:-\s*)?pull_request_target\s*(?::|$)|^\s*on\s*:\s*(?:\[[^\]]*\bpull_request_target\b[^\]]*\]|pull_request_target\s*$))`)
	reCICDWriteRiskPerm    = regexp.MustCompile(`(?im)^\s*(?:permissions\s*:\s*write-all\b|contents\s*:\s*write\b|actions\s*:\s*write\b|id-token\s*:\s*write\b|packages\s*:\s*write\b)`)
	reCICDAnyWritePerm     = regexp.MustCompile(`(?im)^\s*(?:permissions\s*:\s*write-all\b|[a-z-]+\s*:\s*write\b)`)
	reCICDUntrustedHeadRef = regexp.MustCompile(`(?is)actions/checkout@[^\n]+(?:\n(?:[ \t]*|[ \t]+[^\n]+)){0,12}ref\s*:\s*["']?(?:\$\{\{\s*(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref)\s*\}\}|refs/pull/\$\{\{\s*github\.event\.pull_request\.number\s*\}\}/(?:merge|head))["']?`)
	reYAMLEnvBlockStart    = regexp.MustCompile(`^([ \t]*(?:-[ \t]+)?)env\s*:\s*$`)
	reYAMLEnvKeyAssign     = regexp.MustCompile(`^[ \t]*[A-Za-z_][A-Za-z0-9_]*\s*:\s*["']?\$\{\{`)
)

// MaskYAMLComments strips YAML `#` comments while preserving exact newlines and quoted strings.
func MaskYAMLComments(s string) string {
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

// HasUnsafeEventInterpolation returns true if masked YAML interpolates untrusted github.event.*
// fields outside a safe YAML `env:` key-value assignment block (handles Markdown `#` in prompts,
// `PROMPT="Title:${{...}}"`, and lowercase `env:` keys accurately).
func HasUnsafeEventInterpolation(maskedYAML string) bool {
	lines := strings.Split(maskedYAML, "\n")
	inEnvBlock := false
	envIndent := -1
	for _, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		if trimmed == "" {
			continue
		}
		indent := len(ln) - len(strings.TrimLeft(ln, " \t"))
		if inEnvBlock && indent <= envIndent {
			inEnvBlock = false
			envIndent = -1
		}
		if m := reYAMLEnvBlockStart.FindStringSubmatch(ln); len(m) >= 2 {
			inEnvBlock = true
			envIndent = len(m[1])
			continue
		}
		if reUntrustedEventField.MatchString(ln) {
			if inEnvBlock && reYAMLEnvKeyAssign.MatchString(ln) {
				continue
			}
			return true
		}
	}
	return false
}

// IsSafeNonAIWorkflow returns true for benign non-AI GitHub Actions workflows that safely pass
// PR metadata via `env:` or run narrow-permission `pull_request_target` linters without head checkout.
func IsSafeNonAIWorkflow(content string) bool {
	masked := MaskYAMLComments(content)
	if reStrictAIAgentHint.MatchString(masked) {
		return false
	}
	hasPRTarget := reCICDPRTargetActive.MatchString(masked)
	hasUnsafeInterp := HasUnsafeEventInterpolation(masked)
	hasUntrustedCheckout := reCICDUntrustedHeadRef.MatchString(masked)
	hasHighWritePerm := reCICDWriteRiskPerm.MatchString(masked)

	// 1. Read-only pull_request workflow passing github.event.* strictly through env: (or safe non-AI action with: inputs).
	if !hasPRTarget && !reCICDAnyWritePerm.MatchString(masked) && (!hasUnsafeInterp || !strings.Contains(strings.ToLower(masked), "run:")) {
		return true
	}
	// 2. Narrow-permission pull_request_target workflow (e.g., PR title linter or base-branch notifier) with
	// no write-all/contents:write, no untrusted PR head checkout, and no direct shell/prompt interpolation.
	if hasPRTarget && !hasHighWritePerm && !hasUntrustedCheckout && !hasUnsafeInterp {
		return true
	}
	return false
}

func (a CICDAdapter) Discover(ctx Context) ([]model.Asset, error) {
	var assets []model.Asset

	for _, repo := range ctx.RepoDirs {
		_ = WalkFiltered(repo, func(path, rel string, d fs.DirEntry) error {
			if d.IsDir() {
				return nil
			}
			lowerRel := strings.ToLower(rel)

			// 1. GitHub Actions AI workflows (GitHub Actions only executes direct children of .github/workflows/,
			// ignoring subdirectories such as .github/workflows/disabled/ or .github/workflows/archive/).
			if isDirectWorkflowRel(lowerRel) &&
				(strings.HasSuffix(lowerRel, ".yml") || strings.HasSuffix(lowerRel, ".yaml")) {
				content, hash, ok := ReadTextFile(path)
				if !ok {
					return nil
				}
				lower := strings.ToLower(content)
				masked := MaskYAMLComments(content)
				if !reAIActionHint.MatchString(masked) || IsSafeNonAIWorkflow(content) {
					return nil
				}
				capSet := map[model.Capability]bool{}
				hasUpstreamGateReadOnly := reCICDUpstreamGateNeeds.MatchString(masked) &&
					reCICDCollabPermCheck.MatchString(masked) &&
					reCICDPersistFalse.MatchString(masked) &&
					reCICDReadOnlyAgent.MatchString(masked) &&
					!reCICDUntrustedHeadRef.MatchString(masked) &&
					!reCICDWriteRiskPerm.MatchString(masked)
				hasMaintainerGate := reCICDMaintainerGate.MatchString(masked) || hasUpstreamGateReadOnly
				hasUntrustedPayload := HasUnsafeEventInterpolation(masked)
				hasUngatedPRTarget := reCICDPRTargetActive.MatchString(masked) && !hasMaintainerGate
				if hasUntrustedPayload || hasUngatedPRTarget {
					capSet[model.CapUntrustedInput] = true
					capSet[model.CapCodeExec] = true
				}
				if strings.Contains(lower, "secrets.") || strings.Contains(lower, "github_token") || strings.Contains(lower, "write-all") {
					capSet[model.CapPrivateData] = true
				}
				if strings.Contains(lower, "curl ") || strings.Contains(lower, "git push") || strings.Contains(lower, "write-all") {
					capSet[model.CapExfiltration] = true
					capSet[model.CapCodeExec] = true
				}

				assets = append(assets, model.Asset{
					ID:           SafeID("cicd", rel),
					Kind:         model.AssetWorkflow,
					Adapter:      a.Name(),
					Name:         rel,
					Path:         path,
					Scope:        "repo",
					TrustLevel:   model.TrustProject,
					Capabilities: sortedCaps(capSet),
					RawHash:      hash,
					Content:      content,
					Metadata:     map[string]any{"engine": "github-actions"},
				})
				return nil
			}

			// 2. Skill / MCP bundle package.json (for postinstall lifecycle supply-chain audit)
			if d.Name() == "package.json" && (strings.Contains(lowerRel, "skill") || strings.Contains(lowerRel, "mcp") || strings.Contains(lowerRel, "plugin")) {
				content, hash, ok := ReadTextFile(path)
				if !ok {
					return nil
				}
				assets = append(assets, model.Asset{
					ID:           SafeID("skillpkg", rel),
					Kind:         model.AssetSkill,
					Adapter:      a.Name(),
					Name:         filepath.Base(filepath.Dir(path)) + "/package.json",
					Path:         path,
					Scope:        "repo",
					TrustLevel:   model.TrustUntrusted,
					Capabilities: InferSkillCapabilities(content),
					RawHash:      hash,
					Content:      content,
				})
			}
			return nil
		})
	}
	return assets, nil
}

func isDirectWorkflowRel(lowerRel string) bool {
	norm := strings.ReplaceAll(lowerRel, `\`, "/")
	var rest string
	if strings.HasPrefix(norm, ".github/workflows/") {
		rest = strings.TrimPrefix(norm, ".github/workflows/")
	} else if idx := strings.Index(norm, "/.github/workflows/"); idx >= 0 {
		rest = norm[idx+len("/.github/workflows/"):]
	} else {
		return false
	}
	return rest != "" && !strings.Contains(rest, "/")
}

