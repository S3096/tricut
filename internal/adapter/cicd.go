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
	reUntrustedEventField  = regexp.MustCompile(`(?i)github\.event\.(?:issue|pull_request|comment|discussion|review)\.(?:title|body|head\.ref)`)
	reCICDMaintainerGate   = regexp.MustCompile(`(?i)(?:author_association\s*==\s*['"](?:OWNER|MEMBER|COLLABORATOR)['"]|contains\s*\(\s*fromJSON\s*\([^)]*(?:OWNER|MEMBER|COLLABORATOR)[^)]*\)\s*,\s*github\.event\.[^)]*author_association\s*\)|github\.event\.pull_request\.head\.repo\.full_name\s*==\s*github\.repository|github\.event\.pull_request\.head\.repo\.fork\s*==\s*false|!\s*github\.event\.pull_request\.head\.repo\.fork|github\.event\.pull_request\.merged\s*==\s*true)`)
	reCICDPRTargetActive   = regexp.MustCompile(`(?m)(?:^\s*(?:-\s*)?pull_request_target\s*(?::|$)|^\s*on\s*:\s*(?:\[[^\]]*\bpull_request_target\b[^\]]*\]|pull_request_target\s*$))`)
)

func (a CICDAdapter) Discover(ctx Context) ([]model.Asset, error) {
	var assets []model.Asset

	for _, repo := range ctx.RepoDirs {
		_ = WalkFiltered(repo, func(path, rel string, d fs.DirEntry) error {
			if d.IsDir() {
				return nil
			}
			lowerRel := strings.ToLower(rel)

			// 1. GitHub Actions AI workflows
			if (strings.HasPrefix(lowerRel, ".github/workflows/") || strings.Contains(lowerRel, "/.github/workflows/")) &&
				(strings.HasSuffix(lowerRel, ".yml") || strings.HasSuffix(lowerRel, ".yaml")) {
				content, hash, ok := ReadTextFile(path)
				if !ok {
					return nil
				}
				lower := strings.ToLower(content)
				if !reAIActionHint.MatchString(content) {
					return nil
				}
				capSet := map[model.Capability]bool{}
				hasMaintainerGate := reCICDMaintainerGate.MatchString(content)
				hasUntrustedPayload := reUntrustedEventField.MatchString(content)
				hasUngatedPRTarget := reCICDPRTargetActive.MatchString(content) && !hasMaintainerGate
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
