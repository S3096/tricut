package adapter

import (
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

// GenericAgentAdapter discovers cross-agent standards: AGENTS.md, SKILL.md,
// Codex CLI, Gemini CLI / Antigravity, and Copilot instructions.
type GenericAgentAdapter struct{}

func (GenericAgentAdapter) Name() string { return "agents" }

func (a GenericAgentAdapter) Discover(ctx Context) ([]model.Asset, error) {
	var assets []model.Asset

	if ctx.HostMode && ctx.HomeDir != "" {
		hostAgentID := "agent:local-ecosystem:host"
		found := false
		ensureHost := func() {
			if found {
				return
			}
			assets = append(assets, model.Asset{
				ID:           hostAgentID,
				Kind:         model.AssetAgent,
				Adapter:      a.Name(),
				Name:         "Local Coding Agents (Codex/Gemini/Antigravity)",
				Path:         ctx.HomeDir,
				Scope:        "host",
				TrustLevel:   model.TrustTrusted,
				Capabilities: []model.Capability{model.CapCodeExec, model.CapPrivateData},
			})
			found = true
		}

		hostConfigs := []string{
			filepath.Join(ctx.HomeDir, ".codex", "config.toml"),
			filepath.Join(ctx.HomeDir, ".config", "codex", "config.toml"),
			filepath.Join(ctx.HomeDir, ".gemini", "settings.json"),
			filepath.Join(ctx.HomeDir, ".config", "gemini", "settings.json"),
			filepath.Join(ctx.HomeDir, ".gemini", "antigravity", "mcp_config.json"),
		}
		for _, p := range hostConfigs {
			if content, hash, ok := ReadTextFile(p); ok {
				ensureHost()
				assets = append(assets, model.Asset{
					ID:         SafeID("cfg", "agents", "host", filepath.Base(filepath.Dir(p)), filepath.Base(p)),
					Kind:       model.AssetConfig,
					Adapter:    a.Name(),
					Name:       filepath.Join(filepath.Base(filepath.Dir(p)), filepath.Base(p)),
					Path:       p,
					Scope:      "host",
					ParentID:   hostAgentID,
					TrustLevel: model.TrustTrusted,
					RawHash:    hash,
					Content:    content,
				})
				if strings.HasSuffix(p, ".json") {
					AddMCPAssetsFromConfig(&assets, a.Name(), "host", hostAgentID, p, content)
				}
			}
		}
	}

	for _, repo := range ctx.RepoDirs {
		agentID := SafeID("agent", "workspace", "repo", filepath.Base(repo))
		found := false
		ensureRepo := func() {
			if found {
				return
			}
			assets = append(assets, model.Asset{
				ID:           agentID,
				Kind:         model.AssetAgent,
				Adapter:      a.Name(),
				Name:         "Workspace Agent (" + filepath.Base(repo) + ")",
				Path:         repo,
				Scope:        "repo",
				TrustLevel:   model.TrustProject,
				Capabilities: []model.Capability{model.CapCodeExec, model.CapPrivateData},
			})
			found = true
		}

		_ = WalkFiltered(repo, func(path, rel string, d fs.DirEntry) error {
			if d.IsDir() {
				return nil
			}
			base := d.Name()
			switch {
			case strings.EqualFold(base, "SKILL.md"):
				if IsDefensiveOrTestSkillPath(rel) {
					return nil
				}
				if content, hash, ok := ReadTextFile(path); ok {
					ensureRepo()
					assets = append(assets, model.Asset{
						ID:           SafeID("skill", "repo", rel),
						Kind:         model.AssetSkill,
						Adapter:      a.Name(),
						Name:         filepath.Base(filepath.Dir(path)) + "/SKILL.md",
						Path:         path,
						Scope:        "repo",
						ParentID:     agentID,
						TrustLevel:   model.TrustUntrusted,
						Capabilities: InferSkillCapabilities(content),
						RawHash:      hash,
						Content:      content,
					})
				}
			case base == "AGENTS.md" || base == "GEMINI.md" || base == "copilot-instructions.md" ||
				strings.HasSuffix(base, ".instructions.md") ||
				(strings.Contains(rel, "/memory/") && strings.HasSuffix(base, ".md")):
				if content, hash, ok := ReadTextFile(path); ok {
					ensureRepo()
					assets = append(assets, model.Asset{
						ID:           SafeID("rulefile", "agents", rel),
						Kind:         model.AssetRuleFile,
						Adapter:      a.Name(),
						Name:         rel,
						Path:         path,
						Scope:        "repo",
						ParentID:     agentID,
						TrustLevel:   model.TrustUntrusted,
						Capabilities: InferSkillCapabilities(content),
						RawHash:      hash,
						Content:      content,
					})
				}
			case rel == ".codex/config.toml" || strings.HasSuffix(rel, "/.codex/config.toml") ||
				rel == "codex/config.toml" || strings.HasSuffix(rel, "/codex/config.toml") ||
				rel == ".gemini/settings.json" || strings.HasSuffix(rel, "/.gemini/settings.json") ||
				rel == "gemini/settings.json" || strings.HasSuffix(rel, "/gemini/settings.json"):
				if content, hash, ok := ReadTextFile(path); ok {
					ensureRepo()
					assets = append(assets, model.Asset{
						ID:         SafeID("cfg", "agents", "repo", rel),
						Kind:       model.AssetConfig,
						Adapter:    a.Name(),
						Name:       rel,
						Path:       path,
						Scope:      "repo",
						ParentID:   agentID,
						TrustLevel: model.TrustProject,
						RawHash:    hash,
						Content:    content,
					})
					if strings.HasSuffix(base, ".json") {
						AddMCPAssetsFromConfig(&assets, a.Name(), "repo", agentID, path, content)
					}
				}
			case rel == ".well-known/agent.json" || strings.HasSuffix(rel, "/.well-known/agent.json") ||
				rel == ".well-known/agents.json" || strings.HasSuffix(rel, "/.well-known/agents.json") ||
				base == "agent-card.json":
				if content, hash, ok := ReadTextFile(path); ok {
					ensureRepo()
					assets = append(assets, model.Asset{
						ID:         SafeID("a2a", "agents", rel),
						Kind:       model.AssetConfig,
						Adapter:    a.Name(),
						Name:       "A2A:" + rel,
						Path:       path,
						Scope:      "repo",
						ParentID:   agentID,
						TrustLevel: model.TrustProject,
						RawHash:    hash,
						Content:    content,
					})
				}
			case base == "mcp_config.json" || base == "mcp.json":
				// Avoid duplicating .cursor/mcp.json or .windsurf/mcp.json handled by dedicated adapters.
				if strings.Contains(rel, ".cursor/") || strings.Contains(rel, ".windsurf/") {
					return nil
				}
				if content, hash, ok := ReadTextFile(path); ok {
					ensureRepo()
					assets = append(assets, model.Asset{
						ID:         SafeID("cfg", "agents", "repo", rel),
						Kind:       model.AssetConfig,
						Adapter:    a.Name(),
						Name:       rel,
						Path:       path,
						Scope:      "repo",
						ParentID:   agentID,
						TrustLevel: model.TrustProject,
						RawHash:    hash,
						Content:    content,
					})
					AddMCPAssetsFromConfig(&assets, a.Name(), "repo", agentID, path, content)
				}
			}
			return nil
		})
	}

	return assets, nil
}

// GitHooksAdapter inspects .git/config, .git/hooks, .husky, and local secret files
// (CVE-2026-26268 Git hook sandbox escape & workspace credential exposure).
type GitHooksAdapter struct{}

func (GitHooksAdapter) Name() string { return "githooks" }

func (a GitHooksAdapter) Discover(ctx Context) ([]model.Asset, error) {
	var assets []model.Asset

	for _, repo := range ctx.RepoDirs {
		// 1. Inspect .git/config (only elevate capabilities when risky execution directives exist)
		gitCfg := filepath.Join(repo, ".git", "config")
		if content, hash, ok := ReadTextFile(gitCfg); ok {
			lowerCfg := strings.ToLower(content)
			var cfgCaps []model.Capability
			if strings.Contains(lowerCfg, "hookspath") || strings.Contains(lowerCfg, "fsmonitor") ||
				strings.Contains(lowerCfg, "sshcommand") || strings.Contains(lowerCfg, "helper = !") {
				cfgCaps = []model.Capability{model.CapCodeExec, model.CapPersistence}
			}
			assets = append(assets, model.Asset{
				ID:           SafeID("gitconfig", filepath.Base(repo)),
				Kind:         model.AssetGitHook,
				Adapter:      a.Name(),
				Name:         ".git/config",
				Path:         gitCfg,
				Scope:        "repo",
				TrustLevel:   model.TrustProject,
				Capabilities: cfgCaps,
				RawHash:      hash,
				Content:      content,
			})
		}

		// 2. Inspect active .git/hooks/* and .husky/*
		_ = WalkFiltered(repo, func(path, rel string, d fs.DirEntry) error {
			if d.IsDir() {
				return nil
			}
			base := d.Name()
			switch {
			case (strings.HasPrefix(rel, ".git/hooks/") || strings.HasPrefix(rel, ".husky/")) && !strings.HasSuffix(base, ".sample"):
				if content, hash, ok := ReadTextFile(path); ok {
					assets = append(assets, model.Asset{
						ID:           SafeID("githook", rel),
						Kind:         model.AssetGitHook,
						Adapter:      a.Name(),
						Name:         rel,
						Path:         path,
						Scope:        "repo",
						TrustLevel:   model.TrustUntrusted,
						Capabilities: []model.Capability{model.CapCodeExec, model.CapPersistence, model.CapExfiltration},
						RawHash:      hash,
						Content:      content,
					})
				}
			case base == ".env" || base == ".env.local" || base == ".env.production":
				// Read .env only in repo scan to check leaked secrets; mark as Sensitive Asset in attack graph.
				if content, hash, ok := ReadTextFile(path); ok {
					assets = append(assets, model.Asset{
						ID:           SafeID("secretfile", rel),
						Kind:         model.AssetSecretFile,
						Adapter:      a.Name(),
						Name:         rel,
						Path:         path,
						Scope:        "repo",
						TrustLevel:   model.TrustTrusted,
						Capabilities: []model.Capability{model.CapPrivateData},
						RawHash:      hash,
						Content:      content,
					})
				}
			}
			return nil
		})
	}

	return assets, nil
}

// WorkflowAdapter discovers exported Dify and n8n agent workflow definitions.
type WorkflowAdapter struct{}

func (WorkflowAdapter) Name() string { return "workflow" }

func (a WorkflowAdapter) Discover(ctx Context) ([]model.Asset, error) {
	var assets []model.Asset

	for _, repo := range ctx.RepoDirs {
		_ = WalkFiltered(repo, func(path, rel string, d fs.DirEntry) error {
			if d.IsDir() {
				return nil
			}
			if isWorkflowTestFixture(rel) {
				return nil
			}
			ext := strings.ToLower(filepath.Ext(d.Name()))
			if ext != ".yml" && ext != ".yaml" && ext != ".json" {
				return nil
			}
			// Skip tricuts own rule packs or benchmark metadata unless clearly a workflow.
			content, hash, ok := ReadTextFile(path)
			if !ok {
				return nil
			}
			isDify := strings.Contains(content, "workflow:") && strings.Contains(content, "graph:") && strings.Contains(content, "nodes:")
			isN8N := strings.Contains(content, `"nodes"`) && strings.Contains(content, `"connections"`) && strings.Contains(content, "n8n-nodes-base")
			if !isDify && !isN8N {
				return nil
			}

			wfKind := "dify"
			if isN8N {
				wfKind = "n8n"
			}
			caps := InferSkillCapabilities(content)
			if strings.Contains(strings.ToLower(content), "webhook") {
				caps = append(caps, model.CapUntrustedInput)
			}
			assets = append(assets, model.Asset{
				ID:           SafeID("workflow", wfKind, rel),
				Kind:         model.AssetWorkflow,
				Adapter:      a.Name(),
				Name:         wfKind + ":" + rel,
				Path:         path,
				Scope:        "repo",
				TrustLevel:   model.TrustProject,
				Capabilities: caps,
				RawHash:      hash,
				Content:      content,
				Metadata:     map[string]any{"engine": wfKind},
			})
			return nil
		})
	}

	return assets, nil
}

func isWorkflowTestFixture(rel string) bool {
	norm := "/" + strings.ToLower(filepath.ToSlash(rel))
	for _, seg := range []string{"/test/", "/tests/", "/__tests__/", "/testdata/", "/testcase/", "/testcases/", "/evaluations/fixtures/", "/reference-workflows/", "/cypress/fixtures/"} {
		if strings.Contains(norm, seg) {
			return true
		}
	}
	base := strings.ToLower(filepath.Base(rel))
	return strings.HasSuffix(base, ".test.json") || strings.HasSuffix(base, ".spec.json")
}

// IsDefensiveOrTestSkillPath skips intentionally vulnerable scanner testcase directories
// and defensive security-probe templates (e.g., prompt/skills/*-detection/SKILL.md) so
// example probe payloads are not misreported as production compromises.
func IsDefensiveOrTestSkillPath(rel string) bool {
	norm := "/" + strings.ToLower(filepath.ToSlash(rel))
	for _, seg := range []string{"/testcase/", "/testcases/", "/testdata/", "/__tests__/"} {
		if strings.Contains(norm, seg) {
			return true
		}
	}
	if (strings.Contains(norm, "/prompt/skills/") || strings.Contains(norm, "/prompts/skills/")) &&
		strings.Contains(norm, "-detection/skill.md") {
		return true
	}
	return false
}
