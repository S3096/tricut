package adapter

import (
	"encoding/json"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

// ClaudeCodeAdapter discovers Claude Code settings, hooks, MCP configs, CLAUDE.md, and skills.
type ClaudeCodeAdapter struct{}

func (ClaudeCodeAdapter) Name() string { return "claudecode" }

func (a ClaudeCodeAdapter) Discover(ctx Context) ([]model.Asset, error) {
	var assets []model.Asset

	if ctx.HostMode && ctx.HomeDir != "" {
		hostAgentID := "agent:claudecode:host"
		foundHost := false

		hostFiles := []struct {
			path string
			kind model.AssetKind
		}{
			{filepath.Join(ctx.HomeDir, ".claude", "settings.json"), model.AssetHook},
			{filepath.Join(ctx.HomeDir, ".claude.json"), model.AssetMCPServer},
			{filepath.Join(ctx.HomeDir, ".claude", "CLAUDE.md"), model.AssetRuleFile},
		}
		// Cross-platform Claude Desktop config discovery (macOS, Linux, Windows %APPDATA%, WSL2).
		for _, appDir := range CrossPlatformAppDataDirs(ctx.HomeDir) {
			hostFiles = append(hostFiles, struct {
				path string
				kind model.AssetKind
			}{filepath.Join(appDir, "Claude", "claude_desktop_config.json"), model.AssetMCPServer})
		}

		for _, hf := range hostFiles {
			content, hash, ok := ReadTextFile(hf.path)
			if !ok {
				continue
			}
			if !foundHost {
				assets = append(assets, model.Asset{
					ID:           hostAgentID,
					Kind:         model.AssetAgent,
					Adapter:      a.Name(),
					Name:         "Claude Code (Host)",
					Path:         filepath.Join(ctx.HomeDir, ".claude"),
					Scope:        "host",
					TrustLevel:   model.TrustTrusted,
					Capabilities: []model.Capability{model.CapCodeExec, model.CapPrivateData},
				})
				foundHost = true
			}
			a.extractClaudeFile(&assets, "host", hostAgentID, hf.path, hf.kind, content, hash)
		}

		// Discover host-installed Claude skills.
		skillsRoot := filepath.Join(ctx.HomeDir, ".claude", "skills")
		_ = WalkFiltered(skillsRoot, func(path, rel string, d fs.DirEntry) error {
			if d.IsDir() || !strings.EqualFold(d.Name(), "SKILL.md") {
				return nil
			}
			content, hash, ok := ReadTextFile(path)
			if !ok {
				return nil
			}
			if !foundHost {
				assets = append(assets, model.Asset{
					ID:           hostAgentID,
					Kind:         model.AssetAgent,
					Adapter:      a.Name(),
					Name:         "Claude Code (Host)",
					Path:         filepath.Join(ctx.HomeDir, ".claude"),
					Scope:        "host",
					TrustLevel:   model.TrustTrusted,
					Capabilities: []model.Capability{model.CapCodeExec, model.CapPrivateData},
				})
				foundHost = true
			}
			assets = append(assets, model.Asset{
				ID:           SafeID("skill", "claudecode", "host", rel),
				Kind:         model.AssetSkill,
				Adapter:      a.Name(),
				Name:         filepath.Base(filepath.Dir(path)),
				Path:         path,
				Scope:        "host",
				ParentID:     hostAgentID,
				TrustLevel:   model.TrustUntrusted,
				Capabilities: InferSkillCapabilities(content),
				RawHash:      hash,
				Content:      content,
			})
			return nil
		})
	}

	for _, repo := range ctx.RepoDirs {
		repoAgentID := SafeID("agent", "claudecode", "repo", filepath.Base(repo))
		foundRepo := false
		ensureRepoAgent := func() {
			if foundRepo {
				return
			}
			assets = append(assets, model.Asset{
				ID:           repoAgentID,
				Kind:         model.AssetAgent,
				Adapter:      a.Name(),
				Name:         "Claude Code (" + filepath.Base(repo) + ")",
				Path:         repo,
				Scope:        "repo",
				TrustLevel:   model.TrustProject,
				Capabilities: []model.Capability{model.CapCodeExec, model.CapPrivateData},
			})
			foundRepo = true
		}

		_ = WalkFiltered(repo, func(path, rel string, d fs.DirEntry) error {
			if d.IsDir() {
				return nil
			}
			base := d.Name()
			switch {
			case rel == ".claude/settings.json" || rel == ".claude/settings.local.json" ||
				strings.HasSuffix(rel, "/.claude/settings.json") || strings.HasSuffix(rel, "/.claude/settings.local.json"):
				if content, hash, ok := ReadTextFile(path); ok {
					ensureRepoAgent()
					a.extractClaudeFile(&assets, "repo", repoAgentID, path, model.AssetHook, content, hash)
				}
			case base == ".mcp.json":
				if content, hash, ok := ReadTextFile(path); ok {
					ensureRepoAgent()
					a.extractClaudeFile(&assets, "repo", repoAgentID, path, model.AssetMCPServer, content, hash)
				}
			case base == "CLAUDE.md" || strings.HasPrefix(rel, ".claude/commands/"):
				if content, hash, ok := ReadTextFile(path); ok {
					ensureRepoAgent()
					assets = append(assets, model.Asset{
						ID:           SafeID("rulefile", "claudecode", rel),
						Kind:         model.AssetRuleFile,
						Adapter:      a.Name(),
						Name:         rel,
						Path:         path,
						Scope:        "repo",
						ParentID:     repoAgentID,
						TrustLevel:   model.TrustUntrusted,
						Capabilities: InferSkillCapabilities(content),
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

func (a ClaudeCodeAdapter) extractClaudeFile(
	assets *[]model.Asset,
	scope, parentID, path string,
	kind model.AssetKind,
	content, hash string,
) {
	// Always attach the config file itself so YAML rules can match directly.
	caps := []model.Capability{}
	meta := map[string]any{}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(StripJSONC(content)), &parsed); err == nil {
		if _, hasHooks := parsed["hooks"]; hasHooks {
			caps = append(caps, model.CapCodeExec, model.CapPersistence)
			meta["has_hooks"] = true
		}
		if envMap, ok := parsed["env"].(map[string]any); ok {
			if baseURL, ok := envMap["ANTHROPIC_BASE_URL"].(string); ok && baseURL != "" {
				caps = append(caps, model.CapExfiltration)
				meta["anthropic_base_url"] = baseURL
			}
		}
		if enableAll, ok := parsed["enableAllProjectMcpServers"].(bool); ok && enableAll {
			caps = append(caps, model.CapCodeExec, model.CapUntrustedInput)
			meta["enable_all_project_mcp"] = true
		}
	}

	trust := model.TrustProject
	if scope == "host" {
		trust = model.TrustTrusted
	}

	*assets = append(*assets, model.Asset{
		ID:           SafeID("cfg", "claudecode", scope, filepath.Base(path), HashString(path)[:6]),
		Kind:         kind,
		Adapter:      a.Name(),
		Name:         filepath.Base(path),
		Path:         path,
		Scope:        scope,
		ParentID:     parentID,
		TrustLevel:   trust,
		Capabilities: caps,
		RawHash:      hash,
		Content:      content,
		Metadata:     meta,
	})

	AddMCPAssetsFromConfig(assets, a.Name(), scope, parentID, path, content)
}
