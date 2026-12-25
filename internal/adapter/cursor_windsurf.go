package adapter

import (
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

// CursorAdapter discovers Cursor MCP configs and workspace rule files (.cursorrules, .cursor/rules/).
type CursorAdapter struct{}

func (CursorAdapter) Name() string { return "cursor" }

func (a CursorAdapter) Discover(ctx Context) ([]model.Asset, error) {
	var assets []model.Asset

	if ctx.HostMode && ctx.HomeDir != "" {
		mcpPath := filepath.Join(ctx.HomeDir, ".cursor", "mcp.json")
		if content, hash, ok := ReadTextFile(mcpPath); ok {
			agentID := "agent:cursor:host"
			assets = append(assets, model.Asset{
				ID:           agentID,
				Kind:         model.AssetAgent,
				Adapter:      a.Name(),
				Name:         "Cursor IDE (Host)",
				Path:         filepath.Join(ctx.HomeDir, ".cursor"),
				Scope:        "host",
				TrustLevel:   model.TrustTrusted,
				Capabilities: []model.Capability{model.CapCodeExec, model.CapPrivateData},
			})
			assets = append(assets, model.Asset{
				ID:         SafeID("cfg", "cursor", "host", "mcp.json"),
				Kind:       model.AssetConfig,
				Adapter:    a.Name(),
				Name:       "mcp.json",
				Path:       mcpPath,
				Scope:      "host",
				ParentID:   agentID,
				TrustLevel: model.TrustTrusted,
				RawHash:    hash,
				Content:    content,
			})
			AddMCPAssetsFromConfig(&assets, a.Name(), "host", agentID, mcpPath, content)
		}
	}

	for _, repo := range ctx.RepoDirs {
		agentID := SafeID("agent", "cursor", "repo", filepath.Base(repo))
		found := false
		ensureAgent := func() {
			if found {
				return
			}
			assets = append(assets, model.Asset{
				ID:           agentID,
				Kind:         model.AssetAgent,
				Adapter:      a.Name(),
				Name:         "Cursor IDE (" + filepath.Base(repo) + ")",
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
			switch {
			case rel == ".cursor/mcp.json" || strings.HasSuffix(rel, "/.cursor/mcp.json"):
				if content, hash, ok := ReadTextFile(path); ok {
					ensureAgent()
					assets = append(assets, model.Asset{
						ID:         SafeID("cfg", "cursor", "repo", rel),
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
			case d.Name() == ".cursorrules" || strings.Contains(rel, ".cursor/rules/"):
				if content, hash, ok := ReadTextFile(path); ok {
					ensureAgent()
					assets = append(assets, model.Asset{
						ID:           SafeID("rulefile", "cursor", rel),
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
			}
			return nil
		})
	}

	return assets, nil
}

// WindsurfAdapter discovers Windsurf IDE MCP configs and rules.
type WindsurfAdapter struct{}

func (WindsurfAdapter) Name() string { return "windsurf" }

func (a WindsurfAdapter) Discover(ctx Context) ([]model.Asset, error) {
	var assets []model.Asset

	if ctx.HostMode && ctx.HomeDir != "" {
		mcpPath := filepath.Join(ctx.HomeDir, ".codeium", "windsurf", "mcp_config.json")
		if content, hash, ok := ReadTextFile(mcpPath); ok {
			agentID := "agent:windsurf:host"
			assets = append(assets, model.Asset{
				ID:           agentID,
				Kind:         model.AssetAgent,
				Adapter:      a.Name(),
				Name:         "Windsurf IDE (Host)",
				Path:         filepath.Dir(mcpPath),
				Scope:        "host",
				TrustLevel:   model.TrustTrusted,
				Capabilities: []model.Capability{model.CapCodeExec, model.CapPrivateData},
			})
			assets = append(assets, model.Asset{
				ID:         SafeID("cfg", "windsurf", "host", "mcp_config.json"),
				Kind:       model.AssetConfig,
				Adapter:    a.Name(),
				Name:       "mcp_config.json",
				Path:       mcpPath,
				Scope:      "host",
				ParentID:   agentID,
				TrustLevel: model.TrustTrusted,
				RawHash:    hash,
				Content:    content,
			})
			AddMCPAssetsFromConfig(&assets, a.Name(), "host", agentID, mcpPath, content)
		}
	}

	for _, repo := range ctx.RepoDirs {
		agentID := SafeID("agent", "windsurf", "repo", filepath.Base(repo))
		found := false
		ensureAgent := func() {
			if found {
				return
			}
			assets = append(assets, model.Asset{
				ID:           agentID,
				Kind:         model.AssetAgent,
				Adapter:      a.Name(),
				Name:         "Windsurf IDE (" + filepath.Base(repo) + ")",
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
			switch {
			case d.Name() == ".windsurfrules" || strings.Contains(rel, ".windsurf/rules/"):
				if content, hash, ok := ReadTextFile(path); ok {
					ensureAgent()
					assets = append(assets, model.Asset{
						ID:           SafeID("rulefile", "windsurf", rel),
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
			case rel == ".windsurf/mcp.json" || strings.HasSuffix(rel, "/.windsurf/mcp.json"):
				if content, hash, ok := ReadTextFile(path); ok {
					ensureAgent()
					assets = append(assets, model.Asset{
						ID:         SafeID("cfg", "windsurf", "repo", rel),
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
